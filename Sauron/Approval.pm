# Sauron::Approval.pm -- DNS change approval workflow
#
package Sauron::Approval;
require Exporter;
use Sauron::DB;
use Sauron::BackEnd;
use Sauron::Util;
use Sauron::Sauron;
use Sauron::SetupIO;
use Data::Dumper;
use strict;
use vars qw($VERSION @ISA @EXPORT);

$VERSION = '1.0';

@ISA = qw(Exporter);
@EXPORT = qw(
	check_approval_needed
	submit_change_request
	process_approval_level
	record_decision
	record_approval_decision_web
	apply_change
	send_reminder_emails
	get_zone_pending_requests
	get_user_pending_approvals
	request_apply_failed
	approval_levels_changed
);

# pg_advisory_lock() key space of apply_change() (key 2: request id)
use constant APPLY_LOCK_KEY => 0x5341;
# hosts columns of get_host() written back by update_host(); compared by
# _host_changed_since_submission(), as some changes leave mdate as it is
# (expire-hosts, template/group deletion, delete_host() of another host).
# Not type: Enable sets it in the copy before the request is submitted,
# and only update_host() changes it.
use constant HOST_CHECK_FIELDS =>
	qw(zone domain ttl class grp alias cname_txt hinfo_hw hinfo_sw
	   wks mx rp_mbox rp_txt router prn ether ether_alias info location
	   dept huser model serial misc comment expiration asset_id flags
	   email duid iaid);

my %host_type_aliases = (
	0 => ['ANY'],
	1 => ['HOST','A','AAAA'],
	2 => ['DELEGATION','NS','DS'],
	3 => ['MX'],
	4 => ['ALIAS','CNAME'],
	5 => ['PRINTER'],
	6 => ['GLUE','A','AAAA'],
	7 => ['AREC','AREC_ALIAS'],
	8 => ['SRV'],
	9 => ['DHCP'],
	10 => ['ZONE'],
	11 => ['SSHFP'],
	12 => ['TLSA'],
	13 => ['TXT'],
	14 => ['NAPTR'],
	15 => ['CAA'],
	101 => ['RESERVATION','A','AAAA','DHCP']
);


# check_approval_needed(zone_id, operation, host_type, domain)
#   Returns policy_id if approval is needed, undef otherwise.
sub check_approval_needed {
	my ($zone_id, $operation, $host_type, $domain) = @_;
	my ($flag_col, @pols, @rules);
	my $i;

	return undef unless ($zone_id > 0);
	return undef unless ($operation =~ /^[AMD]$/);

	$flag_col = ($operation eq 'A' ? 'on_add' :
		     $operation eq 'M' ? 'on_modify' :
		     'on_delete');

	db_query("SELECT id, match_mode FROM approval_policies " .
		 "WHERE zone_id = \$1 AND active = true AND $flag_col = true",
		 \@pols, $zone_id);

	for $i (0..$#pols) {
		my ($policy_id, $match_mode) = @{$pols[$i]};
		my @r; my $rmatch; my $match_count = 0; my $rule_count = 0;

		db_query("SELECT record_types, domain_regexp FROM approval_rules " .
			 "WHERE policy_id = \$1", \@r, $policy_id);
		$rule_count = scalar @r;

		if ($rule_count == 0) {
			return $policy_id;
		}

		for my $ri (0..$#r) {
			my ($types, $re) = @{$r[$ri]};
			my $types_ok = 1;
			my $re_ok = 1;

			if (defined $types && $types ne '') {
				$types_ok = 0;
				my @aliases = @{$host_type_aliases{$host_type} || []};
				my %alias_set = map { uc($_) => 1 } @aliases;
				for my $t (split(/\s*,\s*/, $types)) {
					next if ($t eq '');
					if ($t =~ /^\d+$/ && $t == $host_type) {
						$types_ok = 1;
						last;
					}
					if ($t =~ /^re:(.+)$/i) {
						my $tre = $1;
						eval {
							for my $an (@aliases) {
								if ($an =~ /$tre/i) { $types_ok = 1; last; }
							}
						};
						if ($@) {
							write2log("approval: invalid record_types regexp '$tre' for policy $policy_id");
						}
						last if ($types_ok);
						next;
					}
					if ($alias_set{uc($t)}) {
						$types_ok = 1;
						last;
					}
				}
			}

			if (defined $re && $re ne '') {
				$re_ok = 0;
				eval {
					$re_ok = ($domain =~ /$re/) ? 1 : 0;
				};
				if ($@) {
					write2log("approval: invalid regexp '$re' for policy $policy_id");
					$re_ok = 0;
				}
			}

			if ($types_ok && $re_ok) {
				$match_count++;
				if ($match_mode eq 'O') {
					return $policy_id;
				}
			}
		}

		if ($match_mode eq 'A' && $match_count == $rule_count) {
			return $policy_id;
		}
	}

	return undef;
}


# submit_change_request(...) -> request_id or undef
sub submit_change_request {
	my ($zone_id, $policy_id, $requestor_id, $requestor_email,
	    $operation, $host_id, $change_data_ref, $original_data_ref, $reason) = @_;
	my ($change_data, $original_data, $res, $request_id);

	return undef unless ($zone_id > 0 && $requestor_id > 0);
	return undef unless ($operation =~ /^[AMD]$/);

	$change_data = _serialize($change_data_ref);
	$original_data = _serialize($original_data_ref) if ($original_data_ref);

	$res = db_exec("INSERT INTO dns_change_requests " .
		       "(zone_id, policy_id, requestor_id, requestor_email, " .
		       "operation, status, current_level, host_id, change_data, " .
		       "original_data, reason) " .
		       "VALUES (" .
		       $zone_id . "," .
		       ($policy_id > 0 ? $policy_id : 'NULL') . "," .
		       $requestor_id . "," .
		       db_encode_str($requestor_email) . "," .
		       db_encode_str($operation) . "," .
		       # the first level of the policy (not always 1)
		       "'P',(SELECT COALESCE(MIN(level_order), 1) " .
		       "FROM approval_levels WHERE policy_id = " .
		       ($policy_id > 0 ? int($policy_id) : 'NULL') . ")," .
		       ($host_id > 0 ? $host_id : 'NULL') . "," .
		       db_encode_str($change_data) . "," .
		       db_encode_str($original_data) . "," .
		       db_encode_str($reason) . ") " .
		       "RETURNING id");
	return undef if ($res < 0);

	$request_id = db_lastid();
	return undef unless ($request_id > 0);

	# Get requestor username for audit log
	my @req_user;
	db_query("SELECT username FROM users WHERE id = \$1", \@req_user, $requestor_id);
	my $requestor_name = (@req_user > 0 ? $req_user[0][0] : '');

	_audit($request_id, $requestor_id, $requestor_name, 'S', 1, 'Request submitted');
	if (process_approval_level($request_id) < 0) {
		# not left pending with nobody asked: cancel it, the user
		# is told that submitting failed
		db_exec("UPDATE dns_change_requests SET status = 'C' " .
			"WHERE id = " . int($request_id) . " AND status = 'P'");
		_audit($request_id, undef, 'system', 'C', undef,
		       'Cancelled: cannot read the approval levels');
		return undef;
	}

	return $request_id;
}


# process_approval_level(request_id) - Send approval emails to approvers (web-based, no tokens)
# Moves the request to its current level, or the next one when that is
# gone, and asks its approvers; applies the change when the policy has
# no level (left). Returns -1 when the levels or approvers cannot be
# read (nothing applied), else 1, or the result of apply_change().
# With no_apply it never applies (0 when no level is left).
sub process_approval_level {
	my ($request_id, $no_apply) = @_;
	my (@rq, @lv, @ap);
	my ($policy_id, $current_level, $level_id, $level_order, $level_type);

	# a failed query leaves the request pending: never apply it
	# without the approvals
	return _level_error($request_id)
	  if (db_query("SELECT policy_id, current_level, status " .
		       "FROM dns_change_requests WHERE id = \$1",
		       \@rq, $request_id) < 0);
	return 0 unless (@rq > 0 && $rq[0][2] eq 'P');
	($policy_id, $current_level) = @{$rq[0]};

	my $from = $current_level;
	while (1) {
		# this level, or the next one: the level may have been
		# deleted since (a request starts at the first level of
		# its policy)
		@lv = ();
		return _level_error($request_id)
		  if (db_query("SELECT id, level_order, level_type " .
			       "FROM approval_levels WHERE policy_id = \$1 " .
			       "AND level_order >= \$2 " .
			       "ORDER BY level_order LIMIT 1", \@lv,
			       $policy_id, $from) < 0);

		# no level (left): approved, apply the change
		if (@lv == 0) {
			return 0 if ($no_apply);
			return apply_change($request_id);
		}
		($level_id, $level_order, $level_type) = @{$lv[0]};

		# a level approved already (renumbered after its
		# decisions): the next one
		my $st = _level_state($request_id, $level_id, $level_type);
		return _level_error($request_id) unless (defined $st);
		last unless ($st eq 'A');
		$from = $level_order + 1;
	}

	# the approvers first: a request is not moved to a level whose
	# approvers cannot be asked
	@ap = ();
	return _level_error($request_id)
	  if (db_query("SELECT user_id FROM approval_level_approvers " .
		       "WHERE level_id = \$1", \@ap, $level_id) < 0);
	if ($level_order != $current_level) {
		return _level_error($request_id)
		  if (db_exec("UPDATE dns_change_requests " .
			      "SET current_level = " . int($level_order) .
			      " WHERE id = " . int($request_id)) < 0);
	}
	return 0 unless (@ap > 0);

	# Create placeholder entries and send approval emails to all approvers
	for my $ai (0..$#ap) {
		my $user_id = $ap[$ai][0];
		
		# Create placeholder approval entry for each approver at this
		# level; not again for one who has an entry (a request moved
		# to a renumbered level), an AND level would wait for ever
		my $res = db_exec("INSERT INTO dns_change_approvals " .
			 "(request_id, level_id, user_id) " .
			 "SELECT " . int($request_id) . "," . int($level_id) .
			 "," . int($user_id) . " WHERE NOT EXISTS " .
			 "(SELECT 1 FROM dns_change_approvals " .
			 "WHERE request_id = " . int($request_id) .
			 " AND level_id = " . int($level_id) .
			 " AND user_id = " . int($user_id) . ") RETURNING id");
		if ($res < 0) {
			write2log("approval: failed to create approval record for request $request_id, user $user_id");
			next;
		}
		# (RETURNING: a row count with both database backends)
		next if ($res == 0);
		
		# Send email with link to web form
		_send_approval_email($request_id, $user_id);
	}

	return 1;
}


# record_decision(...) -> (status, message)
# Deprecated: token-based approvals were removed in favor of web-based approvals.
sub record_decision {
	return ('error', 'Token-based approvals are no longer supported');
}


# record_approval_decision_web(request_id, user_id, decision, reason) -> (status, message)
# Web-based approval without tokens - user must be logged in and authorized
# Decisions on a request are taken one at a time (the lock of
# apply_change()), so a decision racing an apply sees the new status.
sub record_approval_decision_web {
	my ($request_id, $user_id, $decision, $reason) = @_;
	my @res;

	return ('error', 'Invalid request ID')
	  unless (defined $request_id && $request_id =~ /^\d+\z/ && $request_id > 0);
	# do not wait: another approver's apply may take long (e-mails)
	return ('error', 'Request is busy, try again')
	  unless (_lock_request($request_id, 1));
	@res = _record_approval_decision_web($request_id, $user_id, $decision,
					     $reason);
	_unlock_request($request_id);
	return @res;
}

sub _record_approval_decision_web {
	my ($request_id, $user_id, $decision, $reason) = @_;
	my (@rq, @lv);
	my ($policy_id, $current_level, $level_id, $level_order, $level_type);

	return ('error', 'Invalid decision') unless ($decision =~ /^[AR]$/);
	return ('error', 'Invalid request ID') unless ($request_id > 0);
	return ('error', 'Invalid user ID') unless ($user_id > 0);

	# Get request details
	db_query("SELECT policy_id, current_level, status FROM dns_change_requests WHERE id = \$1", \@rq, $request_id);
	return ('error', 'Request not found') unless (@rq > 0);
	($policy_id, $current_level, my $req_status) = @{$rq[0]};
	return ('error', 'Request is no longer pending') unless ($req_status eq 'P');

	my $is_superuser = (defined $main::state{superuser} && $main::state{superuser} eq 'yes');

	# Get current approval level, or the next one when it was deleted
	return ('error', 'Cannot read the approval levels, try again')
	  if (db_query("SELECT id, level_order, level_type " .
		       "FROM approval_levels WHERE policy_id = \$1 " .
		       "AND level_order >= \$2 ORDER BY level_order LIMIT 1",
		       \@lv, $policy_id, $current_level) < 0);
	my $apply_failed = request_apply_failed($request_id);
	if (@lv == 0) {
		# no approval level: a superuser may apply again (or close) a
		# request whose apply failed, e.g. at submission
		return _retry_or_close($request_id, undef, $user_id, $decision,
				       $reason) if ($is_superuser && $apply_failed);
		# its levels were deleted: a superuser may close it
		if ($is_superuser && $decision eq 'R') {
			my @u;
			db_query("SELECT username FROM users WHERE id = \$1",
				 \@u, $user_id);
			return _reject_request($request_id, $reason, $user_id,
					       (@u > 0 ? $u[0][0] : ''));
		}
		return ('error', 'Level not found');
	}
	($level_id, $level_order, $level_type) = @{$lv[0]};

	# Verify user is approver for this level (security check)
	unless ($is_superuser) {
		my @approver_check;
		db_query("SELECT user_id FROM approval_level_approvers WHERE level_id = \$1 AND user_id = \$2",
			 \@approver_check, $level_id, $user_id);
		return ('error', 'User is not an approver for this level') unless (@approver_check > 0);
	}

	if ($level_order != $current_level && !$apply_failed) {
		# its level was deleted: move the request on and ask the
		# approvers of this one (never applies here)
		return ('error', 'Cannot read the approval levels, try again')
		  if (process_approval_level($request_id, 1) < 0);
	}

	# Applying the approved change failed: Approve tries again, Reject
	# closes the request.
	if ($apply_failed) {
		return _retry_or_close($request_id, $level_order, $user_id,
				       $decision, $reason);
	}

	# Ensure there is a pending approval entry for this user
	my ($token_id, $already);
	my (@tok_pending, @tok_done);
	db_query("SELECT id FROM dns_change_approvals " .
		 "WHERE request_id = \$1 AND level_id = \$2 AND user_id = \$3 AND decision IS NULL " .
		 "ORDER BY id LIMIT 1",
		 \@tok_pending, $request_id, $level_id, $user_id);
	if (@tok_pending > 0) {
		$token_id = $tok_pending[0][0];
	} else {
		db_query("SELECT id, decision FROM dns_change_approvals " .
			 "WHERE request_id = \$1 AND level_id = \$2 AND user_id = \$3 AND decision IS NOT NULL " .
			 "ORDER BY id LIMIT 1",
			 \@tok_done, $request_id, $level_id, $user_id);
		# decided already: the same decision only evaluates the level
		# again, as the decision that completed it may not have moved
		# the request on (_advance_or_apply() failed)
		if (@tok_done > 0) {
			return ('error', 'Decision already recorded')
			  unless ($tok_done[0][1] eq $decision);
			$already = 1;
		}
	}
	if (!$already && !defined $token_id) {
		my $ins = db_exec("INSERT INTO dns_change_approvals " .
			 "(request_id, level_id, user_id) VALUES (" .
			 $request_id . "," .
			 $level_id . "," .
			 $user_id . ") RETURNING id");
		return ('error', 'Failed to create approval record') if ($ins < 0);
		$token_id = db_lastid();
		return ('error', 'Failed to create approval record') unless ($token_id && $token_id > 0);
	}

	# Get username for audit log
	my @user_info;
	db_query("SELECT username FROM users WHERE id = \$1", \@user_info, $user_id);
	my $user_name = (@user_info > 0 ? $user_info[0][0] : '');

	unless ($already) {
		# Update decision for this approver (using approval tokens table for storage)
		my $res = db_exec("UPDATE dns_change_approvals SET " .
			       "decision = " . db_encode_str($decision) . ", " .
			       "reason = " . db_encode_str($reason) . ", " .
			       "decided_at = CURRENT_TIMESTAMP " .
			       "WHERE id = " . $token_id . " AND decision IS NULL");
		return ('error', 'Decision already recorded') if ($res < 1);

		_audit($request_id, $user_id, $user_name,
		       ($decision eq 'A' ? 'A' : 'R'), undef, $reason);
	}

	# Check all decisions at current level
	my $state = _level_state($request_id, $level_id, $level_type);
	return ('error', 'Cannot read the decisions, try again')
	  unless (defined $state);
	return _reject_request($request_id, $reason, $user_id, $user_name)
	  if ($state eq 'R');
	return _advance_or_apply($request_id, $level_order) if ($state eq 'A');
	# superuser approval overrides all pending decisions
	return _advance_or_apply($request_id, $level_order)
	  if ($is_superuser && $decision eq 'A');
	return ('error', 'Decision already recorded') if ($already);
	return ('pending', ($level_type eq 'O' ?
			    'Waiting for other approvals at this level' :
			    'Waiting for all approvers at this level'));
}

# _level_state(request_id, level_id, level_type) -> 'R'/'A'/'P' or undef
# 'R' when a decision of the level rejects the request, 'A' when the
# level approves it: one approval (OR level), or an approval of every
# approver of the level (AND level; the approvers, not only the entries
# made for them, so that a missing entry does not count as approved).
# undef when a query failed.
sub _level_state {
	my ($request_id, $level_id, $level_type) = @_;
	my (@d, @ap, %ok);

	return undef if (db_query("SELECT user_id, decision " .
				  "FROM dns_change_approvals " .
				  "WHERE request_id = \$1 AND level_id = \$2",
				  \@d, $request_id, $level_id) < 0);
	foreach my $row (@d) {
		next unless (defined $row->[1]);
		return 'R' if ($row->[1] eq 'R');
		$ok{$row->[0]} = 1 if ($row->[1] eq 'A');
	}
	if ($level_type eq 'O') {
		return (%ok ? 'A' : 'P');
	}
	return undef if (db_query("SELECT user_id FROM approval_level_approvers " .
				  "WHERE level_id = \$1", \@ap, $level_id) < 0);
	return 'P' unless (@ap > 0);
	foreach my $row (@ap) {
		return 'P' unless ($ok{$row->[0]});
	}
	return 'A';
}


# apply_change(request_id[, check_host]) -> 1/0
# Applies a pending request; with check_host not over a host changed
# since the submission (see _host_changed_since_submission()). One apply at a time per request: two
# approvers deciding at once must not apply the change twice.
# Runs its own transaction: do not call it inside db_begin() or with
# db_ignore_begin_and_commit(1).
# Returns 1 when the request is (or already was) applied.
sub apply_change {
	my ($request_id, $check_host) = @_;
	my (@st, $res);

	return 0 unless ($request_id =~ /^\d+\z/ && $request_id > 0);
	# A failure leaves an 'X' event, so that the request counts as
	# failed (request_apply_failed()) and can be applied again.
	unless (_lock_request($request_id)) {
		_audit($request_id, undef, 'system', 'X', undef,
		       'Apply failed: cannot lock the request');
		return 0;
	}
	if (db_query("SELECT status FROM dns_change_requests WHERE id = \$1",
		     \@st, $request_id) < 0) {
		_audit($request_id, undef, 'system', 'X', undef,
		       'Apply failed: database error');
		$res = 0;
	} elsif (@st > 0 && $st[0][0] eq 'P') {
		$res = _apply_change($request_id, $check_host);
	} else {
		$res = (@st > 0 && $st[0][0] eq 'A' ? 1 : 0);
	}
	_unlock_request($request_id);
	return $res;
}

# _lock_request(request_id) -> 1/0, _unlock_request(request_id)
# Session lock serializing decisions, apply_change() and
# _reject_request() of a request; waits for the other process, or with
# nowait returns 0 when another process holds the lock. The
# lock may be taken again by its holder (nested calls), each
# _lock_request() needs its _unlock_request().
sub _lock_request {
	my ($request_id, $nowait) = @_;
	my @lk;

	if (db_query("SELECT " . ($nowait ? "pg_try_advisory_lock" :
				  "pg_advisory_lock") . "(\$1, \$2)", \@lk,
		     APPLY_LOCK_KEY, $request_id) < 0) {
		write2log("approval: cannot lock request $request_id");
		return 0;
	}
	# pg_try_advisory_lock(): false when another session holds it
	return 0 if ($nowait && !(@lk > 0 && $lk[0][0] && $lk[0][0] ne 'f'));
	return 1;
}

sub _unlock_request {
	my ($request_id) = @_;
	my @lk;

	db_query("SELECT pg_advisory_unlock(\$1, \$2)", \@lk,
		 APPLY_LOCK_KEY, $request_id);
}

sub _apply_change {
	my ($request_id, $check_host) = @_;
	my (@rq, @usr, @srv);
	my ($operation, $host_id, $change_data, $original_data, $requestor_id, $zone_id);
	my ($requestor_name, $status, $conflict_msg, $check_failed);

	db_query("SELECT requestor_id, operation, host_id, change_data, original_data, zone_id " .
		 "FROM dns_change_requests WHERE id = \$1", \@rq, $request_id);
	unless (@rq > 0) {
		_audit($request_id, undef, 'system', 'X', undef,
		       'Apply failed: cannot read the request');
		return 0;
	}
	($requestor_id, $operation, $host_id, $change_data, $original_data, $zone_id) = @{$rq[0]};

	db_query("SELECT username FROM users WHERE id = \$1", \@usr, $requestor_id);
	$requestor_name = (@usr > 0 ? $usr[0][0] : 'approval');
	set_muser($requestor_name);

	my $rec = _deserialize($change_data);
	if (!$rec || ref($rec) ne 'HASH') {
		write2log("approval: invalid change_data for request $request_id");
		_audit($request_id, undef, 'system', 'X', undef, 'Invalid change_data (cannot deserialize)');
		return 0;
	}

	# ===== CONFLICT CHECK =====
	# Get server_id for conflict checking
	if (db_query("SELECT server FROM zones WHERE id = \$1", \@srv, $zone_id) < 0) {
		write2log("approval: cannot read zone $zone_id for request $request_id");
		_audit($request_id, undef, 'system', 'X', undef, 'Conflict check failed: database error');
		return 0;
	}
	my $server_id = (@srv > 0 ? $srv[0][0] : 0);

	($conflict_msg, $check_failed) = _check_resource_conflict($operation, $host_id, $zone_id, $server_id, $rec, $request_id);
	if ($check_failed) {
		# not a conflict: do not reject the request; it stays pending,
		# as when applying it fails below
		write2log("approval: $conflict_msg for request $request_id");
		_audit($request_id, undef, 'system', 'X', undef, $conflict_msg);
		return 0;
	}
	if (defined $conflict_msg) {
		write2log("approval: $conflict_msg for request $request_id");
		_audit($request_id, undef, 'system', 'X', undef, $conflict_msg);
		db_exec("UPDATE dns_change_requests SET status = 'R' WHERE id = " . $request_id);
		_send_conflict_email($request_id, $operation, $conflict_msg);
		return 0;
	}

	# The host change and the request status in one transaction: a
	# change applied while the request stays pending would be applied
	# again by the next Approve.
	db_begin();
	my ($err, $died);
	if ($check_host) {
		# the host row stays locked until the commit: an edit
		# committed after this check waits for the change
		my $changed = _host_changed_since_submission($request_id, 1);
		$err = 'Apply failed: cannot check the host'
		  if ($changed < 0);
		$err = 'Apply failed: the host has changed or was ' .
		  'deleted since the request was submitted'
		  if ($changed > 0);
	}
	unless (defined $err) {
		db_ignore_begin_and_commit(1);
		$died = !eval {
			if ($operation eq 'A') {
				$status = add_host($rec);
			} elsif ($operation eq 'M') {
				$rec->{id} = $host_id if ($host_id > 0 && !defined $rec->{id});
				$status = update_host($rec);
			} else {
				$status = delete_host($host_id);
			}
			1;
		};
		db_ignore_begin_and_commit(0);
	}

	if (defined $err) {
		# host check failed
	} elsif ($died) {
		# the die message (file paths) only to the log
		my $msg = $@;
		$msg =~ s/\s+\z//;
		write2log("approval: apply died for request $request_id: $msg");
		$err = 'Apply failed: internal error';
	} elsif ($status < 0) {
		$err = "Apply failed with error code $status";
	} elsif (db_exec("UPDATE dns_change_requests SET status = 'A' " .
			 "WHERE id = " . $request_id) < 0) {
		$err = 'Apply failed: cannot update the request status';
	}
	if (defined $err) {
		db_rollback();
	} elsif (db_commit() < 0) {
		$err = 'Apply failed: ' . db_lasterrormsg();
	}
	if (defined $err) {
		write2log("approval: $err (request $request_id)");
		_audit($request_id, undef, 'system', 'X', undef, $err);
		return 0;
	}
	_audit($request_id, undef, 'system', 'P', undef, 'Applied');
	_send_decision_email($request_id, 'A');
	return 1;
}


# send_reminder_emails(hours) -> count
sub send_reminder_emails {
	my ($hours) = @_;
	my (@q, $count, $i);

	$hours = 24 unless ($hours > 0);
	$count = 0;

	db_query("SELECT DISTINCT t.request_id, t.user_id FROM dns_change_approvals t, dns_change_requests r " .
		 "WHERE t.request_id = r.id AND r.status = 'P' AND t.decision IS NULL AND " .
		 "(t.email_sent IS NULL OR t.email_sent < (CURRENT_TIMESTAMP - (\$1 || ' hours')::interval))",
		 \@q, $hours);

	for $i (0..$#q) {
		my ($request_id, $user_id) = @{$q[$i]};
		if (_send_approval_email($request_id, $user_id)) {
			$count++;
		}
	}

	return $count;
}


# get_zone_pending_requests(zone_id) -> list
sub get_zone_pending_requests {
	my ($zone_id) = @_;
	my @q;
	db_query("SELECT id, requestor_id, requestor_email, operation, status, current_level, " .
		 "cdate, change_data, policy_id FROM dns_change_requests WHERE zone_id = \$1 AND status = 'P' " .
		 "ORDER BY cdate", \@q, $zone_id);
	return @q;
}


# get_user_pending_approvals(user_id) -> list
sub get_user_pending_approvals {
	my ($user_id) = @_;
	my @q;
	db_query("SELECT t.request_id, r.zone_id, r.operation, r.cdate " .
		 "FROM dns_change_approvals t, dns_change_requests r " .
		 "WHERE t.user_id = \$1 AND t.decision IS NULL AND t.request_id = r.id " .
		 "ORDER BY r.cdate", \@q, $user_id);
	return @q;
}


# ---- internal helpers -------------------------------------------------

sub _advance_or_apply {
	my ($request_id, $level_order) = @_;
	my (@nxt);

	# a failed query must not apply a change that still waits for a
	# level; the request stays at this one (a decision on it again
	# goes on, see _record_approval_decision_web())
	if (db_query("SELECT l.level_order FROM approval_levels l, dns_change_requests r " .
		     "WHERE r.id = \$1 AND l.policy_id = r.policy_id AND l.level_order > \$2 " .
		     "ORDER BY l.level_order LIMIT 1",
		     \@nxt, $request_id, $level_order) < 0) {
		_level_error($request_id);
		return ('error', 'Cannot read the approval levels, try again');
	}

	if (@nxt > 0) {
		my $next_level_order = $nxt[0][0];
		if (db_exec("UPDATE dns_change_requests SET current_level = " .
			    int($next_level_order) . " WHERE id = " .
			    int($request_id)) < 0 ||
		    process_approval_level($request_id) < 0) {
			_level_error($request_id);
			return ('error', 'Cannot read the approval levels, try again');
		}
		return ('ok', 'Advanced to next level');
	}

	if (apply_change($request_id)) {
		return ('ok', 'Approved and applied');
	}

	return ('error', 'Failed to apply change');
}

# approval_levels_changed(policy_id) -> 0/-1
# After a level of the policy was deleted: a pending request whose
# level is gone moves on to the next level, whose approvers are asked.
# Not when no level follows (never applies the change here); such a
# request keeps waiting, a superuser can reject it.
sub approval_levels_changed {
	my ($policy_id) = @_;
	my @q;

	return -1 unless (defined $policy_id && $policy_id =~ /^\d+\z/);
	if (db_query("SELECT r.id FROM dns_change_requests r " .
		     "WHERE r.policy_id = \$1 AND r.status = 'P' " .
		     "AND NOT EXISTS (SELECT 1 FROM approval_levels l " .
		     "WHERE l.policy_id = r.policy_id " .
		     "AND l.level_order = r.current_level) " .
		     "AND EXISTS (SELECT 1 FROM approval_levels l " .
		     "WHERE l.policy_id = r.policy_id " .
		     "AND l.level_order > r.current_level) " .
		     "ORDER BY r.id", \@q, $policy_id) < 0) {
		write2log("approval: cannot read the requests of policy " .
			  "$policy_id: " . db_lasterrormsg());
		return -1;
	}
	my $ret = 0;
	foreach my $row (@q) {
		my $id = $row->[0];
		# an approved request whose apply failed is only applied
		# again or closed (_retry_or_close())
		next if (request_apply_failed($id));
		next unless (_lock_request($id));
		# checked again under the lock, and never applied
		$ret = -1 if (process_approval_level($id, 1) < 0);
		_unlock_request($id);
	}
	return $ret;
}

# _level_error(request_id) -> -1
sub _level_error {
	my ($request_id) = @_;
	write2log("approval: cannot read the approval levels of request " .
		  "$request_id: " . db_lasterrormsg());
	return -1;
}

# _retry_or_close(request_id, level_order, user_id, decision, reason)
# For an approved request still pending because applying it failed:
# 'A' applies it again, 'R' rejects (closes) it.
# Returns (status, message) as record_approval_decision_web().
sub _retry_or_close {
	my ($request_id, $level_order, $user_id, $decision, $reason) = @_;
	my @user_info;

	db_query("SELECT username FROM users WHERE id = \$1", \@user_info, $user_id);
	my $user_name = (@user_info > 0 ? $user_info[0][0] : '');

	return _reject_request($request_id, $reason, $user_id, $user_name)
	  if ($decision eq 'R');

	# The change is the record submitted back then: do not apply it over
	# a host changed since (by hand or by another request). This check
	# only gives the message; apply_change() checks again under a lock.
	my $changed = _host_changed_since_submission($request_id);
	return ('error', 'Cannot check the host, try again')
	  if ($changed < 0);
	return ('error', 'The host has changed or was deleted since the ' .
		'request was submitted. Reject this request and submit ' .
		'the change again.')
	  if ($changed > 0);

	_audit($request_id, $user_id, $user_name, 'A', $level_order,
	       'Apply again: ' . (defined $reason ? $reason : ''));
	# the request was approved: only apply it, a level added since then
	# does not apply to it
	return ('ok', 'Applied') if (apply_change($request_id, 1));
	return ('error', 'Failed to apply change');
}

# _host_changed_since_submission(request_id[, lock]) -> 1/0/-1
# 1 when the host of a Modify or Delete request was modified or deleted
# after the request copied it (original_data, a get_host() record with
# mdate): mdate or a field of HOST_CHECK_FIELDS differs; -1 when a query
# failed. With lock (inside a transaction) the host row stays locked
# (FOR UPDATE) until the transaction ends.
# Not seen: an edit within the same second as the copy that changes
# only the entries of the host (IPs, MX, ...); mdate has one-second
# resolution and the entries are not compared.
sub _host_changed_since_submission {
	my ($request_id, $lock) = @_;
	my (@rq, @h);

	return -1 if (db_query("SELECT operation, host_id, original_data " .
			       "FROM dns_change_requests WHERE id = \$1",
			       \@rq, $request_id) < 0);
	return 0 unless (@rq > 0 && $rq[0][0] =~ /^[MD]$/ && $rq[0][1] > 0);
	my $orig = _deserialize($rq[0][2]);
	# no copied mdate key: data not from get_host(), nothing to compare
	return 0 unless (ref($orig) eq 'HASH' && exists $orig->{mdate});
	return -1 if (db_query("SELECT mdate FROM hosts WHERE id = \$1" .
			       ($lock ? " FOR UPDATE" : ""),
			       \@h, $rq[0][1]) < 0);
	# a deleted host: update_host() of zero rows would still succeed
	return 1 unless (@h > 0);
	# mdate is NULL (empty in the copy) until the host is first modified
	my $then = (defined $orig->{mdate} && $orig->{mdate} =~ /^\d+\z/ ?
		    $orig->{mdate} : '');
	my $now = (defined $h[0][0] ? $h[0][0] : '');
	return 1 if ($now ne $then);

	my %cur;
	return -1 if (get_host($rq[0][1], \%cur) < 0);
	foreach my $f (HOST_CHECK_FIELDS) {
		next unless (exists $orig->{$f});
		# a static alias gets alias from a lookup by name, which
		# may pick another one of equal names
		next if ($f eq 'alias' && $orig->{static_alias});
		my $c = (defined $cur{$f} ? $cur{$f} : '');
		my $o = (defined $orig->{$f} ? $orig->{$f} : '');
		return 1 if ($c ne $o);
	}
	return 0;
}

# request_apply_failed(request_id) -> 1/0
# 1 when applying the approved change failed and nothing happened since:
# the request is pending and its last event (other than an email or a
# retry, which ends with 'X' or 'P' unless it could not run at all) is
# an error ('X', written by apply_change()). Approve (see
# record_approval_decision_web()) tries again, Reject closes it.
sub request_apply_failed {
	my ($request_id) = @_;
	my @q;

	return 0 unless ($request_id =~ /^\d+\z/ && $request_id > 0);
	return 0 if (db_query("SELECT r.status, " .
			      "(SELECT l.event FROM dns_change_audit_log l " .
			      "WHERE l.request_id = r.id AND l.event <> 'E' " .
			      "AND NOT (l.event = 'A' AND " .
			      "l.message LIKE 'Apply again:%') " .
			      "ORDER BY l.id DESC LIMIT 1) " .
			      "FROM dns_change_requests r WHERE r.id = \$1",
			      \@q, $request_id) < 0);
	return (@q > 0 && $q[0][0] eq 'P' &&
		defined $q[0][1] && $q[0][1] eq 'X' ? 1 : 0);
}

sub _reject_request {
	my ($request_id, $reason, $user_id, $user_name) = @_;
	my $res;

	# not while the change is being applied, and only a pending request
	return ('error', 'Request is busy, try again') unless (_lock_request($request_id));
	$res = db_exec("UPDATE dns_change_requests SET status = 'R' " .
		       "WHERE id = " . $request_id . " AND status = 'P' " .
		       # RETURNING: both backends count the rows (DB-Pg
		       # returns 0 for a plain UPDATE)
		       "RETURNING id");
	_unlock_request($request_id);
	return ('error', 'Request is no longer pending') unless ($res > 0);
	_audit($request_id, $user_id, $user_name, 'R', undef, $reason);
	_send_decision_email($request_id, 'R');
	return ('rejected', 'Request rejected');
}

sub _send_approval_email {
	my ($request_id, $user_id) = @_;
	my (@q, $email, $req_id, $zone_id, $zone_name, $operation, $change_data);
	my ($base_url, $url, $record_domain, $record_type, $record_type_text);
	my $op_text;

	return 0 unless ($request_id > 0);
	return 0 unless ($user_id > 0);
	return 0 unless ($main::SAURON_MAILER);

	db_query("SELECT u.email, r.id, r.zone_id, r.operation, r.change_data, " .
		 "z.name " .
		 "FROM users u, dns_change_requests r, zones z " .
		 "WHERE u.id = \$1 AND r.id = \$2 AND r.zone_id = z.id",
		 \@q, $user_id, $request_id);
	return 0 unless (@q > 0);
	($email, $req_id, $zone_id, $operation, $change_data, $zone_name) = @{$q[0]};

	# Extract record details from change_data
	$record_domain = '(unknown)';
	$record_type = 0;
	$record_type_text = 'Unknown';
	if (defined $change_data) {
		my $rec = _deserialize($change_data);
		if ($rec && ref($rec) eq 'HASH') {
			$record_domain = $rec->{domain} if (defined $rec->{domain});
			$record_type = $rec->{type} if (defined $rec->{type});
			$record_type_text = _host_type_to_text($record_type);
		}
	}

	$op_text = _operation_code_to_text($operation);
	$base_url = $main::SAURON_BASE_URL || '';
	# Web-based approval: link directly to request page in sauron.cgi
	$url = $base_url . '/cgi-bin/sauron.cgi?menu=approvals&sub=show_request&req_id=' . $request_id;

	return 0 unless ($email);
	return 0 unless (_send_mail($email,
		 "[sauron] Approval needed for DNS change request $request_id",
		 "A DNS change request requires your approval.\n\n" .
		 "Request: #$request_id\n" .
		 "Zone: $zone_name\n" .
		 "Operation: $op_text\n" .
		 "Record: $record_domain ($record_type_text)\n\n" .
		 "To review and approve/reject this request, click the link below:\n" .
		 "$url\n\n" .
		 "Note: You must be logged in to the Sauron system to make a decision.\n"));

	db_exec("UPDATE dns_change_approvals SET email_sent = CURRENT_TIMESTAMP " .
		"WHERE request_id = " . $request_id . " AND user_id = " . $user_id . " AND decision IS NULL");

	_audit($request_id, undef, 'system', 'E', undef, "Email sent to $email");
	return 1;
}

sub _send_decision_email {
	my ($request_id, $decision) = @_;
	my (@q, $email, $operation, $status);

	return 0 unless ($main::SAURON_MAILER);

	db_query("SELECT requestor_email, operation, status " .
		 "FROM dns_change_requests WHERE id = \$1", \@q, $request_id);
	return 0 unless (@q > 0);
	($email, $operation, $status) = @{$q[0]};
	return 0 unless ($email);

	return _send_mail($email,
		 "[sauron] Approval decision",
		 "DNS change request $request_id has been " .
		 ($decision eq 'A' ? 'approved' : 'rejected') . ".\n" .
		 "Operation: $operation\n" .
		 "Status: $status\n");
}

sub _send_conflict_email {
	my ($request_id, $operation, $conflict_msg) = @_;
	my (@q, $email);

	return 0 unless ($main::SAURON_MAILER);

	db_query("SELECT requestor_email FROM dns_change_requests WHERE id = \$1", \@q, $request_id);
	return 0 unless (@q > 0);
	$email = $q[0][0];
	return 0 unless ($email);

	return _send_mail($email,
		 "[sauron] Approval request REJECTED - Resource conflict",
		 "Your DNS change request $request_id has been automatically REJECTED.\n\n" .
		 "Reason: Resource conflict\n" .
		 "Operation: $operation\n" .
		 "Details: $conflict_msg\n\n" .
		 "The system detected that this resource is already in use or pending approval.\n" .
		 "Please modify your request and resubmit.\n");
}

sub _send_mail {
	my ($to, $subject, $body) = @_;
	my $from = $main::SAURON_MAIL_FROM || 'sauron';

	return 0 unless ($to);
	open(my $pipe, "| $main::SAURON_MAILER $main::SAURON_MAILER_ARGS")
		|| return 0;
	print $pipe "From: Sauron <$from>\n";
	print $pipe "To: $to\n";
	print $pipe "Subject: $subject\n\n";
	print $pipe $body;
	close($pipe);
	return ($? == 0);
}

sub _audit {
	my ($request_id, $user_id, $user_name, $event, $level_order, $message) = @_;
	my $uid = (defined $user_id && $user_id ne '' ? $user_id : 'NULL');
	my $lvl = (defined $level_order && $level_order ne '' ? $level_order : 'NULL');
	db_exec("INSERT INTO dns_change_audit_log " .
		 "(request_id, user_id, user_name, event, level_order, message) " .
		 "VALUES (" .
		 $request_id . "," .
		 $uid . "," .
		 db_encode_str(defined $user_name ? $user_name : '') . "," .
		 db_encode_str($event) . "," .
		 $lvl . "," .
		 db_encode_str(defined $message ? $message : '') . ")");
}

# _check_resource_conflict($operation, $host_id, $zone_id, $server_id, $rec_ref, $request_id)
# Check if the resource (IP/domain) conflicts with existing hosts or other pending requests
# Returns: undef if no conflict, or conflict message string if conflict detected;
# (message, 1) if the check itself failed (database error)
sub _check_resource_conflict {
	my ($operation, $host_id, $zone_id, $server_id, $rec_ref, $request_id) = @_;
	return undef unless (defined $rec_ref && ref($rec_ref) eq 'HASH');

	if ($operation eq 'A') {
		# For ADD: check both domain and IP
		if (defined $rec_ref->{domain}) {
			my ($conflict_source, $conflict_id) = domain_in_use_with_pending($zone_id, $rec_ref->{domain}, $request_id);
			if (defined $conflict_source && $conflict_source eq 'error') {
				return ("Cannot check domain " . $rec_ref->{domain} . ": database error", 1);
			} elsif (defined $conflict_source) {
				return "Domain conflict: " . $rec_ref->{domain} . " already in use (in $conflict_source)";
			}
		}

		if (defined $rec_ref->{ip} && @{$rec_ref->{ip}} > 0) {
			my $ip = $rec_ref->{ip}[0][1];
			my ($conflict_source, $conflict_id) = ip_in_use_with_pending($server_id, $ip, $request_id);
			if (defined $conflict_source && $conflict_source eq 'error') {
				return ("Cannot check IP $ip: database error", 1);
			} elsif (defined $conflict_source) {
				return "IP conflict: $ip already in use (in $conflict_source)";
			}
		}
	} elsif ($operation eq 'M') {
		# For MODIFY: the record comes from get_host(), so row 0 of the
		# ip list is the header and rows are [id,ip,reverse,forward,state].
		# Only added (2) or changed (1) addresses are new claims; they are
		# a conflict when another host or pending request uses them.
		if (ref($rec_ref->{ip}) eq 'ARRAY') {
			for my $i (1..$#{$rec_ref->{ip}}) {
				my $row = $rec_ref->{ip}[$i];
				next unless (ref($row) eq 'ARRAY');
				next unless (defined $row->[4] && ($row->[4] == 1 || $row->[4] == 2));
				my $ip = $row->[1];
				next if (!defined $ip || $ip eq '');
				my ($conflict_source, $conflict_id) = ip_in_use_with_pending($server_id, $ip, $request_id, $host_id);
				if (defined $conflict_source && $conflict_source eq 'error') {
					return ("Cannot check IP $ip: database error", 1);
				} elsif (defined $conflict_source) {
					return "IP conflict on modify: $ip already in use (in $conflict_source)";
				}
			}
		}
	}
	# For DELETE: no resource conflict check needed

	return undef;
}


sub _serialize {
	my ($ref) = @_;
	return undef unless ($ref);
	my $d = Data::Dumper->new([$ref]);
	$d->Terse(1);
	$d->Indent(0);
	return $d->Dump();
}

sub _deserialize {
	my ($text) = @_;
	return undef unless (defined $text);
	my $VAR1;
	# Handle both $VAR1 = {...} format and terse {...} format
	$text = '$VAR1 = ' . $text unless ($text =~ /^\$VAR1\s*=/);
	eval $text;
	return $@ ? undef : $VAR1;
}

# _operation_code_to_text($code)
#   Converts operation code (A/M/D) to human-readable text
sub _operation_code_to_text {
	my ($code) = @_;
	return 'Add' if ($code eq 'A');
	return 'Modify' if ($code eq 'M');
	return 'Delete' if ($code eq 'D');
	return $code;
}

# _host_type_to_text($type_num)
#   Converts host type number to human-readable text
sub _host_type_to_text {
	my ($type_num) = @_;
	my %type_names = (
		0 => 'Any type',
		1 => 'Host (A/AAAA)',
		2 => 'Delegation (NS)',
		3 => 'MX Record',
		4 => 'Alias (CNAME)',
		5 => 'Printer',
		6 => 'Glue',
		7 => 'AREC Alias',
		8 => 'SRV',
		9 => 'DHCP',
		10 => 'Zone',
		11 => 'SSHFP',
		12 => 'TLSA',
		13 => 'TXT',
		14 => 'NAPTR',
		15 => 'CAA',
		101 => 'Host reservation'
	);
	return $type_names{$type_num} || "Type $type_num";
}

1;
