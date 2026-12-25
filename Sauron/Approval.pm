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
use Digest::SHA qw(hmac_sha256_hex);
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
	approval_sync_request
	request_waiting_level
	user_may_decide
	approval_serialize
	approval_deserialize
	approval_payload_signature
);

# pg_advisory_lock() key space of apply_change() (key 2: request id)
use constant APPLY_LOCK_KEY => 0x5341;

# the id of the last level of the request's policy (\$1: request id)
use constant LAST_LEVEL_SQL =>
  "(SELECT l.id FROM approval_levels l, dns_change_requests r " .
  "WHERE r.id = \$1::int4 AND l.policy_id = r.policy_id " .
  "ORDER BY l.level_order DESC, l.id DESC LIMIT 1)";
# the level whose approvers apply a failed change again
use constant APPLY_LEVEL_SQL =>
  "(SELECT apply_level_id FROM dns_change_requests WHERE id = \$1::int4)";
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
#   Returns policy_id if approval is needed, undef otherwise, and -1
#   when the policies or rules cannot be read (the change must not be
#   made then). A rule with an invalid regexp matches: approval is
#   needed rather than skipped. Domain names match case-insensitively.
#   (Placeholders '?': the check runs with both database backends, as
#   host changes in the web UI depend on it; submitting a request needs
#   the DBI backend, see submit_change_request().)
sub check_approval_needed {
	my ($zone_id, $operation, $host_type, $domain) = @_;
	my ($flag_col, @pols, @rules);
	my $i;

	return undef unless ($zone_id > 0);
	return undef unless ($operation =~ /^[AMD]$/);

	$flag_col = ($operation eq 'A' ? 'on_add' :
		     $operation eq 'M' ? 'on_modify' :
		     'on_delete');

	if (db_query("SELECT id, match_mode FROM approval_policies " .
		     "WHERE zone_id = ? AND active = true AND $flag_col = true " .
		     "ORDER BY id", \@pols, $zone_id) < 0) {
		write2log("approval: cannot read the policies of zone $zone_id");
		return -1;
	}

	for $i (0..$#pols) {
		my ($policy_id, $match_mode) = @{$pols[$i]};
		my @r; my $rmatch; my $match_count = 0; my $rule_count = 0;

		if (db_query("SELECT record_types, domain_regexp FROM approval_rules " .
			     "WHERE policy_id = ?", \@r, $policy_id) < 0) {
			write2log("approval: cannot read the rules of policy $policy_id");
			return -1;
		}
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
							# needs approval rather than none
							$types_ok = 1;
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
					$re_ok = ($domain =~ /$re/i) ? 1 : 0;
				};
				if ($@) {
					write2log("approval: invalid regexp '$re' for policy $policy_id");
					# needs approval rather than none
					$re_ok = 1;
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
	# -1 from check_approval_needed(): not "no policy"
	return undef if (defined $policy_id && $policy_id < 0);
	# the approval workflow needs the DBI backend (DB-DBI.pm): the
	# deprecated Pg one (DB-Pg.pm) has no db_lastid() nor '$1'
	# placeholders; the change is refused rather than left half done
	unless (defined &db_lastid) {
		write2log("approval: not supported with the Pg database backend");
		return undef;
	}

	$change_data = approval_serialize($change_data_ref);
	$original_data = approval_serialize($original_data_ref) if ($original_data_ref);

	# the request and the entries of its approvers in one transaction:
	# a failure leaves nothing behind; the e-mails after it
	db_begin();
	$res = db_exec("INSERT INTO dns_change_requests " .
		       "(zone_id, policy_id, requestor_id, requestor_email, " .
		       "operation, status, current_level, host_id, change_data, " .
		       "original_data, reason) " .
		       "VALUES (" .
		       int($zone_id) . "," .
		       ($policy_id > 0 ? int($policy_id) : 'NULL') . "," .
		       int($requestor_id) . "," .
		       db_encode_str($requestor_email) . "," .
		       db_encode_str($operation) . "," .
		       # the first level of the policy (not always 1); NULL
		       # when it has none
		       "'P',(SELECT MIN(level_order) " .
		       "FROM approval_levels WHERE policy_id = " .
		       ($policy_id > 0 ? int($policy_id) : 'NULL') . ")," .
		       ($host_id > 0 ? int($host_id) : 'NULL') . "," .
		       db_encode_str($change_data) . "," .
		       db_encode_str($original_data) . "," .
		       db_encode_str($reason) . ") " .
		       "RETURNING id");
	if ($res < 0) {
		db_rollback();
		return undef;
	}

	$request_id = db_lastid();
	unless ($request_id > 0) {
		db_rollback();
		return undef;
	}

	# Get requestor username for audit log
	my @req_user;
	db_query("SELECT username FROM users WHERE id = \$1", \@req_user, $requestor_id);
	my $requestor_name = (@req_user > 0 ? $req_user[0][0] : '');

	_audit($request_id, $requestor_id, $requestor_name, 'S', 1, 'Request submitted');
	my @mail;
	my $r = process_approval_level($request_id, 1, \@mail);
	if ($r < 0) {
		db_rollback();
		return undef;
	}
	if (db_commit() < 0) {
		write2log("approval: cannot save request: " . db_lasterrormsg());
		return undef;
	}
	_send_approval_email($request_id, $_) for (@mail);
	# its levels were deleted meanwhile: those who decide apply it
	_notify_deciders($request_id) if ($r == 4);

	# no level (to wait at): apply the change now, unless a level was
	# added meanwhile (read again under the lock); a failure leaves an
	# 'X' event (request_apply_failed()), also when the lock or the
	# levels cannot be read, so a superuser can apply it again
	if ($r == 0) {
		my $ar = -1;
		if (_lock_request($request_id)) {
			$ar = process_approval_level($request_id);
			_unlock_request($request_id);
		}
		if ($ar < 0) {
			write2log("approval: request $request_id not applied: " .
				  "database error");
			_audit($request_id, undef, 'system', 'X', undef,
			       'Cannot apply the change: database error');
		}
	}

	return $request_id;
}


# record_decision(...) -> (status, message)
# Deprecated: token-based approvals were removed in favor of web-based approvals.
sub record_decision {
	return ('error', 'Token-based approvals are no longer supported');
}


# record_approval_decision_web(request_id, user_id, decision, reason
#                              [, level_id]) -> (status, message)
# Web-based approval without tokens - user must be logged in and authorized
# Decisions on a request are taken one at a time (the lock of
# apply_change()), so a decision racing an apply sees the new status.
# level_id: the level the request waited at when the user saw it
# (request_waiting_level()); the decision is refused when it waits at
# another one now, so that one review does not decide at two levels.
sub record_approval_decision_web {
	my ($request_id, $user_id, $decision, $reason, $seen_level) = @_;
	my @res;

	return ('error', 'Invalid request ID')
	  unless (defined $request_id && $request_id =~ /^\d+\z/ && $request_id > 0);
	# do not wait: another approver's apply may take long (e-mails)
	return ('error', 'Request is busy, try again')
	  unless (_lock_request($request_id, 1));
	@res = _record_approval_decision_web($request_id, $user_id, $decision,
					     $reason, $seen_level);
	_unlock_request($request_id);
	return @res;
}

sub _record_approval_decision_web {
	my ($request_id, $user_id, $decision, $reason, $seen_level) = @_;
	my (@rq, @tok, @user_info);

	return ('error', 'Invalid decision') unless ($decision =~ /^[AR]$/);
	return ('error', 'Invalid request ID') unless ($request_id > 0);
	return ('error', 'Invalid user ID') unless ($user_id > 0);

	# Get request details
	return ('error', 'Cannot read the request, try again')
	  if (db_query("SELECT status, policy_id, current_level " .
		       "FROM dns_change_requests WHERE id = \$1",
		       \@rq, $request_id) < 0);
	return ('error', 'Request not found') unless (@rq > 0);
	return ('error', 'Request is no longer pending') unless ($rq[0][0] eq 'P');

	my $is_superuser = (defined $main::state{superuser} && $main::state{superuser} eq 'yes');
	db_query("SELECT username FROM users WHERE id = \$1", \@user_info, $user_id);
	my $user_name = (@user_info > 0 ? $user_info[0][0] : '');

	my ($mode, $lvl, $deciders) = _request_deciders($request_id);
	return ('error', 'Cannot read the approval levels, try again')
	  if ($mode eq 'error');
	if (defined $seen_level && $seen_level ne '') {
		return ('error', 'Invalid level') unless ($seen_level =~ /^\d+\z/);
		if ($seen_level != ($lvl ? $lvl->{id} : 0)) {
			# e.g. moving it on after the user's decision failed
			approval_sync_request($request_id);
			return ('error', 'The request has changed since you ' .
				'opened it. Check it again.');
		}
	}
	my $is_approver = grep { $_ == $user_id } @$deciders;
	my $may = ($is_superuser || $is_approver);
	unless ($may) {
		# an approver of an earlier level, whose decision moved the
		# request on
		my @mine;
		return ('error', 'Cannot read the decisions, try again')
		  if (db_query("SELECT 1 FROM dns_change_approvals WHERE " .
			       "request_id = \$1 AND user_id = \$2 AND " .
			       "decision IS NOT NULL", \@mine, $request_id,
			       $user_id) < 0);
		if (@mine > 0) {
			# moving the request on may have failed: the next
			# level is asked now (never applies). Not when the
			# apply failed: its retry stays with the approvers
			# who approved it (approval_levels_changed() skips
			# it too)
			approval_sync_request($request_id);
			return ('error', 'Decision already recorded');
		}
		return ('error', ($mode eq 'final' ? 'Level not found' :
				  'User is not an approver for this level'));
	}

	# a rejection was recorded, but rejecting the request failed: do it
	my ($rj, $rjerr) = _stored_rejection($request_id);
	return ('error', 'Cannot read the decisions, try again') if ($rjerr);
	return _reject_request($request_id, @$rj) if ($rj);


	# Applying the approved change failed: Approve tries again, Reject
	# closes the request (_request_deciders(): who decides).
	if ($mode eq 'retry') {
		return _retry_or_close($request_id, $rq[0][2], $user_id,
				       $decision, $reason);
	}

	# every level approved it, but the change was not applied (moving
	# it on failed, or its levels changed since): apply or close it
	if ($mode eq 'final') {
		return _reject_request($request_id, $reason, $user_id,
				       $user_name) if ($decision eq 'R');
		# approved some time ago maybe: not over a host changed since
		my $changed = _host_changed_since_submission($request_id);
		return ('error', 'Cannot check the host, try again')
		  if ($changed < 0);
		return ('error', 'The host has changed or was deleted since the ' .
			'request was submitted. Reject this request and submit ' .
			'the change again.')
		  if ($changed > 0);
		_audit($request_id, $user_id, $user_name, 'A', undef, $reason);
		return _advance_or_apply($request_id, 1);
	}
	my ($level_id, $level_order) = ($lvl->{id}, $lvl->{order});

	# the approvers of that level asked, current_level up to date
	# (also when moving the request on failed before; never applies)
	my $r = process_approval_level($request_id, 1);
	return ('error', 'Cannot read the approval levels, try again')
	  if ($r < 0);
	# its levels changed meanwhile (an edit committed before its sync
	# got the lock): not a decision at another level
	if ($r == 4 || request_waiting_level($request_id) != $level_id) {
		_notify_deciders($request_id) if ($r == 4);
		return ('error', 'The request has changed since you opened ' .
			'it. Check it again.');
	}

	# the entry of this user at the level (one per user and level)
	return ('error', 'Failed to create approval record')
	  if (db_exec("INSERT INTO dns_change_approvals " .
		      "(request_id, level_id, user_id) VALUES (" .
		      int($request_id) . "," . int($level_id) . "," .
		      int($user_id) . ") ON CONFLICT " .
		      "(request_id, level_id, user_id) DO NOTHING " .
		      "RETURNING id") < 0 ||
	      db_query("SELECT id, decision FROM dns_change_approvals " .
		       "WHERE request_id = \$1 AND level_id = \$2 " .
		       "AND user_id = \$3", \@tok, $request_id, $level_id,
		       $user_id) < 0 || @tok == 0);
	my $already = 0;
	if (defined $tok[0][1] && $tok[0][1] ne '') {
		# decided already: the same decision only evaluates the
		# level again, as the decision that completed it may not
		# have moved the request on (_advance_or_apply() failed)
		return ('error', 'Decision already recorded')
		  unless ($tok[0][1] eq $decision);
		$already = 1;
		# recording that a superuser approval completed the level
		# may have failed
		return ('error', 'Cannot save the approval, try again')
		  if ($is_superuser && $decision eq 'A' &&
		      _level_passed($request_id, $level_id) < 0);
	} else {
		my $res = db_exec("UPDATE dns_change_approvals SET " .
			       "decision = " . db_encode_str($decision) . ", " .
			       "reason = " . db_encode_str($reason) . ", " .
			       "decided_at = CURRENT_TIMESTAMP " .
			       "WHERE id = " . int($tok[0][0]) .
			       " AND decision IS NULL RETURNING id");
		return ('error', 'Decision already recorded') if ($res < 1);
		_audit($request_id, $user_id, $user_name,
		       ($decision eq 'A' ? 'A' : 'R'), $level_order, $reason);
		# a superuser approval completes the level
		return ('error', 'Cannot save the approval, try again')
		  if ($is_superuser && $decision eq 'A' &&
		      _level_passed($request_id, $level_id) < 0);
	}

	# any rejection rejects the request
	return _reject_request($request_id, $reason, $user_id, $user_name)
	  if ($decision eq 'R');

	# the level approved it when the request waits at another one now
	my ($next, $err2) = _request_level($request_id);
	return ('error', 'Cannot read the approval levels, try again')
	  if ($err2 < 0);
	if (!$next || $next->{id} != $level_id) {
		# the level was deleted meanwhile: the change of the levels
		# decides (approval_levels_changed(), never applies)
		my @ex;
		return ('error', 'Cannot read the approval levels, try again')
		  if (db_query("SELECT 1 FROM approval_levels WHERE id = \$1",
			       \@ex, $level_id) < 0);
		return ('pending', 'The approval levels changed meanwhile')
		  unless (@ex > 0);
		return _advance_or_apply($request_id);
	}
	return ('error', 'Decision already recorded') if ($already);
	return ('pending', ($lvl->{type} eq 'O' ?
			    'Waiting for other approvals at this level' :
			    'Waiting for all approvers at this level'));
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

	my $rec = approval_deserialize($change_data);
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
		  if ($changed == -1);
		$err = 'Apply failed: the original record cannot be read'
		  if ($changed == -2);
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

	# every pending request waits at its level with its approvers asked
	# (also when that failed before, e.g. on a database error)
	approval_sync_pending();

	# users not e-mailed about a request for $hours who decide on it
	# now (as user_may_decide(): the level it waits at, or the last
	# level, or the level that applies it again) and have not decided
	# at the level it waits at
	return 0
	  if (db_query("SELECT t.request_id, t.user_id " .
		       "FROM dns_change_approvals t, dns_change_requests r " .
		       "WHERE t.request_id = r.id AND r.status = 'P' " .
		       "GROUP BY t.request_id, t.user_id HAVING " .
		       "MAX(t.email_sent) IS NULL OR MAX(t.email_sent) < " .
		       "(CURRENT_TIMESTAMP - (\$1 || ' hours')::interval) " .
		       "ORDER BY t.request_id, t.user_id", \@q, $hours) < 0);

	my %deciders;
	for $i (0..$#q) {
		my ($request_id, $user_id) = @{$q[$i]};
		next unless (_user_owes_decision($request_id, $user_id,
						 \%deciders));
		if (_send_approval_email($request_id, $user_id)) {
			$count++;
		}
	}

	# requests no approver decides on (only superusers: no approver
	# is left, or the level it waits at has none yet), not e-mailed
	# about for $hours ('E' events)
	my @rq;
	if (db_query("SELECT r.id FROM dns_change_requests r " .
		     "WHERE r.status = 'P' AND NOT EXISTS (SELECT 1 FROM " .
		     "dns_change_audit_log e WHERE e.request_id = r.id AND " .
		     "e.event = 'E' AND e.created_at >= (CURRENT_TIMESTAMP - " .
		     "(\$1 || ' hours')::interval)) ORDER BY r.id",
		     \@rq, $hours) < 0) {
		write2log("approval: cannot read the pending requests: " .
			  db_lasterrormsg());
		return $count;
	}
	foreach my $row (@rq) {
		my $request_id = $row->[0];
		$deciders{$request_id} = [ _request_deciders($request_id) ]
		  unless ($deciders{$request_id});
		my ($mode, $lvl, $users) = @{$deciders{$request_id}};
		next if ($mode eq 'error' || @$users);
		$count += _notify_deciders($request_id);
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
	my %deciders;
	# requests of the policies the user approves at a level of; those
	# the user decides on now (see send_reminder_emails())
	db_query("SELECT DISTINCT r.id, r.zone_id, r.operation, r.cdate " .
		 "FROM dns_change_requests r, approval_levels l, " .
		 "approval_level_approvers p " .
		 "WHERE r.status = 'P' AND l.policy_id = r.policy_id " .
		 "AND p.level_id = l.id AND p.user_id = \$1 " .
		 "ORDER BY r.cdate, r.id", \@q, $user_id);
	return grep { _user_owes_decision($_->[0], $user_id, \%deciders) } @q;
}


# ---- internal helpers -------------------------------------------------

# ---- approval levels --------------------------------------------------
# A request waits at the first level of its policy (in level_order) that
# has not approved it. Levels may be added, deleted, renumbered or get
# other approvers while requests wait: the level a request waits at
# follows, and a level put before it is not skipped. current_level of
# the request only caches the level_order of that level (lists,
# reminders, the request page); process_approval_level() keeps it.

# _request_level(request_id) -> (level, err, done)
# The level the request waits at: {id, order, type, approvers => [ids]},
# or undef when every level approved it (or the policy has none). err
# is -1 when a query failed (no level then), else 0. done lists the
# levels found approved that are not recorded as passed yet (ids).
# A level is approved once the request passed it (recorded in
# dns_change_passed_levels by process_approval_level(), or by a
# superuser approval), so that a change of its approvers (or deleting a
# user) later does not open it again; until then an OR level needs one
# approval of an approver it has, an AND level one of every approver it
# has.
sub _request_level {
	my ($request_id) = @_;
	my (@rq, @lv, @ap, @d, %ap, %dec, %done, @mark);

	return (undef, -1)
	  if (db_query("SELECT policy_id FROM dns_change_requests " .
		       "WHERE id = \$1", \@rq, $request_id) < 0);
	return (undef, 0) unless (@rq > 0 && defined $rq[0][0]);
	return (undef, -1)
	  if (db_query("SELECT id, level_order, level_type " .
		       "FROM approval_levels WHERE policy_id = \$1 " .
		       "ORDER BY level_order, id", \@lv, $rq[0][0]) < 0);
	return (undef, 0) unless (@lv > 0);
	return (undef, -1)
	  if (db_query("SELECT a.level_id, a.user_id " .
		       "FROM approval_level_approvers a, approval_levels l " .
		       "WHERE a.level_id = l.id AND l.policy_id = \$1",
		       \@ap, $rq[0][0]) < 0);
	return (undef, -1)
	  if (db_query("SELECT level_id, user_id, decision " .
		       "FROM dns_change_approvals WHERE request_id = \$1 " .
		       "AND decision IS NOT NULL", \@d, $request_id) < 0);
	my @pl;
	return (undef, -1)
	  if (db_query("SELECT level_id FROM dns_change_passed_levels " .
		       "WHERE request_id = \$1", \@pl, $request_id) < 0);
	push(@{$ap{$_->[0]}}, $_->[1]) for (@ap);
	$dec{$_->[0]}{$_->[1]} = $_->[2] for (@d);
	$done{$_->[0]} = 1 for (@pl);
	foreach my $l (@lv) {
		my $lvl = { id => $l->[0], order => $l->[1], type => $l->[2],
			    approvers => ($ap{$l->[0]} || []) };
		my $dec = $dec{$l->[0]} || {};
		return ($lvl, 0, \@mark)
		  unless (_level_approved($lvl, $dec, $done{$l->[0]}));
		push(@mark, $l->[0]) unless ($done{$l->[0]});
	}
	return (undef, 0, \@mark);
}

# _level_approved(level, {user_id => decision}, done) -> 1/0
# done: an approval completed the level (see _request_level()). Else an
# OR level needs the approval of one of its approvers, an AND level of
# every approver it has now. A rejection or a level without approvers
# is not approved.
sub _level_approved {
	my ($lvl, $dec, $done) = @_;
	my @ap = @{$lvl->{approvers}};

	return 0 if (grep { defined $_ && $_ eq 'R' } values %$dec);
	return 1 if ($done);
	return 0 unless (@ap > 0);
	my $ok = grep { ($dec->{$_} // '') eq 'A' } @ap;
	return ($lvl->{type} eq 'O' ? ($ok > 0 ? 1 : 0) :
		($ok == @ap ? 1 : 0));
}

# process_approval_level(request_id[, no_apply]) -> code
# Asks the approvers of the level a pending request waits at (an entry
# and an e-mail for each approver not asked yet), or applies the change
# when every level approved it. Returns -1 when the levels or approvers
# cannot be read or the entries made (nothing applied), 0 when the
# request is not pending (or, with no_apply, every level had approved it
# before: it is not applied then), 1 when it waits at a level, 2 when
# the change was applied, 3 when applying it failed and 4 (no_apply)
# when the last level passed now, or the level it waited at was deleted
# (not applied). check_host: see apply_change().
sub process_approval_level {
	my ($request_id, $no_apply, $mail, $check_host) = @_;
	my (@rq, @to);

	return _level_error($request_id)
	  if (db_query("SELECT status, current_level " .
		       "FROM dns_change_requests WHERE id = \$1",
		       \@rq, $request_id) < 0);
	return 0 unless (@rq > 0 && $rq[0][0] eq 'P');

	my ($lvl, $err, $done) = _request_level($request_id);
	return _level_error($request_id) if ($err < 0);

	# levels the request passed: their approvers may change later
	foreach my $m (@$done) {
		return _level_error($request_id)
		  if (_level_passed($request_id, $m) < 0);
	}

	unless ($lvl) {
		unless ($no_apply) {
			# if applying fails, the approvers of the last level
			# (now) apply it again or close it, also when the
			# levels change later (none: superusers)
			return _level_error($request_id)
			  if (db_exec("UPDATE dns_change_requests SET " .
				      "apply_level_id = (SELECT l.id FROM " .
				      "approval_levels l WHERE l.policy_id = " .
				      "dns_change_requests.policy_id ORDER BY " .
				      "l.level_order DESC, l.id DESC LIMIT 1) " .
				      "WHERE id = " . int($request_id)) < 0);
			return (apply_change($request_id, $check_host) ? 2 : 3);
		}
		# the last level passed now, or the level it waited at was
		# deleted: the approvers of the last level (superusers when
		# no level is left) decide now (current_level, a cache,
		# follows; NULL without levels)
		my @last;
		return _level_error($request_id)
		  if (db_query("SELECT MAX(l.level_order), " .
			       "SUM(CASE WHEN l.level_order = r.current_level " .
			       "THEN 1 ELSE 0 END) FROM approval_levels l, " .
			       "dns_change_requests r WHERE r.id = \$1 AND " .
			       "l.policy_id = r.policy_id", \@last,
			       $request_id) < 0);
		my $max = (@last > 0 ? $last[0][0] : undef);
		my $cur = $rq[0][1];
		if (defined $max) {
			# now, or the last level is another one now
			my $now = (@$done || !defined $cur || $cur != $max);
			return _level_error($request_id)
			  if ((!defined $cur || $cur != $max) &&
			      db_exec("UPDATE dns_change_requests SET " .
				      "current_level = " . int($max) .
				      " WHERE id = " . int($request_id)) < 0);
			# an entry for each approver of the last level (the
			# reminders); one added since is asked
			my $new = _decider_entries($request_id,
						   LAST_LEVEL_SQL);
			return _level_error($request_id) unless ($new);
			return 4 if ($now);
			if ($mail) {
				push(@$mail, @$new);
			} else {
				_send_approval_email($request_id, $_) for (@$new);
			}
			return 0;
		}
		# submitted without levels (NULL), or all deleted now
		return 0 unless (defined $cur);
		return _level_error($request_id)
		  if (db_exec("UPDATE dns_change_requests SET current_level = " .
			      "NULL WHERE id = " . int($request_id)) < 0);
		return 4;
	}

	if (!defined $rq[0][1] || $rq[0][1] != $lvl->{order}) {
		return _level_error($request_id)
		  if (db_exec("UPDATE dns_change_requests SET current_level = " .
			      int($lvl->{order}) . " WHERE id = " .
			      int($request_id)) < 0);
	}

	foreach my $user_id (@{$lvl->{approvers}}) {
		# RETURNING: both backends count the rows
		my $res = db_exec("INSERT INTO dns_change_approvals " .
				  "(request_id, level_id, user_id) VALUES (" .
				  int($request_id) . "," . int($lvl->{id}) .
				  "," . int($user_id) . ") ON CONFLICT " .
				  "(request_id, level_id, user_id) " .
				  "DO NOTHING RETURNING id");
		return _level_error($request_id) if ($res < 0);
		# asked before: the reminders cover it
		push(@to, $user_id) if ($res > 0);
	}
	# the e-mails once every entry is made (or by the caller, after
	# its transaction)
	if ($mail) {
		push(@$mail, @to);
	} else {
		_send_approval_email($request_id, $_) for (@to);
	}
	return 1;
}

# _decider_entries(request_id, level_sql) -> [user ids] or undef (error)
# Makes an entry for each approver of the level (level_sql, see
# LAST_LEVEL_SQL) who has none: those who decide on a request no level
# waits for get reminders as well. Returns the users with a new entry.
sub _decider_entries {
	my ($request_id, $level_sql) = @_;
	my @new;

	if (db_query("INSERT INTO dns_change_approvals " .
		     "(request_id, level_id, user_id) SELECT \$1::int4, " .
		     "p.level_id, p.user_id FROM approval_level_approvers p " .
		     "WHERE p.level_id = $level_sql ON CONFLICT " .
		     "(request_id, level_id, user_id) DO NOTHING " .
		     "RETURNING user_id", \@new, $request_id) < 0) {
		write2log("approval: cannot make the entries of request " .
			  "$request_id: " . db_lasterrormsg());
		return undef;
	}
	return [ map { $_->[0] } @new ];
}

# _level_passed(request_id, level_id) -> 0/-1
# Records that the request passed the level.
sub _level_passed {
	my ($request_id, $level_id) = @_;
	return db_exec("INSERT INTO dns_change_passed_levels " .
		       "(request_id, level_id) VALUES (" . int($request_id) .
		       "," . int($level_id) . ") ON CONFLICT DO NOTHING " .
		       "RETURNING request_id") < 0 ? -1 : 0;
}

# _request_deciders(request_id) -> (mode, level, [user ids])
# Who decides on a pending request now (a superuser always may):
#  'retry': applying the approved change failed; the approvers of the
#           last level when it was applied (apply_level_id), also when
#           the levels were renumbered or added since; none (only a
#           superuser) when that level was deleted
#  'final': every level approved it, the change is not applied; the
#           approvers of the last level of the policy
#  'level': the approvers of the level it waits at
#  'error': a query failed
sub _request_deciders {
	my ($request_id) = @_;
	my (@rq, @ap);

	my $failed = request_apply_failed($request_id);
	return ('error', undef, []) if ($failed < 0);
	my ($lvl, $err) = ($failed ? (undef, 0) : _request_level($request_id));
	return ('error', undef, []) if ($err < 0);
	return ('level', $lvl, $lvl->{approvers}) if ($lvl);
	my $level = ($failed ? APPLY_LEVEL_SQL : LAST_LEVEL_SQL);
	return ('error', undef, [])
	  if (db_query("SELECT a.user_id FROM approval_level_approvers a " .
		       "WHERE a.level_id = $level ORDER BY a.user_id",
		       \@ap, $request_id) < 0);
	return (($failed ? 'retry' : 'final'), undef, [map { $_->[0] } @ap]);
}

# request_waiting_level(request_id) -> level id, 0 (no level waits:
# every level approved it, or applying it failed) or -1 (error)
sub request_waiting_level {
	my ($request_id) = @_;
	my ($mode, $lvl) = _request_deciders($request_id);
	return -1 if ($mode eq 'error');
	return ($lvl ? $lvl->{id} : 0);
}

# user_may_decide(request_id, user_id, superuser) -> 1/0
# 1 when the user may approve or reject the request now.
sub user_may_decide {
	my ($request_id, $user_id, $superuser) = @_;
	return 1 if ($superuser);
	my ($mode, $lvl, $deciders) = _request_deciders($request_id);
	return 0 if ($mode eq 'error');
	return (grep { $_ == $user_id } @$deciders) ? 1 : 0;
}

# approval_levels_changed(policy_id) -> 0/-1
# After levels or approvers of the policy changed: each pending request
# of the policy is moved to the level it waits at now and its approvers
# are asked. Never applies a change here, also when every level has
# approved one (a superuser applies or rejects it).
sub approval_levels_changed {
	my ($policy_id) = @_;
	my @q;

	return -1 unless (defined $policy_id && $policy_id =~ /^\d+\z/);
	if (db_query("SELECT id FROM dns_change_requests " .
		     "WHERE policy_id = \$1 AND status = 'P' ORDER BY id",
		     \@q, $policy_id) < 0) {
		write2log("approval: cannot read the requests of policy " .
			  "$policy_id: " . db_lasterrormsg());
		return -1;
	}
	my $ret = 0;
	foreach my $row (@q) {
		$ret = -1 if (approval_sync_request($row->[0]) == -1);
	}
	return $ret;
}

# approval_sync_request(request_id[, nowait]) -> 0, -1 (error) or -2
# (locked by another session, nowait)
# Moves a pending request to the level it waits at now and asks its
# approvers (never applies a change), e.g. after a decision whose move
# to the next level failed, or after its policy's levels changed.
sub approval_sync_request {
	my ($request_id, $nowait) = @_;

	return -1 unless (defined $request_id && $request_id =~ /^\d+\z/ &&
			  $request_id > 0);
	return -2 unless (_lock_request($request_id, $nowait));
	# a rejection was recorded, but rejecting the request failed
	my ($rj, $rjerr) = _stored_rejection($request_id);
	if ($rjerr || $rj) {
		my ($st) = ($rj ? _reject_request($request_id, @$rj) :
			    ('error'));
		_unlock_request($request_id);
		return ($st eq 'rejected' ? 0 : -1);
	}
	# an approved request whose apply failed is only applied again or
	# closed (_retry_or_close())
	my $failed = request_apply_failed($request_id);
	my $r = ($failed ? 0 : process_approval_level($request_id, 1));
	if ($failed > 0) {
		# an entry for each approver who applies it again (the
		# reminders); one added since is asked
		my $new = _decider_entries($request_id, APPLY_LEVEL_SQL);
		$r = -1 unless ($new);
		_send_approval_email($request_id, $_) for (@{$new || []});
	}
	# every level approved it now: those who decide apply it
	_notify_deciders($request_id) if ($r == 4);
	_unlock_request($request_id);
	return (($r < 0 || $failed < 0) ? -1 : 0);
}

# _notify_deciders(request_id)
# E-mails those who decide on the request now (_request_deciders()).
sub _notify_deciders {
	my ($request_id) = @_;
	my ($mode, $lvl, $deciders) = _request_deciders($request_id);
	if ($mode eq 'error') {
		write2log("approval: cannot read who decides on request " .
			  "$request_id: " . db_lasterrormsg());
		return;
	}
	my @to = @$deciders;
	unless (@to) {
		# no approver: superusers apply or reject it
		my @su;
		write2log("approval: no approver decides on request " .
			  "$request_id ($mode), a superuser does");
		if (db_query("SELECT id FROM users WHERE superuser = true " .
			     "ORDER BY id", \@su) < 0) {
			write2log("approval: cannot read the superusers: " .
				  db_lasterrormsg());
			return 0;
		}
		@to = map { $_->[0] } @su;
	}
	my $n = 0;
	foreach my $user_id (@to) {
		$n++ if (_send_approval_email($request_id, $user_id));
	}
	return $n;
}

# _stored_rejection(request_id) -> ([reason, user_id, user_name], err)
# The first rejection recorded for the request, undef without one; err
# 1 when the query failed. Its 'R' audit event counts too: deleting the
# level or the user deletes the entry, not the event.
sub _stored_rejection {
	my ($request_id) = @_;
	my @rj;
	return (undef, 1)
	  if (db_query("SELECT a.reason, a.user_id, u.username " .
		       "FROM dns_change_approvals a LEFT JOIN users u " .
		       "ON u.id = a.user_id WHERE a.request_id = \$1 " .
		       "AND a.decision = 'R' ORDER BY a.id LIMIT 1",
		       \@rj, $request_id) < 0);
	return (undef, 1)
	  if (!@rj &&
	      db_query("SELECT message, user_id, user_name " .
		       "FROM dns_change_audit_log WHERE request_id = \$1 " .
		       "AND event = 'R' ORDER BY id LIMIT 1",
		       \@rj, $request_id) < 0);
	return (undef, 0) unless (@rj > 0);
	return ([$rj[0][0], $rj[0][1], (defined $rj[0][2] ? $rj[0][2] : '')],
		0);
}

# _user_owes_decision(request_id, user_id, cache) -> 1/0
# 1 when the user decides on the request now (_request_deciders()) and
# has not decided at the level it waits at. cache: a hash for the
# deciders of each request.
sub _user_owes_decision {
	my ($request_id, $user_id, $cache) = @_;
	my @q;

	$cache->{$request_id} = [ _request_deciders($request_id) ]
	  unless ($cache->{$request_id});
	my ($mode, $lvl, $deciders) = @{$cache->{$request_id}};
	return 0 if ($mode eq 'error');
	return 0 unless (grep { $_ == $user_id } @$deciders);
	return 1 unless ($mode eq 'level');
	return 0 if (db_query("SELECT 1 FROM dns_change_approvals WHERE " .
			      "request_id = \$1 AND level_id = \$2 AND " .
			      "user_id = \$3 AND decision IS NOT NULL",
			      \@q, $request_id, $lvl->{id}, $user_id) < 0);
	return (@q > 0 ? 0 : 1);
}

# approval_sync_pending() -> 0/-1
# approval_levels_changed() for every policy with pending requests.
sub approval_sync_pending {
	my @q;
	return -1 if (db_query("SELECT DISTINCT policy_id FROM dns_change_requests " .
			       "WHERE status = 'P' AND policy_id IS NOT NULL",
			       \@q) < 0);
	my $ret = 0;
	foreach my $row (@q) {
		$ret = -1 if (approval_levels_changed($row->[0]) < 0);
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

# _advance_or_apply(request_id) -> (status, message)
# After the level of the request approved it: on to the next level, or
# apply the change.
sub _advance_or_apply {
	my ($request_id, $check_host) = @_;
	my $r = process_approval_level($request_id, 0, undef, $check_host);

	return ('error', 'Cannot read the approval levels, try again')
	  if ($r < 0);
	return ('ok', 'Approved and applied') if ($r == 2);
	return ('error', 'Failed to apply change') if ($r == 3);
	return ('ok', 'Advanced to next level');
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
	return ('error', 'The original record of the request cannot be ' .
		'read. Reject this request and submit the change again.')
	  if ($changed == -2);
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

# _host_changed_since_submission(request_id[, lock]) -> 1/0/-1/-2
# 1 when the host of a Modify or Delete request was modified or deleted
# after the request copied it (original_data, a get_host() record with
# mdate): mdate or a field of HOST_CHECK_FIELDS differs; -1 when a query
# failed, -2 when original_data cannot be read. With lock (inside a
# transaction) the host row stays locked (FOR UPDATE) until the
# transaction ends.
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
	my $orig = approval_deserialize($rq[0][2]);
	# a copy that cannot be read: nothing to compare against
	return -2 if (!defined $orig && defined $rq[0][2] && $rq[0][2] ne '');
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

# request_apply_failed(request_id) -> 1/0/-1 (a query failed)
# 1 when applying the approved change failed and nothing happened since:
# the request is pending and its last event (other than an email or a
# retry, which ends with 'X' or 'P' unless it could not run at all) is
# an error ('X', written by apply_change()). Approve (see
# record_approval_decision_web()) tries again, Reject closes it.
sub request_apply_failed {
	my ($request_id) = @_;
	my @q;

	return 0 unless ($request_id =~ /^\d+\z/ && $request_id > 0);
	return -1 if (db_query("SELECT r.status, " .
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
		my $rec = approval_deserialize($change_data);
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
		"WHERE request_id = " . int($request_id) . " AND user_id = " . int($user_id));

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


# approval_serialize(ref) -> text
# A Data::Dumper dump (terse, one line) of plain data, as stored in
# change_data and original_data; approval_deserialize() reads it.
sub approval_serialize {
	my ($ref) = @_;
	return undef unless ($ref);
	my $d = Data::Dumper->new([$ref]);
	$d->Terse(1);
	$d->Indent(0);
	# no $VAR1->{...} references to parts already dumped
	$d->Deepcopy(1);
	return $d->Dump();
}

# approval_deserialize(text) -> data or undef
# Reads a dump of approval_serialize() (also "$VAR1 = ...;") without
# running it as Perl code: the text may come from a web form. Only
# hashes, arrays, quoted strings, numbers and undef; anything else (code,
# bless(), $VAR1 references) gives undef.
sub approval_deserialize {
	my ($text) = @_;
	my $v;

	return undef unless (defined $text);
	$text =~ /\G\s*(?:\$VAR1\s*=)?/gc;
	return undef unless (eval { $v = _undump_value(\$text, 0); 1; });
	return undef unless ($text =~ /\G\s*;?\s*\z/gc);
	return $v;
}

sub _undump_value {
	my ($s, $depth) = @_;
	my $v;

	die "too deep\n" if ($depth > 64);
	$$s =~ /\G\s*/gc;
	if ($$s =~ /\G\{/gc) {
		my %h;
		while (1) {
			$$s =~ /\G\s*/gc;
			last if ($$s =~ /\G\}/gc);
			my $k = _undump_string($s);
			$k = $1 if (!defined $k && $$s =~ /\G(-?\w+)/gc);
			die "bad key\n" unless (defined $k);
			die "no =>\n" unless ($$s =~ /\G\s*=>/gc);
			$h{$k} = _undump_value($s, $depth + 1);
			$$s =~ /\G\s*/gc;
			next if ($$s =~ /\G,/gc);
			die "no }\n" unless ($$s =~ /\G\}/gc);
			last;
		}
		return \%h;
	}
	if ($$s =~ /\G\[/gc) {
		my @a;
		while (1) {
			$$s =~ /\G\s*/gc;
			last if ($$s =~ /\G\]/gc);
			push @a, _undump_value($s, $depth + 1);
			$$s =~ /\G\s*/gc;
			next if ($$s =~ /\G,/gc);
			die "no ]\n" unless ($$s =~ /\G\]/gc);
			last;
		}
		return \@a;
	}
	return undef if ($$s =~ /\Gundef\b/gc);
	return $1 if ($$s =~ /\G(-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)/gc);
	$v = _undump_string($s);
	return $v if (defined $v);
	die "unexpected data\n";
}

my %_undump_esc = (n => "\n", r => "\r", t => "\t", f => "\f",
		   b => "\b", a => "\a", e => "\e");

# a quoted string as Data::Dumper writes it: '...' (\\ and \'), or
# "..." with escapes (Useqq, or wide characters); undef if none here
sub _undump_string {
	my ($s) = @_;
	my $v;

	if ($$s =~ /\G'([^'\\]*(?:\\.[^'\\]*)*)'/gcs) {
		$v = $1;
		$v =~ s/\\([\\'])/$1/g;
		return $v;
	}
	if ($$s =~ /\G"([^"\\]*(?:\\.[^"\\]*)*)"/gcs) {
		$v = $1;
		$v =~ s/\\(?:x\{([0-9a-fA-F]{1,8})\}|x([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.))/
		  defined $1 ? chr(hex($1)) : defined $2 ? chr(hex($2)) :
		  defined $3 ? chr(oct($3)) :
		  (exists $_undump_esc{$4} ? $_undump_esc{$4} : $4)/gse;
		return $v;
	}
	return undef;
}

# approval_payload_signature(uid, payload) -> hex or undef
# HMAC of an approval form payload (see CGI/Hosts.pm) for the user, with
# a secret key kept in the settings table ('approval_key', made on first
# use); undef when there is no key.
sub approval_payload_signature {
	my ($uid, $payload) = @_;
	my $key = _approval_key();

	return undef unless (defined $key && defined $payload);
	return hmac_sha256_hex('approval-payload|' . int($uid || 0) . '|' .
			       $payload, $key);
}

sub _approval_key {
	my @q;

	foreach my $try (1, 2) {
		@q = ();
		return undef if (db_query("SELECT value FROM settings " .
					  "WHERE setting = 'approval_key'",
					  \@q) < 0);
		return $q[0][0] if (@q > 0 && defined $q[0][0] &&
				    length($q[0][0]) >= 64);
		last if ($try == 2 || @q > 0);
		my $key = random_hex(32);
		return undef unless (defined $key);
		# another process may make it at the same time: one wins
		return undef if (db_exec("INSERT INTO settings (setting, value) " .
					 "VALUES ('approval_key', '$key') " .
					 "ON CONFLICT (setting) DO NOTHING") < 0);
	}
	write2log("approval: no usable approval_key in settings");
	return undef;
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
