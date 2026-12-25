# Sauron::CGI::Approvals.pm
#
package Sauron::CGI::Approvals;
require Exporter;
use CGI qw/:standard *table/;
use Sauron::DB;
use Sauron::CGIutil;
use Sauron::BackEnd;
use Sauron::Sauron;
use Sauron::Util;
use Sauron::Approval;
use Sauron::CGI::Utils;
use Sauron::SetupIO;
use HTML::Entities;
use strict;
use vars qw($VERSION @ISA @EXPORT);
use Sys::Syslog qw(:DEFAULT setlogsock);
eval { local $SIG{__WARN__} = sub {}; Sys::Syslog::setlogsock('unix') };

$VERSION = '$Id:$ ';

@ISA = qw(Exporter);
@EXPORT = qw(
	
);


sub write2log{
  my $msg       = shift;
  my $filename  = File::Basename::basename($0);

  Sys::Syslog::openlog($filename, "cons,pid", "debug");
  Sys::Syslog::syslog("info", encode_str("$msg"));
  Sys::Syslog::closelog();
} # End of write2log


sub _audit_user {
  my $user = ($main::state{user} ? $main::state{user} : 'unknown');
  return $user;
}

sub _example_code {
  my ($text) = @_;
  return '<code class="s-code">' . encode_entities($text) . '</code>';
}

sub _bool_to_icon {
  my ($value, $label) = @_;
  if ($value eq 't') {
    return '<span class="s-bool s-bool--yes" aria-label="' . encode_entities($label || 'Yes') . '" title="' . encode_entities($label || 'Yes') . '"></span>';
  } else {
    return '<span class="s-bool s-bool--no"  aria-label="' . encode_entities($label || 'No')  . '" title="' . encode_entities($label || 'No')  . '"></span>';
  }
}

my %match_mode_enum = (O=>'OR (any rule)', A=>'AND (all rules)');
my %level_type_enum = (O=>'OR (any approver)', A=>'AND (all approvers)');

my %policy_form = (
 data=>[
  {ftype=>0, name=>'Approval policy' },
  {ftype=>4, tag=>'id', name=>'Policy ID'},
  {ftype=>1, tag=>'name', name=>'Policy name', type=>'text', len=>60, maxlen=>200},
  {ftype=>3, tag=>'active', name=>'Active', type=>'enum', enum=>\%boolean_enum},
  {ftype=>3, tag=>'on_add', name=>'On add', type=>'enum', enum=>\%boolean_enum},
  {ftype=>3, tag=>'on_modify', name=>'On modify', type=>'enum', enum=>\%boolean_enum},
  {ftype=>3, tag=>'on_delete', name=>'On delete', type=>'enum', enum=>\%boolean_enum},
  {ftype=>3, tag=>'match_mode', name=>'Match mode', type=>'enum', enum=>\%match_mode_enum},
  {ftype=>1, tag=>'comment', name=>'Comments', type=>'text', len=>80, maxlen=>200, empty=>1, anchor=>1, whitesp=>'P'}
 ]
);

my %rule_form = (
 data=>[
  {ftype=>0, name=>'Approval rule' },
  {ftype=>4, tag=>'id', name=>'Rule ID'},
  {ftype=>4, tag=>'policy_id', name=>'Policy ID'},
  {ftype=>1, tag=>'record_types', name=>'Record types (CSV)', type=>'text', len=>40, maxlen=>200, empty=>1},
  {ftype=>1, tag=>'domain_regexp', name=>'Domain regexp', type=>'text', len=>60, maxlen=>200, empty=>1},
  {ftype=>1, tag=>'comment', name=>'Comments', type=>'text', len=>80, maxlen=>200, empty=>1, anchor=>1, whitesp=>'P'}
 ]
);

my %level_form = (
 data=>[
  {ftype=>0, name=>'Approval level' },
  {ftype=>4, tag=>'id', name=>'Level ID'},
  {ftype=>4, tag=>'policy_id', name=>'Policy ID'},
  {ftype=>1, tag=>'name', name=>'Level name', type=>'text', len=>60, maxlen=>200},
  {ftype=>1, tag=>'level_order', name=>'Order', type=>'int', len=>4},
  {ftype=>3, tag=>'level_type', name=>'Level type', type=>'enum', enum=>\%level_type_enum},
  {ftype=>1, tag=>'comment', name=>'Comments', type=>'text', len=>80, maxlen=>200, empty=>1, anchor=>1, whitesp=>'P'}
 ]
);

my %approver_form = (
 data=>[
  {ftype=>0, name=>'Approver' },
  {ftype=>4, tag=>'id', name=>'Approver ID'},
  {ftype=>4, tag=>'level_id', name=>'Level ID'},
  {ftype=>3, tag=>'user_id', name=>'User', type=>'enum', enum=>{}},
  {ftype=>1, tag=>'comment', name=>'Comments', type=>'text', len=>80, maxlen=>200, empty=>1, anchor=>1, whitesp=>'P'}
 ]
);

my $policy_delete_pending_count = 0;
my $policy_delete_request_count = 0;


sub menu_handler {
  my($state,$perms) = @_;
  my $sub = param('sub') || 'list_policies';
  my $zoneid = $state->{zoneid};
  my $selfurl = $state->{selfurl};

  # Require zone selection for approval management
  # Only list_policies can show cross-zone view for policy admins
  if ($zoneid <= 0 && $sub ne 'list_policies') {
    alert1('Zone selection required.');
    print p('Approval management requires a zone to be selected.');
    print p(a({-href=>"$selfurl?menu=zones"}, 'Select a zone'));
    return;
  }

  if ($sub eq 'list_policies') {
    _list_policies($zoneid, $selfurl);
  }
  elsif ($sub eq 'add_policy') {
    return unless _require_policy_admin();
    _add_policy($zoneid);
  }
  elsif ($sub eq 'edit_policy') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    $id = scalar param('ap_id') unless ($id > 0);
    _edit_policy($id);
  }
  elsif ($sub eq 'delete_policy') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    $id = scalar param('ap_id') unless ($id > 0);
    _delete_policy($id);
  }
  elsif ($sub eq 'rules') {
    _list_rules(scalar param('policy_id'));
  }
  elsif ($sub eq 'add_rule') {
    return unless _require_policy_admin();
    _add_rule(scalar param('policy_id'));
  }
  elsif ($sub eq 'edit_rule') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    my $policy_id = scalar param('policy_id');
    $id = scalar param('ar_id') unless ($id > 0);
    $policy_id = scalar param('ar_policy_id') unless ($policy_id > 0);
    _edit_rule($id, $policy_id);
  }
  elsif ($sub eq 'delete_rule') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    my $policy_id = scalar param('policy_id');
    $id = scalar param('ar_id') unless ($id > 0);
    $policy_id = scalar param('ar_policy_id') unless ($policy_id > 0);
    _delete_rule($id, $policy_id);
  }
  elsif ($sub eq 'levels') {
    _list_levels(scalar param('policy_id'));
  }
  elsif ($sub eq 'add_level') {
    return unless _require_policy_admin();
    _add_level(scalar param('policy_id'));
  }
  elsif ($sub eq 'edit_level') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    my $policy_id = scalar param('policy_id');
    $id = scalar param('al_id') unless ($id > 0);
    $policy_id = scalar param('al_policy_id') unless ($policy_id > 0);
    _edit_level($id, $policy_id);
  }
  elsif ($sub eq 'delete_level') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    my $policy_id = scalar param('policy_id');
    $id = scalar param('al_id') unless ($id > 0);
    $policy_id = scalar param('al_policy_id') unless ($policy_id > 0);
    _delete_level($id, $policy_id);
  }
  elsif ($sub eq 'approvers') {
    _list_approvers(scalar param('level_id'));
  }
  elsif ($sub eq 'add_approver') {
    return unless _require_policy_admin();
    _add_approver(scalar param('level_id'));
  }
  elsif ($sub eq 'delete_approver') {
    return unless _require_policy_admin();
    my $id = scalar param('id');
    my $level_id = scalar param('level_id');
    $id = scalar param('aa_id') unless ($id > 0);
    $level_id = scalar param('aa_level_id') unless ($level_id > 0);
    _delete_approver($id, $level_id);
  }
  elsif ($sub eq 'Edit') {
    return unless _require_policy_admin();
    if (param('ap_id')) {
      _edit_policy(scalar param('ap_id'));
    } elsif (param('ar_id')) {
      _edit_rule(scalar param('ar_id'), scalar param('ar_policy_id'));
    } elsif (param('al_id')) {
      _edit_level(scalar param('al_id'), scalar param('al_policy_id'));
    } else {
      _list_policies($zoneid, $selfurl);
    }
  }
  elsif ($sub eq 'Delete') {
    return unless _require_policy_admin();
    if (param('ap_id')) {
      _delete_policy(scalar param('ap_id'));
    } elsif (param('ar_id')) {
      _delete_rule(scalar param('ar_id'), scalar param('ar_policy_id'));
    } elsif (param('al_id')) {
      _delete_level(scalar param('al_id'), scalar param('al_policy_id'));
    } elsif (param('aa_id')) {
      _delete_approver(scalar param('aa_id'), scalar param('aa_level_id'));
    } else {
      _list_policies($zoneid, $selfurl);
    }
  }
  elsif ($sub eq 'pending') {
    _list_pending($zoneid, $selfurl);
  }
  elsif ($sub eq 'all_requests') {
    _list_all_requests($zoneid, $selfurl);
  }
  elsif ($sub eq 'show_request') {
    _show_request(scalar param('req_id'), $zoneid, $selfurl);
  }
  elsif ($sub eq 'approve_action') {
    my $req_id = scalar param('req_id');
    my $action = lc(scalar param('action') || '');  # Convert to lowercase
    my $reason = scalar param('decision_reason') || '';
    _process_approval_action($req_id, $action, $reason, $selfurl);
  }
  else {
    _list_policies($zoneid, $selfurl);
  }
}


# ---- UI helpers -------------------------------------------------------

sub _require_policy_admin {
  return 1 if (_is_policy_admin());
  alert1("Access denied: approval policy admin rights required.");
  return 0;
}

sub _is_policy_admin {
  return 1 if (check_perms('level', $main::ALEVEL_APPROVAL_ADMIN, 1) == 0);
  return 1 if (check_perms('zone', 'A', 1) == 0);
  return 0;
}

# _may_admin_policy($sql, $id) -> 1 when the current user may change the
# policy that $sql (selecting its policy id by $id) finds: approval
# admins (ALEVEL_APPROVAL_ADMIN) and superusers any policy, zone admins
# only a policy of the selected zone. 0 otherwise, also when the query
# fails or finds nothing (a crafted id of another zone's level, rule or
# approver).
sub _may_admin_policy {
  my ($sql, $id) = @_;
  my @q;

  return 0 unless (defined $id && $id =~ /^\d+$/ && $id > 0);
  if (db_query($sql, \@q, int($id)) < 0) {
    write2log("approval policy admin check failed: " . db_lasterrormsg());
    return 0;
  }
  return 0 unless (@q > 0 && defined $q[0][0]);
  return 1 if (check_perms('level', $main::ALEVEL_APPROVAL_ADMIN, 1) == 0);
  return 0 unless (defined $main::state{zoneid} &&
                   $q[0][0] == $main::state{zoneid});
  return (check_perms('zone', 'A', 1) == 0 ? 1 : 0);
}

my $POLICY_OF_POLICY =
  "SELECT zone_id FROM approval_policies WHERE id = \$1";
my $POLICY_OF_RULE =
  "SELECT p.zone_id FROM approval_rules r JOIN approval_policies p " .
  "ON p.id = r.policy_id WHERE r.id = \$1";
my $POLICY_OF_LEVEL =
  "SELECT p.zone_id FROM approval_levels l JOIN approval_policies p " .
  "ON p.id = l.policy_id WHERE l.id = \$1";
my $POLICY_OF_APPROVER =
  "SELECT p.zone_id FROM approval_level_approvers a " .
  "JOIN approval_levels l ON l.id = a.level_id " .
  "JOIN approval_policies p ON p.id = l.policy_id WHERE a.id = \$1";

sub _get_level_name {
  my ($policy_id, $level_order, $cache_ref) = @_;
  my @lvl;
  my $key;

  return '' unless ($policy_id > 0 && defined $level_order);
  $key = int($policy_id) . ':' . $level_order;

  if (defined $cache_ref && ref($cache_ref) eq 'HASH' && exists $cache_ref->{$key}) {
    return $cache_ref->{$key};
  }

  db_query("SELECT name FROM approval_levels WHERE policy_id = \$1 AND level_order = \$2",
           \@lvl, int($policy_id), $level_order);

  my $name = (@lvl > 0 && defined $lvl[0][0] ? $lvl[0][0] : '');
  if (defined $cache_ref && ref($cache_ref) eq 'HASH') {
    $cache_ref->{$key} = $name;
  }
  return $name;
}

sub _format_level_display {
  my ($level_order, $level_name) = @_;
  # NULL: the request has no level (its policy has none)
  my $display = encode_entities(defined $level_order ? "$level_order" : '-');

  if (defined $level_name && $level_name ne '') {
    $display .= ' (' . encode_entities($level_name) . ')';
  }

  return $display;
}

# _is_user_approver_for_request(req_id) - Check if current logged-in user is an approver
sub _is_user_approver_for_request {
  my ($req_id) = @_;
  my $current_user_id;
  
  return 0 unless (defined $req_id && $req_id > 0);
  return 0 unless (defined $main::state{uid});
  $current_user_id = $main::state{uid};
  
  # Superusers can always approve requests
  return 1 if ($main::state{superuser} eq 'yes');
  
  # an approver of the level the request waits at (or of the level that
  # approved it last, see user_may_decide())
  return user_may_decide($req_id, $current_user_id, 0);
}

sub _can_view_request {
  my ($selected_zone_id, $request_zone_id) = @_;

  return 1 if ($main::state{superuser} eq 'yes');
  return 0 unless ($selected_zone_id > 0 && $request_zone_id > 0);
  return 0 unless ($selected_zone_id == $request_zone_id);

  return (check_perms('zone', 'R', 1) == 0 ? 1 : 0);
}

sub _list_policies {
  my ($zoneid, $selfurl) = @_;
  my (@q, @qa, $qsql, $msg);
  my $is_admin = _is_policy_admin();
  my %zone_names = (); # Cache for zone names

  print h2('Approval policies');
  
  if ($zoneid > 0) {
    if ($is_admin) {
      print p, a({-href=>"$selfurl?menu=approvals&sub=add_policy"}, 'Add policy');
      print p("How to configure approvals: 1) create policy, 2) add rule(s), 3) add level(s), 4) add approver(s) to each level.");
    }
    db_query("SELECT id, zone_id, name, active, on_add, on_modify, on_delete, match_mode " .
             "FROM approval_policies WHERE zone_id = " . int($zoneid) . " ORDER BY name",
             \@q);
    db_query("SELECT id FROM approval_policies ORDER BY id", \@qa);
    if (@q == 0 && @qa > 0) {
      $msg = "No policies for current zone. Policies exist in other zones.";
      warning1($msg);
    }
  } else {
    # No zone selected - show cross-zone policy view for admins only
    if (!$is_admin) {
      print p('Zone selection is required to manage approvals.');
      print p(a({-href=>"$selfurl?menu=zones"}, 'Select a zone'));
      return;
    }
    db_query("SELECT id, zone_id, name, active, on_add, on_modify, on_delete, match_mode " .
             "FROM approval_policies ORDER BY zone_id, name", \@q);
    warning1('Zone is not selected. Showing policies from all zones (admin view only).');
    
    # Load zone names for displaying instead of IDs
    my @zone_ids;
    for my $row (@q) {
      push @zone_ids, $row->[1]; # zone_id is at index 1
    }
    if (@zone_ids > 0) {
      my @zone_rows;
      my $zone_ids_str = join(',', grep { $_ > 0 } @zone_ids);
      if ($zone_ids_str) {
        db_query("SELECT id, name FROM zones WHERE id IN ($zone_ids_str)", \@zone_rows);
        for my $z (@zone_rows) {
          $zone_names{$z->[0]} = $z->[1];
        }
      }
    }
  }

  print '<table class="s-list">', "\n";
  my @headers;
  if ($zoneid > 0) {
    @headers = qw(Name Active Add Modify Delete Match View);
  } else {
    @headers = qw(Zone Name Active Add Modify Delete Match View);
  }
  push @headers, 'Edit' if $is_admin;
  print '<tr class="s-list__head">',
        (join("", map { "<th>$_</th>" } @headers)),
        "</tr>\n";
  for my $i (0..$#q) {
    my ($id, $zid, $name, $active, $on_add, $on_mod, $on_del, $match_mode) = @{$q[$i]};
    
    # Map single-letter values to human-readable format (with emoji icons)
    my $active_display = _bool_to_icon($active, 'Active');
    my $on_add_display = _bool_to_icon($on_add, 'On add');
    my $on_mod_display = _bool_to_icon($on_mod, 'On modify');
    my $on_del_display = _bool_to_icon($on_del, 'On delete');
    my $match_display = ($match_mode eq 'A') ? 'AND' : 'OR';
    
    print '<tr class="s-list__row">', "\n";
    if ($zoneid == 0) {
      # Show zone name when no zone is selected
      my $zone_name = $zone_names{$zid} || "Zone $zid";
      print "  <td>" . encode_entities($zone_name) . "</td>\n";
    }
    print "  <td>" . encode_entities($name || '') . "</td>\n";
    print "  <td>$active_display</td>\n";
    print "  <td>$on_add_display</td>\n";
    print "  <td>$on_mod_display</td>\n";
    print "  <td>$on_del_display</td>\n";
    print "  <td>$match_display</td>\n";
    
    # View links (Rules and Levels) for all users
    my $view_actions = join(' ',
      a({-href=>"$selfurl?menu=approvals&sub=rules&policy_id=$id"}, 'Rules'),
      a({-href=>"$selfurl?menu=approvals&sub=levels&policy_id=$id"}, 'Levels')
    );
    print "  <td>$view_actions</td>\n";
    
    if ($is_admin) {
      my $edit_actions = join(' ',
        a({-href=>"$selfurl?menu=approvals&sub=edit_policy&id=$id"}, 'Edit'),
        a({-href=>"$selfurl?menu=approvals&sub=delete_policy&id=$id"}, 'Delete')
      );
      print "  <td>$edit_actions</td>\n";
    }
    print "</TR>\n";
  }
  print "</TABLE>\n";
}

sub _add_policy {
  my ($zoneid) = @_;
  my %data = (zone_id => $zoneid, active => 't', on_modify => 't', match_mode => 'O');
  my $res = add_magic('add_policy','Policy','approvals',\%policy_form,\&add_policy,\%data);
  if ($res > 0) {
    print p, a({-href=>"?menu=approvals"}, 'Back to policies');
  }
}

sub _edit_policy {
  my ($id) = @_;
  my $res = edit_magic('ap','Policy','approvals',\%policy_form,\&get_policy,\&update_policy,$id);
  if ($res > 0) {
    print p, a({-href=>"?menu=approvals"}, 'Back to policies');
  }
}

sub _policy_delete_error_text {
  my ($res) = @_;

  if ($res == -11) {
    return "Policy cannot be deleted: $policy_delete_pending_count pending request(s) still use this policy. Resolve or cancel active requests first.";
  }

  if ($res == -12) {
    return "Policy cannot be deleted: $policy_delete_request_count request(s) still reference this policy.";
  }

  if ($res == -2) {
    my $dbmsg = db_lasterrormsg();
    return $dbmsg if (defined $dbmsg && $dbmsg ne '');
  }

  return '';
}

sub _delete_policy {
  my ($id) = @_;
  my $res = delete_magic('ap','Policy','approvals',\%policy_form,
                         \&get_policy,\&delete_policy,$id,
                         \&_policy_delete_error_text);
  if ($res > 0) {
    print p, a({-href=>"?menu=approvals"}, 'Back to policies');
  }
}

sub _list_rules {
  my ($policy_id) = @_;
  my (@q, $is_admin);
  $is_admin = _is_policy_admin();

  print h2('Approval rules');
  print p('Rule match behavior: empty field means any value.');
  print p("Domain regexp examples: " . _example_code('^www\\.') . ', ' . _example_code('^(host|srv)\\d+\\.'));
  print p("Record types examples: " . _example_code('1,6') . ', ' . _example_code('HOST,A,AAAA') . ', ' . _example_code('re:^(A|AAAA|HOST)$'));
  print p('Supported symbolic names: HOST, DELEGATION, MX, ALIAS/CNAME, GLUE, SRV, DHCP, SSHFP, TLSA, TXT, NAPTR, CAA, RESERVATION, A, AAAA.');
  if ($is_admin) {
    print p, a({-href=>"?menu=approvals&sub=add_rule&policy_id=$policy_id"}, 'Add rule');
  }

  db_query("SELECT id, record_types, domain_regexp, comment " .
           "FROM approval_rules WHERE policy_id = " . int($policy_id) . " ORDER BY id",
           \@q);

  print '<table class="s-list">', "\n";
  my @headers = ('Record types', 'Domain regexp', 'Comment');
  push @headers, 'Actions' if $is_admin;
  print '<tr class="s-list__head">', (join("", map { "<th>$_</th>" } @headers)), "</tr>\n";
  for my $i (0..$#q) {
    my ($id, $types, $re, $comment) = @{$q[$i]};
    print '<tr class="s-list__row">', "\n";
    print "  <td>" . encode_entities($types || '') . "</td>\n";
    print "  <td>" . encode_entities($re || '') . "</td>\n";
    print "  <td>" . encode_entities($comment || '') . "</td>\n";
    if ($is_admin) {
      my $actions = join(' ',
        a({-href=>"?menu=approvals&sub=edit_rule&id=$id&policy_id=$policy_id"}, 'Edit'),
        a({-href=>"?menu=approvals&sub=delete_rule&id=$id&policy_id=$policy_id"}, 'Delete')
      );
      print "  <td>$actions</td>\n";
    }
    print "</TR>\n";
  }
  print "</TABLE>\n";
}

sub _add_rule {
  my ($policy_id) = @_;
  $policy_id = scalar param('policy_id') unless ($policy_id > 0);
  my %data = (policy_id => $policy_id);
  print p('Rule match behavior: empty field means any value.');
  print p("Domain regexp examples: " . _example_code('^www\\.') . ', ' . _example_code('^(host|srv)\\d+\\.'));
  print p("Record types examples: " . _example_code('1,6') . ', ' . _example_code('HOST,A,AAAA') . ', ' . _example_code('re:^(A|AAAA|HOST)$'));
  print p('Supported symbolic names: HOST, DELEGATION, MX, ALIAS/CNAME, GLUE, SRV, DHCP, SSHFP, TLSA, TXT, NAPTR, CAA, RESERVATION, A, AAAA.');
  my $res = add_magic('add_rule','Rule','approvals',\%rule_form,\&add_rule,\%data);
  if ($res > 0) {
    # Re-load policy_id from parameter after POST
    $policy_id = scalar param('policy_id') unless ($policy_id > 0);
    print p, a({-href=>"?menu=approvals&sub=rules&policy_id=$policy_id"}, 'Back to rules');
  }
}

sub _edit_rule {
  my ($id, $policy_id) = @_;
  print p('Rule match behavior: empty field means any value.');
  print p("Domain regexp examples: " . _example_code('^www\\.') . ', ' . _example_code('^(host|srv)\\d+\\.'));
  print p("Record types examples: " . _example_code('1,6') . ', ' . _example_code('HOST,A,AAAA') . ', ' . _example_code('re:^(A|AAAA|HOST)$'));
  print p('Supported symbolic names: HOST, DELEGATION, MX, ALIAS/CNAME, GLUE, SRV, DHCP, SSHFP, TLSA, TXT, NAPTR, CAA, RESERVATION, A, AAAA.');
  my $res = edit_magic('ar','Rule','approvals',\%rule_form,\&get_rule,\&update_rule,$id);
  if ($res > 0) {
    # Load policy_id from DB if not provided
    unless ($policy_id > 0) {
      my @q;
      db_query("SELECT policy_id FROM approval_rules WHERE id = " . int($id), \@q);
      $policy_id = $q[0][0] if (@q > 0);
    }
    print p, a({-href=>"?menu=approvals&sub=rules&policy_id=$policy_id"}, 'Back to rules');
  }
}

sub _delete_rule {
  my ($id, $policy_id) = @_;
  my $res = delete_magic('ar','Rule','approvals',\%rule_form,\&get_rule,\&delete_rule,$id);
  if ($res > 0) {
    # Load policy_id from DB if not provided
    unless ($policy_id > 0) {
      my @q;
      db_query("SELECT policy_id FROM approval_rules WHERE id = " . int($id), \@q);
      $policy_id = $q[0][0] if (@q > 0);
    }
    print p, a({-href=>"?menu=approvals&sub=rules&policy_id=$policy_id"}, 'Back to rules');
  }
}

sub _list_levels {
  my ($policy_id) = @_;
  my (@q, @u, $is_admin);
  $is_admin = _is_policy_admin();

  print h2('Approval levels');
  if ($is_admin) {
    print p, a({-href=>"?menu=approvals&sub=add_level&policy_id=$policy_id"}, 'Add level');
  }

  db_query("SELECT id, level_order, name, level_type FROM approval_levels " .
           "WHERE policy_id = " . int($policy_id) . " ORDER BY level_order",
           \@q);

  print '<table class="s-list">', "\n";
  my @headers = qw(Order Name Type Approvers);
  push @headers, 'Actions' if $is_admin;
  print '<tr class="s-list__head">', (join("", map { "<th>$_</th>" } @headers)), "</tr>\n";
  
  for my $i (0..$#q) {
    my ($id, $order, $name, $type) = @{$q[$i]};
    
    # Map type to description
    my $type_desc = ($type eq 'A') ? 'AND (all approvers)' : 'OR (any approver)';
    
    # Get approvers for this level with name and email
    db_query("SELECT u.username, u.name FROM approval_level_approvers a, users u " .
             "WHERE a.level_id = " . int($id) . " AND a.user_id = u.id ORDER BY u.username",
             \@u);
    
    my @approver_list = ();
    for my $approver (@u) {
      my ($username, $fullname) = @{$approver};
      if ($fullname && $fullname ne '') {
        push @approver_list, encode_entities("$fullname ($username)");
      } else {
        push @approver_list, encode_entities($username);
      }
    }
    
    # First row with level info
    my $rowspan = scalar(@approver_list) || 1;  # At least 1 row even with no approvers
    print '<tr class="s-list__row">', "\n";
    print "  <td rowspan=$rowspan>$order</td>\n";
    print "  <td rowspan=$rowspan>" . encode_entities($name || '') . "</td>\n";
    print "  <td rowspan=$rowspan>$type_desc</td>\n";
    if (@approver_list) {
      print "  <td>" . $approver_list[0] . "</td>\n";
    } else {
      print "  <td><em>(none)</em></td>\n";
    }
    
    if ($is_admin) {
      my $actions = join(' ',
        a({-href=>"?menu=approvals&sub=edit_level&id=$id&policy_id=$policy_id"}, 'Edit'),
        a({-href=>"?menu=approvals&sub=delete_level&id=$id&policy_id=$policy_id"}, 'Delete'),
        a({-href=>"?menu=approvals&sub=approvers&level_id=$id"}, 'Approvers')
      );
      print "  <td rowspan=$rowspan>$actions</td>\n";
    }
    print "</TR>\n";
    
    # Additional rows for remaining approvers
    for my $j (1..$#approver_list) {
      print '<tr class="s-list__row">', "\n";
      print "  <td>" . $approver_list[$j] . "</td>\n";
      print "</TR>\n";
    }
  }
  
  print "</TABLE>\n";
}

sub _add_level {
  my ($policy_id) = @_;
  $policy_id = scalar param('policy_id') unless ($policy_id > 0);
  my %data = (policy_id => $policy_id, level_order => 1, level_type => 'O');
  my $res = add_magic('add_level','Level','approvals',\%level_form,\&add_level,\%data);
  if ($res > 0) {
    # Re-load policy_id from parameter after POST
    $policy_id = scalar param('policy_id') unless ($policy_id > 0);
    print p, a({-href=>"?menu=approvals&sub=levels&policy_id=$policy_id"}, 'Back to levels');
  }
}

sub _edit_level {
  my ($id, $policy_id) = @_;
  my $res = edit_magic('al','Level','approvals',\%level_form,\&get_level,\&update_level,$id);
  if ($res > 0) {
    # Load policy_id from DB if not provided
    unless ($policy_id > 0) {
      my @q;
      db_query("SELECT policy_id FROM approval_levels WHERE id = " . int($id), \@q);
      $policy_id = $q[0][0] if (@q > 0);
    }
    print p, a({-href=>"?menu=approvals&sub=levels&policy_id=$policy_id"}, 'Back to levels');
  }
}

sub _delete_level {
  my ($id, $policy_id) = @_;
  my $res = delete_magic('al','Level','approvals',\%level_form,\&get_level,\&delete_level,$id);
  if ($res > 0) {
    # Load policy_id from DB if not provided
    unless ($policy_id > 0) {
      my @q;
      db_query("SELECT policy_id FROM approval_levels WHERE id = " . int($id), \@q);
      $policy_id = $q[0][0] if (@q > 0);
    }
    print p, a({-href=>"?menu=approvals&sub=levels&policy_id=$policy_id"}, 'Back to levels');
  }
}

sub _list_approvers {
  my ($level_id) = @_;
  my (@q, $is_admin);
  $is_admin = _is_policy_admin();

  print h2('Approvers');
  print p('Approvers assigned here are the users who receive approval emails for this level.');
  if ($is_admin) {
    print p, a({-href=>"?menu=approvals&sub=add_approver&level_id=$level_id"}, 'Add approver');
  }

  db_query("SELECT a.id, u.username, u.name, a.comment " .
           "FROM approval_level_approvers a, users u " .
           "WHERE a.level_id = " . int($level_id) . " AND a.user_id = u.id ORDER BY u.username",
           \@q);

  print '<table class="s-list">', "\n";
  my @headers = qw(User Name Comment);
  push @headers, 'Actions' if $is_admin;
  print '<tr class="s-list__head">', (join("", map { "<th>$_</th>" } @headers)), "</tr>\n";
  for my $i (0..$#q) {
    my ($id, $username, $name, $comment) = @{$q[$i]};
    print '<tr class="s-list__row">', "\n";
    print "  <td>" . encode_entities($username || '') . "</td>\n";
    print "  <td>" . encode_entities($name || '') . "</td>\n";
    print "  <td>" . encode_entities($comment || '') . "</td>\n";
    if ($is_admin) {
      my $actions = a({-href=>"?menu=approvals&sub=delete_approver&id=$id&level_id=$level_id"}, 'Delete');
      print "  <td>$actions</td>\n";
    }
    print "</TR>\n";
  }
  print "</TABLE>\n";
}

sub _get_level_approvers {
  my ($level_id, $users, $lst) = @_;
  my @q;

  undef @{$lst};
  undef %{$users};

  push @{$lst}, -1;
  $users->{-1} = '--None--';

  db_query(
    "SELECT u.id, u.username || ' - ' || COALESCE(u.name, '') " .
    "FROM users u " .
    "JOIN (" .
      "SELECT ur.ref AS user_id " .
      "FROM approval_levels al, approval_policies ap, zones z, user_rights ur " .
      "WHERE al.id = " . int($level_id) . " " .
      "AND al.policy_id = ap.id " .
      "AND ap.zone_id = z.id " .
      "AND ur.type = 2 AND ur.rtype = 2 AND ur.rref = z.id " .
      "UNION " .
      "SELECT ur_members.ref AS user_id " .
      "FROM approval_levels al, approval_policies ap, zones z, user_rights ur_zone, user_rights ur_members " .
      "WHERE al.id = " . int($level_id) . " " .
      "AND al.policy_id = ap.id " .
      "AND ap.zone_id = z.id " .
      "AND ur_zone.type = 1 AND ur_zone.rtype = 2 AND ur_zone.rref = z.id " .
      "AND ur_members.type = 2 AND ur_members.rtype = 0 AND ur_members.rref = ur_zone.ref" .
    ") eligible ON eligible.user_id = u.id " .
    "WHERE (COALESCE(u.expiration, 0) <= 0 OR COALESCE(u.expiration, 0) > extract(epoch from now())) " .
    "AND lower(COALESCE(u.password, '')) !~ '^locked:' " .
    "AND u.id NOT IN (SELECT user_id FROM approval_level_approvers WHERE level_id = " . int($level_id) . ") " .
    "ORDER BY u.id",
    \@q
  );

  for my $row (@q) {
    push @{$lst}, $row->[0];
    $users->{$row->[0]} = $row->[1];
  }
}

sub _add_approver {
  my ($level_id) = @_;
  # Fallback for POST re-edit: level_id comes from hidden field
  $level_id = int(scalar param('add_approver_level_id')) unless ($level_id > 0);
  
  my (%users, @lst);
  _get_level_approvers($level_id, \%users, \@lst);

  # Create local form definition with dynamically populated enum
  my %local_approver_form = (
    data => [
      {ftype=>0, name=>'Approver' },
      {ftype=>4, tag=>'id', name=>'Approver ID'},
      {ftype=>4, tag=>'level_id', name=>'Level ID'},
      {ftype=>3, tag=>'user_id', name=>'User', type=>'enum', enum=>\%users},
      {ftype=>1, tag=>'comment', name=>'Comments', type=>'text', len=>80, maxlen=>200, empty=>1, anchor=>1, whitesp=>'P'}
    ]
  );

  my %data = (level_id => $level_id);
  my $res = add_magic('add_approver','Approver','approvals',\%local_approver_form,\&add_approver,\%data);
  if ($res > 0) {
    # Re-load level_id from parameter after POST
    $level_id = int(scalar param('add_approver_level_id')) unless ($level_id > 0);
    print p, a({-href=>"?menu=approvals&sub=approvers&level_id=$level_id"}, 'Back to approvers');
  }
}

sub _delete_approver {
  my ($id, $level_id) = @_;
  my $res = delete_magic('aa','Approver','approvals',\%approver_form,\&get_approver,\&delete_approver,$id);
  if ($res > 0) {
    # Load level_id from DB if not provided
    unless ($level_id > 0) {
      my @q;
      db_query("SELECT level_id FROM approval_level_approvers WHERE id = " . int($id), \@q);
      $level_id = $q[0][0] if (@q > 0);
    }
    print p, a({-href=>"?menu=approvals&sub=approvers&level_id=$level_id"}, 'Back to approvers');
  }
}

sub _list_pending {
  my ($zoneid, $selfurl) = @_;
  my @q;
  my @policies;
  my %user_cache;
  my %policy_cache;
  my %level_name_cache;
  my %op_name = ('A' => 'Add', 'M' => 'Modify', 'D' => 'Delete');

  print h2('Pending approvals');
  @q = get_zone_pending_requests($zoneid);
  
  # Load policies for zone to get policy_id -> level_id mapping
  db_query("SELECT id FROM approval_policies WHERE zone_id = \$1", \@policies, $zoneid);

  print '<table class="s-list">', "\n";
  print '<tr class="s-list__head"><th>Request ID</th><th>Domain / Record</th><th>Requestor</th><th>Operation</th><th>Level</th><th>Created</th></tr>', "\n";
  for my $i (0..$#q) {
    my ($id, $req_id, $req_email, $op, $status, $level, $cdate, $change_data, $policy_id) = @{$q[$i]};
    my $level_name = _get_level_name($policy_id, $level, \%level_name_cache);
    my $level_display = _format_level_display($level, $level_name);
    
    # Get requestor name
    my $req_name = '';
    if (!defined $user_cache{$req_id}) {
      my @usr;
      db_query("SELECT username FROM users WHERE id = \$1", \@usr, $req_id);
      $user_cache{$req_id} = (@usr > 0 ? $usr[0][0] : '?');
    }
    $req_name = $user_cache{$req_id};
    
    # Deserialize change_data to get domain and type
    my $domain = '?';
    my $type_name = '?';
    if (defined $change_data) {
      my $rec = approval_deserialize($change_data);
      if ($rec && ref($rec) eq 'HASH') {
        $domain = $rec->{domain} || '?';
        my $type = $rec->{type} || 0;
        my %type_names = (
          1 => 'Host (A/AAAA)', 2 => 'Delegation (NS)', 3 => 'Nameserver (MX)', 
          4 => 'Alias (CNAME)', 5 => 'Printer', 6 => 'Glue', 8 => 'SRV',
          9 => 'DHCP', 11 => 'SSHFP', 12 => 'TLSA', 13 => 'TXT', 
          14 => 'NAPTR', 15 => 'CAA', 101 => 'Reservation'
        );
        $type_name = $type_names{$type} || "Type $type";
      }
    }
    
    # Create request link
    my $request_link = "<a href=\"$selfurl?menu=approvals&sub=show_request&req_id=$id\">$id</a>";
    
    # Create level link to Approval Levels if policy_id exists
    my $level_link = $level_display;
    if ($policy_id > 0) {
      $level_link = "<a href=\"$selfurl?menu=approvals&sub=levels&policy_id=$policy_id\">$level_display</a>";
    }
    
    print '<tr class="s-list__row">', "\n";
    print "  <td>$request_link</td>\n";
    print "  <td>" . encode_entities($domain) . " (" . encode_entities($type_name) . ")</td>\n";
    print "  <td>" . encode_entities($req_name) . " (" . encode_entities($req_email || '') . ")</td>\n";
    print "  <td>" . encode_entities($op_name{$op} || $op) . "</td>\n";
    print "  <td>$level_link</td>\n";
    print "  <td>$cdate</td>\n";
    print "</TR>\n";
  }
  print "</TABLE>\n";
}

sub _list_all_requests {
  my ($zoneid, $selfurl) = @_;
  my @q;
  my %user_cache;
  my %level_name_cache;
  my %status_name = ('P' => 'Pending', 'A' => 'Approved', 'R' => 'Rejected');
  my %op_name = ('A' => 'Add', 'M' => 'Modify', 'D' => 'Delete');

  print h2('All DNS change requests');
  
  # Get ALL requests for the zone, regardless of status
  db_query("SELECT id, requestor_id, requestor_email, operation, status, current_level, " .
           "cdate, change_data, policy_id FROM dns_change_requests WHERE zone_id = \$1 " .
           "ORDER BY cdate DESC", \@q, $zoneid);

  if (@q == 0) {
    print "<p><em>No requests found.</em></p>\n";
    print "<p><a href=\"$selfurl?menu=approvals&sub=pending\">Back to Pending Approvals</a></p>\n";
    return;
  }

  print '<table class="s-list">', "\n";
  print '<tr class="s-list__head"><th>Request ID</th><th>Domain / Record</th><th>Requestor</th><th>Operation</th><th>Status</th><th>Level</th><th>Created</th></tr>', "\n";
  for my $i (0..$#q) {
    my ($id, $req_id, $req_email, $op, $status, $level, $cdate, $change_data, $policy_id) = @{$q[$i]};
    my $level_name = _get_level_name($policy_id, $level, \%level_name_cache);
    my $level_display = _format_level_display($level, $level_name);
    
    # Get requestor name
    my $req_name = '';
    if (!defined $user_cache{$req_id}) {
      my @usr;
      db_query("SELECT username FROM users WHERE id = \$1", \@usr, $req_id);
      $user_cache{$req_id} = (@usr > 0 ? $usr[0][0] : '?');
    }
    $req_name = $user_cache{$req_id};
    
    # Deserialize change_data to get domain and type
    my $domain = '?';
    my $type_name = '?';
    if (defined $change_data) {
      my $rec = approval_deserialize($change_data);
      if ($rec && ref($rec) eq 'HASH') {
        $domain = $rec->{domain} || '?';
        my $type = $rec->{type} || 0;
        my %type_names = (
          1 => 'Host (A/AAAA)', 2 => 'Delegation (NS)', 3 => 'Nameserver (MX)', 
          4 => 'Alias (CNAME)', 5 => 'Printer', 6 => 'Glue', 8 => 'SRV',
          9 => 'DHCP', 11 => 'SSHFP', 12 => 'TLSA', 13 => 'TXT', 
          14 => 'NAPTR', 15 => 'CAA', 101 => 'Reservation'
        );
        $type_name = $type_names{$type} || "Type $type";
      }
    }
    
    # Create request link
    my $request_link = "<a href=\"$selfurl?menu=approvals&sub=show_request&req_id=$id\">$id</a>";
    
    my %status_keys = (P => 'pending', A => 'approved', R => 'rejected');
    my $status_key     = $status_keys{$status} || 'pending';
    my $status_display = $status_name{$status}  || $status;

    print '<tr class="s-list__row" data-status="', $status_key, '">', "\n";
    print "  <td>$request_link</td>\n";
    print "  <td>" . encode_entities($domain) . " (" . encode_entities($type_name) . ")</td>\n";
    print "  <td>" . encode_entities($req_name) . " (" . encode_entities($req_email || '') . ")</td>\n";
    print "  <td>" . encode_entities($op_name{$op} || $op) . "</td>\n";
    print "  <td>" . encode_entities($status_display) . "</td>\n";
    print "  <td>$level_display</td>\n";
    print "  <td>$cdate</td>\n";
    print "</TR>\n";
  }
  print "</TABLE>\n";
  
  print "<p><a href=\"$selfurl?menu=approvals&sub=pending\">Back to Pending Approvals</a></p>\n";
}


# ---- DB helpers -------------------------------------------------------

sub get_policy {
  my ($id, $rec) = @_;
  my @q;
  db_query("SELECT id, zone_id, name, active, on_add, on_modify, on_delete, " .
           "match_mode, comment FROM approval_policies WHERE id = " . int($id),
           \@q);
  return -1 unless (@q > 0);
  ($rec->{id}, $rec->{zone_id}, $rec->{name}, $rec->{active}, $rec->{on_add},
   $rec->{on_modify}, $rec->{on_delete}, $rec->{match_mode}, $rec->{comment})
    = @{$q[0]};
  return 0;
}

sub add_policy {
  my ($rec) = @_;
  my $user = _audit_user();
  my $res = db_exec("INSERT INTO approval_policies " .
                    "(zone_id, name, active, on_add, on_modify, on_delete, match_mode, comment, cuser, muser) " .
                    "VALUES (" .
                    $rec->{zone_id} . "," .
                    db_encode_str($rec->{name}) . "," .
                    db_encode_str($rec->{active}) . "," .
                    db_encode_str($rec->{on_add}) . "," .
                    db_encode_str($rec->{on_modify}) . "," .
                    db_encode_str($rec->{on_delete}) . "," .
                    db_encode_str($rec->{match_mode}) . "," .
                    db_encode_str($rec->{comment}) . "," .
                    db_encode_str($user) . "," .
                    db_encode_str($user) . ") RETURNING id");
  return ($res < 0 ? -1 : db_lastid());
}

sub update_policy {
  my ($rec) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_POLICY, $rec->{id}));
  my $user = _audit_user();
  return db_exec("UPDATE approval_policies SET " .
                 "name=" . db_encode_str($rec->{name}) . ", " .
                 "active=" . db_encode_str($rec->{active}) . ", " .
                 "on_add=" . db_encode_str($rec->{on_add}) . ", " .
                 "on_modify=" . db_encode_str($rec->{on_modify}) . ", " .
                 "on_delete=" . db_encode_str($rec->{on_delete}) . ", " .
                 "match_mode=" . db_encode_str($rec->{match_mode}) . ", " .
                 "comment=" . db_encode_str($rec->{comment}) . ", " .
                 "mdate=CURRENT_TIMESTAMP, muser=" . db_encode_str($user) .
                 " WHERE id=" . int($rec->{id}));
}

sub delete_policy {
  my ($id) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_POLICY, $id));
  my $policy_id = int($id);
  my (@q, $res);

  $policy_delete_pending_count = 0;
  $policy_delete_request_count = 0;

  return -1 unless ($policy_id > 0);

  $res = db_query("SELECT count(*) FROM dns_change_requests " .
                  "WHERE policy_id = \$1 AND status = 'P'", \@q,
                  $policy_id);
  if ($res < 0) {
    write2log("delete_policy($policy_id): failed to count pending requests: " .
              db_lasterrormsg());
    return -2;
  }

  if (@q > 0) {
    $policy_delete_pending_count = int($q[0][0]);
    return -11 if ($policy_delete_pending_count > 0);
  }

  $res = db_query("SELECT count(*) FROM dns_change_requests " .
                  "WHERE policy_id = \$1", \@q, $policy_id);
  if ($res < 0) {
    write2log("delete_policy($policy_id): failed to count referencing requests: " .
              db_lasterrormsg());
    return -2;
  }

  if (@q > 0) {
    $policy_delete_request_count = int($q[0][0]);
    return -12 if ($policy_delete_request_count > 0);
  }

  return db_exec("DELETE FROM approval_policies WHERE id = " . int($policy_id));
}

sub get_rule {
  my ($id, $rec) = @_;
  my @q;
  db_query("SELECT id, policy_id, record_types, domain_regexp, comment " .
           "FROM approval_rules WHERE id = " . int($id), \@q);
  return -1 unless (@q > 0);
  ($rec->{id}, $rec->{policy_id}, $rec->{record_types}, $rec->{domain_regexp}, $rec->{comment})
    = @{$q[0]};
  return 0;
}

# _rule_regexp_error(rec) -> message or ''
# An approval rule with an invalid regexp would need approval for every
# change (check_approval_needed()): refuse to save it. Some patterns
# compile and fail only when matched ((?R), an unknown \p{...}), so the
# regexp is also matched as check_approval_needed() does (a sample name;
# an error reached only by other names is not found).
sub _rule_regexp_error {
  my ($rec) = @_;
  my $re = $rec->{domain_regexp};
  return "Invalid domain regexp" .
         ($@ =~ /^(.*?) at /s ? ": $1" : '')
    if (defined $re && $re ne '' &&
        !eval { my $m = ('www.example.com' =~ /$re/i); 1 });
  foreach my $t (split(/\s*,\s*/, $rec->{record_types} // '')) {
    next unless ($t =~ /^re:(.+)$/i);
    my $tre = $1;
    return "Invalid record types regexp '$t'" .
           ($@ =~ /^(.*?) at /s ? ": $1" : '')
      unless (eval { my $m = ('HOST' =~ /$tre/i); 1 });
  }
  return '';
}

sub add_rule {
  my ($rec) = @_;
  my $user = _audit_user();
  if (my $err = _rule_regexp_error($rec)) {
    alert1($err);
    return -1;
  }
  my $policy_id = int($rec->{policy_id});
  $policy_id = int(scalar param('policy_id')) unless ($policy_id > 0);
  $policy_id = int(scalar param('add_rule_policy_id')) unless ($policy_id > 0);
  return -1 unless ($policy_id > 0);
  return -1 unless (_may_admin_policy($POLICY_OF_POLICY, $policy_id));

  my $res = db_exec("INSERT INTO approval_rules " .
                    "(policy_id, record_types, domain_regexp, comment, cuser, muser) " .
                    "VALUES (" .
                    $policy_id . "," .
                    db_encode_str($rec->{record_types}) . "," .
                    db_encode_str($rec->{domain_regexp}) . "," .
                    db_encode_str($rec->{comment}) . "," .
                    db_encode_str($user) . "," .
                    db_encode_str($user) . ") RETURNING id");
  return ($res < 0 ? -1 : db_lastid());
}

sub update_rule {
  my ($rec) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_RULE, $rec->{id}));
  my $user = _audit_user();
  if (my $err = _rule_regexp_error($rec)) {
    alert1($err);
    return -1;
  }

  return db_exec("UPDATE approval_rules SET " .
                 "record_types=" . db_encode_str($rec->{record_types}) . ", " .
                 "domain_regexp=" . db_encode_str($rec->{domain_regexp}) . ", " .
                 "comment=" . db_encode_str($rec->{comment}) . ", " .
                 "mdate=CURRENT_TIMESTAMP, muser=" . db_encode_str($user) .
                 " WHERE id=" . int($rec->{id}));
}

sub delete_rule {
  my ($id) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_RULE, $id));
  return db_exec("DELETE FROM approval_rules WHERE id = " . int($id));
}

sub get_level {
  my ($id, $rec) = @_;
  my @q;
  db_query("SELECT id, policy_id, level_order, level_type, name, comment " .
           "FROM approval_levels WHERE id = " . int($id), \@q);
  return -1 unless (@q > 0);
  ($rec->{id}, $rec->{policy_id}, $rec->{level_order}, $rec->{level_type}, $rec->{name}, $rec->{comment})
    = @{$q[0]};
  return 0;
}

sub add_level {
  my ($rec) = @_;
  my $user = _audit_user();
  my $policy_id = int($rec->{policy_id});
  my $level_order = int($rec->{level_order});

  $policy_id = int(scalar param('policy_id')) unless ($policy_id > 0);
  $policy_id = int(scalar param('add_level_policy_id')) unless ($policy_id > 0);
  return -1 unless ($policy_id > 0);
  return -1 unless (_may_admin_policy($POLICY_OF_POLICY, $policy_id));

  $level_order = 1 unless ($level_order > 0);

  my $res = db_exec("INSERT INTO approval_levels " .
                    "(policy_id, level_order, level_type, name, comment, cuser, muser) " .
                    "VALUES (" .
                    $policy_id . "," .
                    $level_order . "," .
                    db_encode_str($rec->{level_type}) . "," .
                    db_encode_str($rec->{name}) . "," .
                    db_encode_str($rec->{comment}) . "," .
                    db_encode_str($user) . "," .
                    db_encode_str($user) . ") RETURNING id");
  return -1 if ($res < 0);
  my $id = db_lastid();
  # waiting requests of the policy may wait at the new level now
  approval_levels_changed($policy_id);
  return $id;
}

sub update_level {
  my ($rec) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_LEVEL, $rec->{id}));
  my $user = _audit_user();
  my @old;
  db_query("SELECT policy_id FROM approval_levels WHERE id = " .
           int($rec->{id}), \@old);
  my $res = db_exec("UPDATE approval_levels SET " .
                 "level_order=" . int($rec->{level_order}) . ", " .
                 "level_type=" . db_encode_str($rec->{level_type}) . ", " .
                 "name=" . db_encode_str($rec->{name}) . ", " .
                 "comment=" . db_encode_str($rec->{comment}) . ", " .
                 "mdate=CURRENT_TIMESTAMP, muser=" . db_encode_str($user) .
                 " WHERE id=" . int($rec->{id}));
  # waiting requests follow the new order (or type) of the levels
  approval_levels_changed($old[0][0]) if ($res >= 0 && @old > 0);
  return $res;
}

sub delete_level {
  my ($id) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_LEVEL, $id));
  my @q;
  db_query("SELECT policy_id FROM approval_levels WHERE id = " . int($id), \@q);
  my $res = db_exec("DELETE FROM approval_levels WHERE id = " . int($id));
  # waiting requests of the deleted level move on to the next one
  approval_levels_changed($q[0][0]) if ($res >= 0 && @q > 0);
  return $res;
}

sub get_approver {
  my ($id, $rec) = @_;
  my @q;
  db_query("SELECT id, level_id, user_id, comment FROM approval_level_approvers WHERE id = " . int($id),
           \@q);
  return -1 unless (@q > 0);
  ($rec->{id}, $rec->{level_id}, $rec->{user_id}, $rec->{comment}) = @{$q[0]};
  return 0;
}

sub add_approver {
  my ($rec) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_LEVEL, $rec->{level_id}));
  my $user = _audit_user();
  my $res = db_exec("INSERT INTO approval_level_approvers (level_id, user_id, comment) " .
                    "VALUES (" .
                    int($rec->{level_id}) . "," .
                    int($rec->{user_id}) . "," .
                    db_encode_str($rec->{comment}) . ") RETURNING id");

  if ($res >= 0) {
    my $id = db_lastid();
    db_exec("UPDATE approval_level_approvers SET " .
            "mdate=CURRENT_TIMESTAMP, cuser=" . db_encode_str($user) . ", " .
            "muser=" . db_encode_str($user) . " WHERE id=" . int($id));
    # the new approver is asked for the requests waiting at the level
    _level_approvers_changed($rec->{level_id});
    return $id;
  }
  return -1;
}

sub delete_approver {
  my ($id) = @_;
  return -1 unless (_may_admin_policy($POLICY_OF_APPROVER, $id));
  my @q;
  db_query("SELECT level_id FROM approval_level_approvers WHERE id = " .
           int($id), \@q);
  my $res = db_exec("DELETE FROM approval_level_approvers WHERE id = " . int($id));
  # an AND level may approve a waiting request without this approver
  _level_approvers_changed($q[0][0]) if ($res >= 0 && @q > 0);
  return $res;
}

sub _level_approvers_changed {
  my ($level_id) = @_;
  my @q;
  db_query("SELECT policy_id FROM approval_levels WHERE id = " .
           int($level_id), \@q);
  approval_levels_changed($q[0][0]) if (@q > 0);
}

# Show approval request details
sub _show_request {
	my ($req_id, $zoneid, $selfurl) = @_;
	my (@req, @usr, @lvl, @tokens);
	my ($zone_id, $policy_id, $requestor_id, $requestor_email, $operation, 
	    $status, $current_level, $host_id, $change_data, $original_data,
	    $reason, $cdate);
	my %op_name = ('A' => 'Add', 'M' => 'Modify', 'D' => 'Delete');
	my %status_name = ('P' => 'Pending', 'A' => 'Approved', 'R' => 'Rejected');

	return unless (defined $req_id && $req_id > 0);

	# Get request details
	db_query("SELECT zone_id, policy_id, requestor_id, requestor_email, operation, " .
		 "status, current_level, host_id, change_data, original_data, " .
		 "reason, cdate " .
		 "FROM dns_change_requests WHERE id = \$1", \@req, $req_id);
	return unless (@req > 0);

	($zone_id, $policy_id, $requestor_id, $requestor_email, $operation, 
	 $status, $current_level, $host_id, $change_data, $original_data,
	 $reason, $cdate) = @{$req[0]};

  unless (_can_view_request($zoneid, $zone_id)) {
    alert1('Access Denied.');
    print p('This request is outside your current zone access.');
    print "<p><a href=\"$selfurl?menu=approvals&sub=pending\">Back to Pending Approvals</a></p>\n";
    return;
  }

	# the level it waits at, worked out as a decision does (the cached
	# current_level may be behind): shown, and what the form decides at
	my $seen_level = ($status eq 'P' ? request_waiting_level($req_id) : 0);
	if ($seen_level > 0) {
		my @lo;
		db_query("SELECT level_order FROM approval_levels WHERE id = \$1",
			 \@lo, $seen_level);
		$current_level = $lo[0][0] if (@lo > 0);
	}

	# Deserialize change_data
	my $rec = approval_deserialize($change_data);
	my $unreadable = !($rec && ref($rec) eq 'HASH');
	# still show the request, so that it can be rejected
	$rec = {} if ($unreadable);

	# Get requestor name
	db_query("SELECT username FROM users WHERE id = \$1", \@usr, $requestor_id);
	my $requestor_name = (@usr > 0 ? $usr[0][0] : '?');
  my $level_name = _get_level_name($policy_id, $current_level);
  my $current_level_display = _format_level_display($current_level, $level_name);

	# Map type
	my %type_names = (
		1 => 'Host (A/AAAA)', 2 => 'Delegation (NS)', 3 => 'Nameserver (MX)',
		4 => 'Alias (CNAME)', 5 => 'Printer', 6 => 'Glue', 8 => 'SRV',
		9 => 'DHCP', 11 => 'SSHFP', 12 => 'TLSA', 13 => 'TXT',
		14 => 'NAPTR', 15 => 'CAA', 101 => 'Reservation'
	);
	my $type_name = $type_names{$rec->{type} || 0} || "Type " . ($rec->{type} || 'unknown');

	print h2('Approval Request Details');
	alert1('The record data of this request cannot be read. ' .
	       'Reject it and submit the change again.') if ($unreadable);

	# Approval status drives both colour and an icon prefix in CSS, so the
	# meaning carries through to operators who can't tell tints apart.
	my %status_data = (
		'P' => 'pending',
		'A' => 'approved',
		'R' => 'rejected',
	);
	my $status_key = $status_data{$status} || 'pending';

	print '<section class="s-approval" data-status="', $status_key, '">';
	print '<table class="s-list s-approval__info">',
	      '<tr class="s-list__head"><th colspan="2">Request Information</th></tr>',
	      '<tr class="s-list__row"><td>Request ID:</td><td>', $req_id, '</td></tr>',
	      '<tr class="s-list__row"><td>Domain:</td><td>', encode_entities($rec->{domain} || '?'), '</td></tr>',
	      '<tr class="s-list__row"><td>Record Type:</td><td>', encode_entities($type_name), '</td></tr>',
	      '<tr class="s-list__row"><td>Operation:</td><td>', encode_entities($op_name{$operation} || $operation), '</td></tr>',
	      '<tr class="s-list__row"><td>Status:</td><td><span class="s-approval__badge">',
	      encode_entities($status_name{$status} || $status), '</span></td></tr>',
	      '<tr class="s-list__row"><td>Current Level:</td><td>', $current_level_display, '</td></tr>',
	      '<tr class="s-list__row"><td>Requestor:</td><td>',
	      encode_entities($requestor_name), ' (', encode_entities($requestor_email || ''), ')</td></tr>',
	      '<tr class="s-list__row"><td>Created:</td><td>', $cdate, '</td></tr>';
	if (defined $reason && $reason ne '') {
		print '<tr class="s-list__row"><td>Reason:</td><td>',
		      encode_entities($reason), '</td></tr>';
	}
	print "</table>\n";

	# Display record data in a structured format.
	print h3('Record Data');
	print '<table class="s-list s-approval__fields">';
	print '<tr class="s-list__head"><th colspan="2">Fields</th></tr>';

	my @fields = ('domain', 'type', 'ether', 'email', 'comment', 'info');
	for my $field (@fields) {
		next unless (defined $rec->{$field});
		next if ($field eq 'domain' || $field eq 'type'); # Already shown above
		my $val = $rec->{$field};
		next if (!defined $val || $val eq '');
		print '<tr class="s-list__row"><td>', encode_entities($field),
		      ':</td><td>', encode_entities($val), "</td></tr>\n";
	}

	# CNAME target; for a modify also the original one (e.g. alias move).
	if ($rec->{type} == 4 && defined $rec->{alias_d} && $rec->{alias_d} ne '') {
		my $orig = approval_deserialize($original_data);
		my $target = encode_entities($rec->{alias_d});
		$target = encode_entities($orig->{alias_d}) . ' --&gt; ' . $target
		  if ($operation eq 'M' && ref($orig) eq 'HASH' &&
		      defined $orig->{alias_d} && $orig->{alias_d} ne $rec->{alias_d});
		print '<tr class="s-list__row"><td>Alias for:</td><td>', $target,
		      "</td></tr>\n";
	}

	if (defined $rec->{ip} && ref($rec->{ip}) eq 'ARRAY' && @{$rec->{ip}} > 0) {
		print '<tr class="s-list__head"><th colspan="2">IP Addresses</th></tr>';
		for my $ip_entry (@{$rec->{ip}}) {
			if (ref($ip_entry) eq 'ARRAY' && @$ip_entry > 0) {
				print '<tr class="s-list__row"><td>IP:</td><td>',
				      encode_entities($ip_entry->[1]), "</td></tr>\n";
			}
		}
	}

	print "</table>\n";

	# Display approval history (previous decisions at this level)
	if ($status eq 'P') {
    db_query("SELECT t.id, t.user_id, t.decision, t.reason, t.decided_at, u.username, u.name " .
       "FROM dns_change_approvals t " .
			 "LEFT JOIN users u ON t.user_id = u.id " .
			 "WHERE t.request_id = \$1 AND t.level_id = " .
			 ($seen_level > 0 ? int($seen_level) :
			  "(SELECT id FROM approval_levels WHERE policy_id = \$2 " .
			  "AND level_order = \$3 ORDER BY id DESC LIMIT 1)") . " " .
			 "ORDER BY t.decided_at DESC", \@tokens, $req_id,
			 ($seen_level > 0 ? () : ($policy_id, $current_level)));
		
		if (@tokens > 0) {
			print h3('Approvals at current level');
			print '<table class="s-list s-approval__decisions">',
			      '<tr class="s-list__head">',
			      '<th>Approver</th><th>Decision</th>',
			      '<th>Reason</th><th>Decided</th></tr>';
			for my $t (@tokens) {
				my ($tid, $uid, $dec, $reason, $decided, $uname, $fname) = @$t;
				my $approver_display = $fname
					? encode_entities("$fname ($uname)")
					: encode_entities($uname || 'unknown');
				my $dec_key = (!defined $dec || $dec eq '') ? 'pending'
				            : ($dec eq 'A' ? 'approved' : 'rejected');
				my $dec_display = ucfirst($dec_key);
				print '<tr class="s-list__row" data-decision="', $dec_key, '">',
				      '<td>', $approver_display, '</td>',
				      '<td>', $dec_display, '</td>',
				      '<td>', encode_entities($reason || ''), '</td>',
				      '<td>', encode_entities($decided || ''), "</td></tr>\n";
			}
			print "</table>\n";
		}
	}

	# Display approval buttons only if request is pending AND current user is an approver
	if ($status eq 'P') {
		my $apply_failed = request_apply_failed($req_id);
		if ($apply_failed > 0) {
			alert1('The request is approved, but applying the change failed (see the Audit Log).');
		}
		if ($seen_level >= 0 && _is_user_approver_for_request($req_id)) {
			print p('<b>Approve</b> tries to apply the change again, ' .
				'<b>Reject</b> closes the request.')
			  if ($apply_failed > 0);
			print start_form(-method=>'POST', -action=>$selfurl),
			      hidden(-name=>'menu', -value=>'approvals', -override=>1),
			      hidden(-name=>'sub', -value=>'approve_action', -override=>1),
			      hidden(-name=>'req_id', -value=>$req_id, -override=>1),
			      # the level the decision is for
			      hidden(-name=>'level_id', -value=>$seen_level, -override=>1),
			      '<table class="s-form">',
			      '<tr class="s-form__section">',
			      '<th class="s-form__heading" colspan="2">Approval Action</th></tr>',
			      '<tr class="s-form__row">',
			      '<td class="s-form__label">Decision reason</td>',
			      '<td class="s-form__value">',
			      '<textarea name="decision_reason" id="decision_reason" ',
			      'rows="4" cols="70" maxlength="500" required></textarea>',
			      '<p class="s-form__hint">Required. Max 500 characters.</p>',
			      '</td></tr></table>',
			      '<div class="s-btn-group">',
			      '<input type="submit" name="action" value="Approve">',
			      '<input type="submit" name="action" value="Reject">',
			      '</div>',
			      end_form;
		} else {
			print h3('Approval Workflow');
			print "<p><b>You are not an approver for this request.</b> An approval notification has been sent to the assigned approvers.</p>\n";
		}
	}

	# Display audit log for this request
	print h3('Audit Log');
	my @audit_log;
	db_query("SELECT id, user_id, user_name, event, message, created_at " .
		 "FROM dns_change_audit_log WHERE request_id = \$1 " .
		 "ORDER BY id DESC", \@audit_log, $req_id);
	
	if (@audit_log > 0) {
		print '<table class="s-list s-approval__audit">',
		      '<tr class="s-list__head">',
		      '<th>Event</th><th>User</th><th>Message</th><th>Date/Time</th></tr>';

		my %event_names = (
			'S' => 'Submitted',
			'E' => 'Email',
			'A' => 'Approved',
			'R' => 'Rejected',
			'P' => 'Applied',
			'X' => 'Error',
			'C' => 'Changed'
		);
		my %event_state = (
			'A' => 'approved', 'P' => 'approved',
			'R' => 'rejected', 'X' => 'rejected',
		);

		for my $audit (@audit_log) {
			my ($id, $uid, $uname, $event, $msg, $created) = @$audit;
			my $event_name  = $event_names{$event} || "Unknown ($event)";
			my $event_state = $event_state{$event} || 'info';
			print '<tr class="s-list__row" data-event="', $event_state, '">',
			      '<td>', encode_entities($event_name), '</td>',
			      '<td>', encode_entities($uname || 'system'), '</td>',
			      '<td>', encode_entities($msg || ''), '</td>',
			      '<td>', encode_entities($created || ''), "</td></tr>\n";
		}
		print "</table>\n";
	} else {
		print "<p><em>No audit entries yet.</em></p>\n";
	}

	print "<p><a href=\"$selfurl?menu=approvals&sub=pending\">Back to Pending Approvals</a></p>\n";
	print "</section>\n";
}

# _process_approval_action(req_id, action, reason, selfurl)
# Process approval decision by recording it directly (web-based, no tokens required)
sub _process_approval_action {
	my ($req_id, $action, $reason, $selfurl) = @_;
	my (@req, $user_id);

	return unless (defined $req_id && $req_id > 0);
	
	# Validate action parameter
	unless ($action =~ /^(approve|reject)$/) {
		alert1('Invalid action.');
		print p("Invalid approval action. Please use Approve or Reject.");
		return;
	}
	
	# Validate that reason is not empty (required field)
	unless (defined $reason && $reason =~ /\S/) {
		alert1('Missing Required Field.');
		print p("Decision reason is required. Please provide a justification for your decision.");
		print p, a({-href=>"$selfurl?menu=approvals&sub=show_request&req_id=$req_id"}, 'Back to request');
		return;
	}

	# Get current user ID
	$user_id = $main::state{uid};
	return unless ($user_id > 0);
	
	# the user's decision was recorded, but moving the request to the
	# next level failed: move it now (only for those who decided on it)
	unless (_is_user_approver_for_request($req_id)) {
		my @mine;
		approval_sync_request($req_id, 1)
		  if (db_query("SELECT 1 FROM dns_change_approvals WHERE " .
			       "request_id = \$1 AND user_id = \$2 AND " .
			       "decision IS NOT NULL", \@mine, $req_id,
			       $user_id) >= 0 && @mine > 0);
	}

	# Check if current user is an approver for this request
	unless (_is_user_approver_for_request($req_id)) {
		alert1('Access Denied.');
		print p("You are not an authorized approver for this request.");
		print p, a({-href=>"$selfurl?menu=approvals&sub=show_request&req_id=$req_id"}, 'Back to request');
		return;
	}

	# Convert action to decision code: 'approve' -> 'A', 'reject' -> 'R'
	my $decision_code = ($action eq 'approve' ? 'A' : 'R');
	
	# Log the action in audit trail
	write2log("Approval decision by user_id=$user_id for request $req_id: $action");

	# Record the approval decision
	my $seen_level = param('level_id');
	$seen_level = '' unless (defined $seen_level);
	my ($status, $msg) = record_approval_decision_web($req_id, $user_id,
							  $decision_code, $reason,
							  $seen_level);
	
	# Display result
	if ($status eq 'ok' || $status eq 'pending' || $status eq 'rejected' || $status eq 'approved') {
		success1('Approval decision recorded.');
		print p("Your decision: <strong>" . ($decision_code eq 'A' ? 'APPROVED' : 'REJECTED') . "</strong>");
		if (defined $reason && $reason ne '') {
			print p("Reason: " . encode_entities($reason));
		}
		print p("Status: " . encode_entities($msg));
		write2log("User $user_id decision recorded for request $req_id - $msg");
	} else {
		alert1("Error: " . $msg);
		write2log("ERROR: Failed to record decision for request $req_id - $msg");
	}

	print p, a({-href=>"$selfurl?menu=approvals&sub=show_request&req_id=$req_id"}, 'Back to request');
}

1;
