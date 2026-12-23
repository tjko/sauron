#!/usr/bin/perl
# t/48-approval-first-level.t - a request waits for the first level
#
# A request started at level 1 and process_approval_level() applied the
# change when the policy had no level 1: a policy whose levels start at
# 2, or whose level 1 was deleted, approved every change without any
# approver. A failed query of the levels applied it as well.
#
# Now a request starts at the first level of its policy, a missing level
# goes on to the next one, and only a policy without levels (left)
# applies the change at once.
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/48-approval-first-level.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

# Ensure DB.pm symlink (mirrors t/10)
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;
our %perms = (alevel => 0);
our %state;
our $SAURON_MAILER = '';
our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run approval first level DB tests';
}

use Sauron::DB;
use Sauron::BackEnd;
use Sauron::Approval;
use Sauron::CGI::Approvals ();

db_connect2() or plan skip_all => 'Cannot connect to test database';
set_muser('approval-level-test');

my $srvid    = 980001;
my $zoneid   = 980002;
my $hostid   = 980003;
my $approver = 980004;
my $polid    = 980005;
my $level1   = 980006;
my $level2   = 980007;
my $approver2 = 980008;
my $other    = 980009;   # superuser, no approver
my $other2   = 980010;

sub cleanup {
    my $rq = "SELECT id FROM dns_change_requests WHERE zone_id=$zoneid";
    db_exec("DELETE FROM dns_change_audit_log WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_approvals WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_requests WHERE zone_id=$zoneid");
    db_exec("DELETE FROM approval_level_approvers " .
            "WHERE level_id IN ($level1,$level2,980012)");
    db_exec("DELETE FROM approval_levels WHERE id IN ($level1,$level2,980012)");
    db_exec("DELETE FROM approval_policies WHERE id=$polid");
    db_exec("DELETE FROM a_entries WHERE host IN " .
            "(SELECT id FROM hosts WHERE zone=$zoneid)");
    db_exec("DELETE FROM hosts WHERE zone=$zoneid");
    db_exec("DELETE FROM zones WHERE id=$zoneid");
    db_exec("DELETE FROM servers WHERE id=$srvid");
    db_exec("DELETE FROM users WHERE id IN ($approver,$approver2,$other,$other2,980011)");
}

sub field {
    my ($sql) = @_;
    my @q;
    db_query($sql, \@q);
    return $q[0][0];
}

sub status_of { field("SELECT status FROM dns_change_requests WHERE id=$_[0]") }
sub level_of  { field("SELECT current_level FROM dns_change_requests WHERE id=$_[0]") }
sub info_of   { field("SELECT info FROM hosts WHERE id=$hostid") }
sub waiting   { field("SELECT count(*) FROM dns_change_approvals " .
                      "WHERE request_id=$_[0] AND user_id=$approver " .
                      "AND decision IS NULL") }

# db_query() as seen by Sauron::Approval; a query matching $fail_query
# fails, after $fail_skip matching ones have run
my ($fail_query, $fail_skip);
{
    no warnings qw(redefine prototype);
    my $real = \&Sauron::Approval::db_query;
    *Sauron::Approval::db_query = sub {
        return -1 if (defined $fail_query && $_[0] =~ $fail_query &&
                      --$fail_skip < 0);
        return $real->(@_);
    };
}

sub submit_modify {
    my ($info) = @_;
    my (%orig, %rec);
    get_host($hostid, \%orig);
    get_host($hostid, \%rec);
    $rec{info} = $info;
    return submit_change_request($zoneid, $polid, $approver, '', 'M',
                                 $hostid, \%rec, \%orig, 'test');
}

# add_level(id, order[, approvers]): an AND level, $approver by default
sub add_level {
    my ($id, $order, @users) = @_;
    @users = ($approver) unless (@users);
    db_exec("INSERT INTO approval_levels " .
            "(id,policy_id,level_order,level_type,name) " .
            "VALUES ($id,$polid,$order,'A','level $order')");
    db_exec("INSERT INTO approval_level_approvers (level_id,user_id) " .
            "VALUES ($id,$_)") for (@users);
}

# the level edit of the web UI
sub renumber {
    my ($id, $order) = @_;
    ok(Sauron::CGI::Approvals::update_level(
           { id => $id, level_order => $order, level_type => 'A',
             name => "level $id", comment => '' }) >= 0,
       "level $id renumbered to $order");
}

sub as_user {
    my ($uid, $superuser) = @_;
    %state = (uid => $uid, superuser => ($superuser ? 'yes' : 'no'));
}

sub as_admin { %state = (uid => $other, user => 'level-admin',
                         superuser => 'yes'); }

# what _send_approval_email() saves after sending
sub mailed_at {
    my ($req, $uid) = @_;
    db_exec("UPDATE dns_change_approvals SET email_sent=CURRENT_TIMESTAMP " .
            "WHERE request_id=$req AND user_id=$uid");
}

sub del_level {
    my ($id) = @_;
    db_exec("DELETE FROM approval_level_approvers WHERE level_id=$id");
    db_exec("DELETE FROM approval_levels WHERE id=$id");
}

cleanup();
db_exec("INSERT INTO users (id,username) VALUES ($approver,'level-approver')");
db_exec("INSERT INTO users (id,username) VALUES ($approver2,'level-approver2')");
db_exec("INSERT INTO users (id,username) VALUES ($other,'level-admin')");
db_exec("INSERT INTO users (id,username) VALUES ($other2,'level-approver3')");
db_exec("INSERT INTO servers (id,name) VALUES ($srvid,'approval-level-srv')");
db_exec("INSERT INTO zones (id,server,type,name) " .
        "VALUES ($zoneid,$srvid,'M','approval-level.example.')");
db_exec("INSERT INTO approval_policies (id,zone_id,name,on_modify) " .
        "VALUES ($polid,$zoneid,'level-test',true)");
db_exec("INSERT INTO hosts (id,zone,type,domain,info) " .
        "VALUES ($hostid,$zoneid,1,'level-host','start')");
db_exec("INSERT INTO a_entries (host,ip) VALUES ($hostid,'192.0.2.48')");

subtest 'a policy whose levels start at 2' => sub {
    add_level($level2, 2);
    my $req = submit_modify('from-2');
    ok($req, 'request submitted');
    is(status_of($req), 'P', 'request pending');
    is(level_of($req), 2, '... at level 2');
    is(info_of(), 'start', 'change not applied');
    is(waiting($req), 1, 'the approver of level 2 is asked');
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'approved') or diag($msg);
    is(status_of($req), 'A', '... and applied');
    is(info_of(), 'from-2', 'change applied');
    del_level($level2);
};

subtest 'a failed query of the levels at submission' => sub {
    add_level($level1, 1);
    my $before = info_of();
    ($fail_query, $fail_skip) = (qr/FROM approval_levels/, 0);
    my $req = submit_modify('db-error');
    $fail_query = undef;
    ok(!$req, 'submitting fails');
    is(field("SELECT count(*) FROM dns_change_requests WHERE zone_id=$zoneid " .
             "AND status='P'"), 0, 'no request left behind');
    is(info_of(), $before, 'change not applied');
    del_level($level1);
};

subtest 'a failed query of the next level does not apply the change' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('advance-error');
    as_user($approver);
    # the levels are read before the decision is recorded (twice), then
    # fail when the request should move on
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    is($st, 'error', 'decision not completed');
    is(status_of($req), 'P', 'request pending');
    is(info_of(), $before, 'change not applied');
    is(field("SELECT count(*) FROM dns_change_approvals " .
             "WHERE request_id=$req AND user_id=$approver2"), 0,
       'level 2 not asked yet');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'R', 'no');
    is($st, 'error', 'a decision again is refused');
    like($msg, qr/already recorded/, '... already recorded');
    is(status_of($req), 'P', '... not rejected');
    is(level_of($req), 2, '... but the request moved on');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE request_id=$req " .
             "AND user_id=$approver2 AND decision IS NULL"), 1,
       '... and level 2 is asked');
    as_user($approver2);
    ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok2');
    is($st, 'ok', 'level 2 approved') or diag($msg);
    is(info_of(), 'advance-error', 'change applied');
    del_level($level1);
    del_level($level2);
};

subtest 'the reminders ask the approvers a failure left out' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('reminded');
    as_user($approver);
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    send_reminder_emails(24);
    is(level_of($req), 2, 'request moved on');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE request_id=$req " .
             "AND user_id=$approver2 AND decision IS NULL"), 1,
       'level 2 is asked');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level1);
    del_level($level2);
};

subtest 'an AND level waits for every approver' => sub {
    add_level($level1, 1, $approver, $approver2);
    my $before = info_of();
    my $req = submit_modify('and-level');
    # the entry of the second approver is missing (e.g. not made)
    db_exec("DELETE FROM dns_change_approvals " .
            "WHERE request_id=$req AND user_id=$approver2");
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'pending', 'one approval is not enough') or diag($msg);
    is(info_of(), $before, 'change not applied');
    as_user($approver2);
    ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'the second approval') or diag($msg);
    is(info_of(), 'and-level', 'change applied');
    del_level($level1);
};

subtest 'deleting the level of a waiting request' => sub {
    add_level($level1, 1);
    add_level($level2, 2);
    my $before = info_of();
    my $req = submit_modify('deleted-level');
    as_admin();
    ok(Sauron::CGI::Approvals::delete_level($level1) >= 0, 'level 1 deleted');
    is(level_of($req), 2, 'request moved to level 2');
    is(waiting($req), 1, 'the approver of level 2 is asked');
    is(info_of(), $before, 'change not applied');
    ok(Sauron::CGI::Approvals::delete_level($level2) >= 0, 'level 2 deleted');
    is(status_of($req), 'P', 'request still pending');
    is(info_of(), $before, '... and not applied');
    as_user($approver);
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'x');
    is($st, 'error', 'nobody can approve it');
    as_user($other, 1);
    ($st) = record_approval_decision_web($req, $other, 'R', 'no levels');
    is($st, 'rejected', 'a superuser can reject it');
    is(info_of(), $before, 'change not applied');
    db_exec("DELETE FROM approval_level_approvers " .
            "WHERE level_id IN ($level1,$level2)");
};

subtest 'a decision on a request whose level was deleted' => sub {
    add_level($level1, 1);
    add_level($level2, 2);
    my $req = submit_modify('decided-later');
    del_level($level1);
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'decided at level 2') or diag($msg);
    is(info_of(), 'decided-later', 'change applied');
    del_level($level2);
};

subtest 'a request follows the order of the levels' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('swapped');
    is(level_of($req), 1, 'request at level 1');
    as_admin();
    # swap the levels, through a free number
    renumber($level1, 3);
    renumber($level2, 1);
    renumber($level1, 2);
    is(level_of($req), 1, 'request waits at the level now first');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE request_id=$req " .
             "AND user_id=$approver2 AND decision IS NULL"), 1,
       'its approver is asked');
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'error', 'the approver of the later level cannot decide yet');
    as_user($approver2);
    ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'first level approved') or diag($msg);
    is(level_of($req), 2, '... the request moves on');
    is(info_of(), $before, 'change not applied yet');
    as_user($approver);
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'second level approved') or diag($msg);
    is(info_of(), 'swapped', 'change applied');
    del_level($level1);
    del_level($level2);
};

subtest 'a level renumbered past a waiting request is not skipped' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('past');
    as_admin();
    renumber($level1, 3);
    is(level_of($req), 2, 'request waits at level 2 (first now)');
    as_user($approver2);
    my ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'level 2 approved') or diag($msg);
    is(level_of($req), 3, 'request moves on to the renumbered level');
    is(info_of(), $before, 'change not applied');
    as_user($approver);
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is(info_of(), 'past', 'change applied after both levels');
    del_level($level1);
    del_level($level2);
};

subtest 'an approver added to a waiting level is asked' => sub {
    add_level($level1, 1);
    my $before = info_of();
    my $req = submit_modify('added');
    as_admin();
    ok(Sauron::CGI::Approvals::add_approver({ level_id => $level1,
                                              user_id => $approver2,
                                              comment => '' }) > 0,
       'approver added');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE request_id=$req " .
             "AND user_id=$approver2 AND decision IS NULL"), 1,
       'the new approver is asked');
    as_user($approver);
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'pending', 'one of two approvals of the AND level');
    as_user($approver2);
    ($st) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'both approved');
    is(info_of(), 'added', 'change applied');
    del_level($level1);
};

subtest 'a passed level is not opened again by approver changes' => sub {
    add_level($level1, 1, $approver, $approver2);   # AND
    add_level($level2, 2, $other2);
    my $req = submit_modify('passed');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    as_user($approver2);
    record_approval_decision_web($req, $approver2, 'A', 'ok');
    is(level_of($req), 2, 'level 1 passed');
    as_admin();
    # a new approver of the passed AND level, and one who approved goes
    ok(Sauron::CGI::Approvals::add_approver({ level_id => $level1,
                                              user_id => $other2,
                                              comment => '' }) > 0,
       'approver added to level 1');
    my $apid = field("SELECT id FROM approval_level_approvers " .
                     "WHERE level_id=$level1 AND user_id=$approver");
    ok(Sauron::CGI::Approvals::delete_approver($apid) >= 0,
       'an approver of level 1 removed');
    is(level_of($req), 2, 'the request stays at level 2');
    as_user($other2);
    my ($st, $msg) = record_approval_decision_web($req, $other2, 'A', 'ok');
    is($st, 'ok', 'level 2 approved') or diag($msg);
    is(info_of(), 'passed', 'change applied');
    del_level($level1);
    del_level($level2);
};

subtest 'the approver of the last level finishes an unapplied request' => sub {
    add_level($level1, 1);
    my $before = info_of();
    my $req = submit_modify('final');
    as_user($approver);
    # the decision is recorded, then moving on fails
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    is($st, 'error', 'not applied');
    is(info_of(), $before, 'change not applied');
    ok(user_may_decide($req, $approver, 0), 'the approver may decide');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'the approver applies it') or diag($msg);
    is(info_of(), 'final', 'change applied');
    del_level($level1);
};

subtest 'an approver may retry a failed apply' => sub {
    add_level($level1, 1);
    my $req = submit_modify('retry');
    as_user($approver);
    no warnings 'redefine';
    my $real = \&Sauron::Approval::update_host;
    local *Sauron::Approval::update_host = sub { return -99; };
    record_approval_decision_web($req, $approver, 'A', 'ok');
    ok(request_apply_failed($req), 'apply failed');
    ok(user_may_decide($req, $approver, 0), 'the approver may decide');
    ok(!user_may_decide($req, $approver2, 0), 'another user may not');
    *Sauron::Approval::update_host = $real;
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'applied again') or diag($msg);
    del_level($level1);
};

subtest 'a rejection that was not completed is completed' => sub {
    add_level($level1, 1, $approver, $approver2);
    my $before = info_of();
    my $req = submit_modify('half-rejected');
    # the rejection is stored, rejecting the request failed
    db_exec("UPDATE dns_change_approvals SET decision='R', reason='no' " .
            "WHERE request_id=$req AND user_id=$approver");
    as_user($approver2);
    my ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'rejected', 'the request is rejected') or diag($msg);
    is(info_of(), $before, 'change not applied');
    del_level($level1);
};

subtest 'deleting an approver who passed a level keeps it passed' => sub {
    db_exec("INSERT INTO users (id,username) VALUES (980011,'level-gone')");
    add_level($level1, 1, 980011);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('user-gone');
    %state = (uid => 980011, user => 'level-gone', superuser => 'no');
    my ($st, $msg) = record_approval_decision_web($req, 980011, 'A', 'ok');
    is($st, 'ok', 'level 1 approved') or diag($msg);
    db_exec("DELETE FROM users WHERE id=980011");
    send_reminder_emails(24);
    is(level_of($req), 2, 'the request stays at level 2');
    as_user($approver2);
    ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'level 2 approved') or diag($msg);
    is(info_of(), 'user-gone', 'change applied');
    del_level($level1);
    del_level($level2);
};

subtest 'a level change that completes a level asks who decides' => sub {
    add_level($level1, 1, $approver, $approver2);   # AND
    my $before = info_of();
    my $req = submit_modify('notified');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]); mailed_at(@_); return 1; };
        as_admin();
        my $apid = field("SELECT id FROM approval_level_approvers " .
                         "WHERE level_id=$level1 AND user_id=$approver2");
        Sauron::CGI::Approvals::delete_approver($apid);
    }
    is(info_of(), $before, 'not applied by the level change');
    is_deeply(\@mailed, [$approver], 'the remaining approver is asked');
    @mailed = ();
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]); mailed_at(@_); return 1; };
        send_reminder_emails(24);
    }
    is_deeply(\@mailed, [], '... once') or diag("@mailed");
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'apply');
    is($st, 'ok', 'the approver applies it') or diag($msg);
    is(info_of(), 'notified', 'change applied');
    del_level($level1);
};

subtest 'a failed read of the apply state is an error' => sub {
    add_level($level1, 1);
    my $before = info_of();
    my $req = submit_modify('state-error');
    as_user($approver);
    ($fail_query, $fail_skip) = (qr/Apply again:/, 0);
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    is($st, 'error', 'decision refused');
    is(info_of(), $before, 'change not applied');
    is(request_apply_failed($req), 0, 'readable again');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level1);
};

subtest 'the migration marks only levels that were passed' => sub {
    my ($sql) = grep { /^INSERT INTO dns_change_passed_levels/ }
                do { open(my $f, '<', 'sql/dbconvert_1.8_approval_levels')
                       or die; <$f> };
    ok($sql, 'migration statement found');
    add_level($level1, 1, $approver, $approver2);   # AND
    add_level($level2, 2, $other2);
    my $req = submit_modify('migrated');
    # as left by the old code: at level 3, level 1 approved by one of two
    db_exec("UPDATE dns_change_requests SET current_level=3 WHERE id=$req");
    db_exec("UPDATE dns_change_approvals SET decision='A' " .
            "WHERE request_id=$req AND user_id=$approver");
    db_exec("INSERT INTO dns_change_approvals (request_id,level_id,user_id," .
            "decision) VALUES ($req,$level2,$other,'A')");
    db_exec("DELETE FROM dns_change_passed_levels WHERE request_id=$req");
    ok(db_exec($sql) >= 0, 'migration runs');
    is(field("SELECT count(*) FROM dns_change_passed_levels " .
             "WHERE request_id=$req AND level_id=$level1"), 0,
       'a partly approved AND level is not passed');
    is(field("SELECT count(*) FROM dns_change_passed_levels " .
             "WHERE request_id=$req AND level_id=$level2"), 1,
       'a level a superuser approved is passed');
    db_exec("UPDATE users SET superuser=true WHERE id=$approver");
    db_exec("DELETE FROM dns_change_passed_levels WHERE request_id=$req");
    ok(db_exec($sql) >= 0, 'migration runs');
    is(field("SELECT count(*) FROM dns_change_passed_levels " .
             "WHERE request_id=$req AND level_id=$level1"), 1,
       'a level a superuser approver approved is passed');
    db_exec("UPDATE users SET superuser=false WHERE id=$approver");
    db_exec("DELETE FROM dns_change_passed_levels WHERE request_id=$req");
    db_exec("UPDATE dns_change_approvals SET decision='A' " .
            "WHERE request_id=$req AND user_id=$approver2");
    ok(db_exec($sql) >= 0, 'migration runs again');
    is(field("SELECT count(*) FROM dns_change_passed_levels " .
             "WHERE request_id=$req"), 2, 'an approved AND level is passed');
    # an approver added to the AND level after the request went on
    db_exec("INSERT INTO approval_level_approvers (level_id,user_id) " .
            "VALUES ($level1,$other2)");
    db_exec("DELETE FROM dns_change_passed_levels WHERE request_id=$req");
    ok(db_exec($sql) >= 0, 'migration runs again');
    is(field("SELECT count(*) FROM dns_change_passed_levels " .
             "WHERE request_id=$req AND level_id=$level1"), 1,
       'an AND level every entry of which approved is passed');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level1);
    del_level($level2);
};

subtest 'a superuser approval completes a level after a failure' => sub {
    add_level($level1, 1, $approver, $approver2);
    my $req = submit_modify('override-retry');
    as_user($other, 1);
    ($fail_query, $fail_skip) = (qr/INSERT INTO dns_change_passed_levels/, 0);
    my $real = \&Sauron::Approval::db_exec;
    {
        no warnings qw(redefine prototype);
        local *Sauron::Approval::db_exec = sub {
            return -1 if ($_[0] =~ $fail_query);
            return $real->(@_);
        };
        my ($st) = record_approval_decision_web($req, $other, 'A', 'urgent');
        is($st, 'error', 'recording the override fails');
    }
    $fail_query = undef;
    my ($st, $msg) = record_approval_decision_web($req, $other, 'A', 'urgent');
    is($st, 'ok', 'the superuser approves again') or diag($msg);
    is(info_of(), 'override-retry', 'change applied');
    del_level($level1);
};

subtest 'deleting the level a request waits at' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('last-deleted');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    is(level_of($req), 2, 'waits at level 2');
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]); return 1; };
        as_admin();
        ok(Sauron::CGI::Approvals::delete_level($level2) >= 0,
           'level 2 deleted');
    }
    is(info_of(), $before, 'not applied by deleting the level');
    is(level_of($req), 1, 'the last level decides');
    is_deeply(\@mailed, [$approver], 'its approver is asked');
    ok(user_may_decide($req, $approver, 0), 'its approver may decide');
    # the host changed meanwhile
    db_exec("UPDATE hosts SET info='by-hand', mdate=mdate+1 WHERE id=$hostid");
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'apply');
    is($st, 'error', 'not applied over a changed host');
    like($msg, qr/host has changed/, '... the host changed');
    is(info_of(), 'by-hand', 'host kept');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'stale');
    is($st, 'rejected', 'the approver closes it');
    del_level($level1);
};

subtest 'a superuser approval completes a level' => sub {
    add_level($level1, 1, $approver, $approver2);
    my $req = submit_modify('override');
    as_user($other, 1);
    my ($st, $msg) = record_approval_decision_web($req, $other, 'A', 'urgent');
    is($st, 'ok', 'superuser approves') or diag($msg);
    is(info_of(), 'override', 'change applied');
    del_level($level1);
};

subtest 'a level renumbered below a waiting request' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('moved-down');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    is(level_of($req), 2, 'level 1 approved, request at level 2');
    as_admin();
    renumber($level2, 0);
    is(level_of($req), 0, 'request follows level 2 (now 0)');
    is(info_of(), $before, 'change not applied');
    as_user($approver2);
    my ($st, $msg) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    is($st, 'ok', 'approved') or diag($msg);
    is(status_of($req), 'A', 'level 1, approved already, is not asked again');
    is(info_of(), 'moved-down', 'change applied');
    del_level($level1);
    del_level($level2);
};

subtest 'an earlier approver does not move a failed apply on' => sub {
    my $level3 = 980012;
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('retry-moved');
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'level 1 approves') or diag($msg);
    {
        no warnings 'redefine';
        local *Sauron::Approval::update_host = sub { return -99; };
        as_user($approver2);
        record_approval_decision_web($req, $approver2, 'A', 'ok');
    }
    ok(request_apply_failed($req), 'apply failed');
    is(level_of($req), 2, 'at level 2');
    # a level added after the failure (not through the web UI)
    add_level($level3, 3, $other2);
    as_user($approver);
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'level 1 approver may not retry');
    is(level_of($req), 2, 'request not moved to the new level');
    is(field("SELECT count(*) FROM dns_change_approvals " .
             "WHERE request_id=$req AND user_id=$other2"), 0,
       'the new level is not asked');
    ok(user_may_decide($req, $approver2, 0), 'level 2 approver may retry');
    ok(!user_may_decide($req, $other2, 0), 'level 3 approver may not');
    del_level($level3);
    del_level($level2);
    del_level($level1);
};

subtest 'a zone admin changes only the policies of the selected zone' => sub {
    my $level3 = 980012;
    add_level($level1, 1, $approver);
    local $main::ALEVEL_APPROVAL_ADMIN = 5;
    local %main::perms = (alevel => 0, zone => { $zoneid => 'RWA' },
                          server => {});
    %state = (uid => $other, user => 'zone-admin', superuser => 'no',
              zoneid => $zoneid + 1, serverid => $srvid);
    my %rec = (id => $level1, level_order => 5, level_type => 'A',
               name => 'cross-zone', comment => '');
    is(Sauron::CGI::Approvals::update_level(\%rec), -1,
       'level of another zone not changed');
    is(Sauron::CGI::Approvals::delete_level($level1), -1,
       'level of another zone not deleted');
    is(Sauron::CGI::Approvals::add_approver({ level_id => $level1,
                                              user_id => $approver2 }), -1,
       'no approver added to a level of another zone');
    is(Sauron::CGI::Approvals::add_level({ policy_id => $polid,
                                           level_order => 3,
                                           level_type => 'A',
                                           name => 'x' }), -1,
       'no level added to a policy of another zone');
    is(field("SELECT level_order FROM approval_levels WHERE id=$level1"),
       1, 'level unchanged');
    $state{zoneid} = $zoneid;
    $rec{level_order} = 4;
    ok(Sauron::CGI::Approvals::update_level(\%rec) >= 0,
       'level of the selected zone changed');
    is(field("SELECT level_order FROM approval_levels WHERE id=$level1"),
       4, 'new order');
    $main::perms{zone} = {};
    is(Sauron::CGI::Approvals::delete_level($level1), -1,
       'no zone admin rights: not deleted');
    $main::perms{alevel} = 5;
    $state{zoneid} = $zoneid + 1;
    ok(Sauron::CGI::Approvals::delete_level($level1) >= 0,
       'approval admin deletes a level of any zone');
    del_level($level1);
};

subtest 'a level change that completes the last level' => sub {
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2, $other2);
    my $before = info_of();
    my $req = submit_modify('last-completed');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    as_user($approver2);
    record_approval_decision_web($req, $approver2, 'A', 'ok');
    is(level_of($req), 2, 'waits at the AND level 2');
    ok(Sauron::CGI::Approvals::update_level(
           { id => $level2, level_order => 3, level_type => 'O',
             name => 'or now', comment => '' }) >= 0,
       'level 2 is an OR level with order 3 now');
    is(status_of($req), 'P', 'not applied');
    is(info_of(), $before, 'change not applied');
    is(level_of($req), 3, 'current level follows');
    ok(user_may_decide($req, $approver2, 0),
       'the approver of the last level may decide');
    ok(!user_may_decide($req, $approver, 0), 'level 1 approver may not');
    my ($st, $msg) = record_approval_decision_web($req, $approver2, 'A',
                                                  'apply');
    is($st, 'ok', 'applied') or diag($msg);
    is(info_of(), 'last-completed', 'change applied');
    del_level($level2);
    del_level($level1);
};

subtest 'the retry stays with the level that approved last' => sub {
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('retry-kept');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    {
        no warnings 'redefine';
        local *Sauron::Approval::update_host = sub { return -99; };
        as_user($approver2);
        record_approval_decision_web($req, $approver2, 'A', 'ok');
    }
    ok(request_apply_failed($req), 'apply failed');
    renumber($level1, 3);
    renumber($level2, 1);
    ok(user_may_decide($req, $approver2, 0),
       'levels swapped: the last approver still may retry');
    ok(!user_may_decide($req, $approver, 0), 'the other one may not');
    renumber($level2, 5);
    ok(user_may_decide($req, $approver2, 0),
       'level renumbered past all: still may retry');
    as_user($approver2);
    my ($st, $msg) = record_approval_decision_web($req, $approver2, 'A',
                                                  'again');
    is($st, 'ok', 'applied again') or diag($msg);
    is(info_of(), 'retry-kept', 'change applied');
    del_level($level2);
    del_level($level1);
};

subtest 'a lock failure at submission leaves a failed request' => sub {
    my $req;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_lock_request = sub { return 0; };
        $req = submit_modify('lock-failed');
    }
    ok($req, 'request saved');
    is(status_of($req), 'P', 'not applied');
    ok(request_apply_failed($req), 'counts as failed');
    as_user($other, 1);
    my ($st, $msg) = record_approval_decision_web($req, $other, 'A',
                                                  'again');
    is($st, 'ok', 'a superuser applies it') or diag($msg);
    is(info_of(), 'lock-failed', 'change applied');
};

subtest 'a decision whose move on failed is caught up' => sub {
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('caught-up');
    as_user($approver);
    # the decision is recorded, then moving on fails
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    is($st, 'error', 'moving on failed');
    is(level_of($req), 1, 'still at level 1');
    ok(!user_may_decide($req, $approver, 0), 'level 1 approver is done');
    is(approval_sync_request($req, 1), 0, 'caught up (as the web UI does)');
    is(level_of($req), 2, 'at level 2');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE " .
             "request_id=$req AND user_id=$approver2"), 1,
       'level 2 is asked');
    ok(user_may_decide($req, $approver2, 0), 'level 2 approver decides');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level2);
    del_level($level1);
};

subtest 'the migration gives a failed apply to the level that approved it' => sub {
    my ($sql) = grep { /^UPDATE dns_change_requests r SET apply_level_id/ }
                do { open(my $f, '<', 'sql/dbconvert_1.8_approval_levels')
                       or die; <$f> };
    ok($sql, 'migration statement found');
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('migrated-failed');
    # as left by the old code: both approved, the apply failed
    db_exec("UPDATE dns_change_approvals SET decision='A' WHERE request_id=$req");
    db_exec("INSERT INTO dns_change_approvals (request_id,level_id,user_id," .
            "decision) VALUES ($req,$level2,$approver2,'A')");
    db_exec("UPDATE dns_change_requests SET current_level=2, " .
            "apply_level_id=NULL WHERE id=$req");
    db_exec("INSERT INTO dns_change_audit_log (request_id,user_name,event," .
            "message) VALUES ($req,'system','X','failed')");
    ok(db_exec($sql) >= 0, 'migration runs');
    ok(request_apply_failed($req), 'apply failed');
    ok(user_may_decide($req, $approver2, 0), 'level 2 approver may retry');
    ok(!user_may_decide($req, $approver, 0), 'level 1 approver may not');
    # a level that never approved it (added after a failed apply)
    db_exec("UPDATE dns_change_requests SET apply_level_id=NULL WHERE id=$req");
    db_exec("UPDATE dns_change_approvals SET decision=NULL " .
            "WHERE request_id=$req AND level_id=$level2");
    ok(db_exec($sql) >= 0, 'migration runs again');
    is(field("SELECT apply_level_id FROM dns_change_requests WHERE id=$req"),
       undef, 'no level gets the retry');
    ok(!user_may_decide($req, $approver2, 0),
       'a level without approval may not retry');
    ok(!user_may_decide($req, $approver, 0), 'nor an earlier one');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level2);
    del_level($level1);
};

subtest 'deleting the level that applies a failed change again' => sub {
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('retry-deleted');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    {
        no warnings 'redefine';
        local *Sauron::Approval::update_host = sub { return -99; };
        as_user($approver2);
        record_approval_decision_web($req, $approver2, 'A', 'ok');
    }
    ok(request_apply_failed($req), 'apply failed');
    ok(user_may_decide($req, $approver2, 0), 'level 2 approver may retry');
    as_admin();
    ok(Sauron::CGI::Approvals::delete_level($level2) >= 0, 'level 2 deleted');
    ok(!user_may_decide($req, $approver, 0),
       'level 1 approver does not get the retry');
    ok(!user_may_decide($req, $approver2, 0), 'nor the deleted level');
    ok(user_may_decide($req, $other, 1), 'a superuser may');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    del_level($level1);
};

subtest 'reminders and pending lists follow who decides' => sub {
    add_level($level1, 1, $approver, $approver2);
    db_exec("UPDATE approval_levels SET level_type='O' WHERE id=$level1");
    add_level($level2, 2, $other2);
    my $req = submit_modify('reminded');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    {
        no warnings 'redefine';
        local *Sauron::Approval::update_host = sub { return -99; };
        as_user($other2);
        record_approval_decision_web($req, $other2, 'A', 'ok');
    }
    ok(request_apply_failed($req), 'apply failed');
    # level 2 is put first: the cached current_level stays 2
    db_exec("UPDATE approval_levels SET level_order=0 WHERE id=$level2");
    db_exec("UPDATE dns_change_approvals SET email_sent=CURRENT_TIMESTAMP - " .
            "interval '48 hours' WHERE request_id=$req");
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]) if ($_[0] == $req);
                  mailed_at(@_); return 1; };
        send_reminder_emails(24);
    }
    is_deeply(\@mailed, [$other2], 'the retry approver is reminded only');
    ok((grep { $_->[0] == $req } get_user_pending_approvals($other2)),
       'pending for the retry approver');
    ok(!(grep { $_->[0] == $req } get_user_pending_approvals($approver2)),
       'not for an undecided approver of level 1');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE approval_levels SET level_type='A' WHERE id=$level1");
    del_level($level2);
    del_level($level1);
};

subtest 'superusers are asked when no approver is left' => sub {
    db_exec("UPDATE users SET superuser=true WHERE id=$other");
    add_level($level1, 1, $approver);
    my $req = submit_modify('no-level-left');
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]) if ($_[0] == $req);
                  mailed_at(@_); return 1; };
        as_admin();
        ok(Sauron::CGI::Approvals::delete_level($level1) >= 0,
           'the only level deleted');
        ok((grep { $_ == $other } @mailed), 'a superuser is asked');
        is(level_of($req), undef, 'no level');
        is(status_of($req), 'P', 'not applied');
        @mailed = ();
        is(approval_sync_request($req), 0, 'synced again');
        is_deeply(\@mailed, [], 'asked once');
    }
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");

    # the last level passed, its approver gone
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    $req = submit_modify('no-approver-left');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    db_exec("DELETE FROM approval_level_approvers WHERE level_id=$level1");
    @mailed = ();
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]) if ($_[0] == $req);
                  mailed_at(@_); return 1; };
        as_admin();
        ok(Sauron::CGI::Approvals::delete_level($level2) >= 0,
           'level 2 deleted');
    }
    ok((grep { $_ == $other } @mailed), 'a superuser is asked');
    is(status_of($req), 'P', 'not applied');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE users SET superuser=false WHERE id=$other");
    del_level($level1);
};

subtest 'deleting the only level with order 0' => sub {
    db_exec("UPDATE users SET superuser=true WHERE id=$other");
    add_level($level1, 0, $approver);
    my $req = submit_modify('order-0-deleted');
    is(level_of($req), 0, 'waits at level 0');
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]) if ($_[0] == $req);
                  mailed_at(@_); return 1; };
        as_admin();
        ok(Sauron::CGI::Approvals::delete_level($level1) >= 0,
           'the only level deleted');
    }
    ok((grep { $_ == $other } @mailed), 'a superuser is asked');
    is(level_of($req), undef, 'no level');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE users SET superuser=false WHERE id=$other");
};

subtest 'those who decide on a request no level waits for are asked' => sub {
    db_exec("UPDATE users SET superuser=true WHERE id=$other");
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2, $other2);    # AND
    my $req = submit_modify('final-asked');
    as_user($approver);
    record_approval_decision_web($req, $approver, 'A', 'ok');
    as_user($approver2);
    record_approval_decision_web($req, $approver2, 'A', 'ok');
    my @mailed;
    no warnings 'redefine';
    local *Sauron::Approval::_send_approval_email =
        sub { push(@mailed, $_[1]) if ($_[0] == $req);
              mailed_at(@_);
              Sauron::Approval::_audit($_[0], undef, 'system', 'E',
                                       undef, "mail $_[1]");
              return 1; };
    as_admin();
    my $apid = field("SELECT id FROM approval_level_approvers " .
                     "WHERE level_id=$level2 AND user_id=$other2");
    Sauron::CGI::Approvals::delete_approver($apid);
    is(status_of($req), 'P', 'every level approved, not applied');
    is_deeply(\@mailed, [$approver2], 'the last level is asked');

    # level 1 is the last level now
    @mailed = ();
    renumber($level1, 3);
    is(level_of($req), 3, 'current level follows');
    is_deeply(\@mailed, [$approver], 'the new last level is asked');
    ok(user_may_decide($req, $approver, 0), 'and decides');

    # an approver added to the last level
    @mailed = ();
    ok(Sauron::CGI::Approvals::add_approver({ level_id => $level1,
                                              user_id => $other2 }) > 0,
       'approver added');
    is_deeply(\@mailed, [$other2], 'the added approver is asked');
    db_exec("UPDATE dns_change_approvals SET email_sent=CURRENT_TIMESTAMP - " .
            "interval '48 hours' WHERE request_id=$req");
    db_exec("UPDATE dns_change_audit_log SET created_at=CURRENT_TIMESTAMP - " .
            "interval '48 hours' WHERE request_id=$req AND event='E'");
    @mailed = ();
    send_reminder_emails(24);
    is_deeply([sort @mailed], [sort($approver, $other2)],
              'the approvers of the last level are reminded');

    # no approver left: superusers, reminded every $hours
    db_exec("DELETE FROM approval_level_approvers WHERE level_id=$level1");
    db_exec("UPDATE dns_change_audit_log SET created_at=CURRENT_TIMESTAMP - " .
            "interval '48 hours' WHERE request_id=$req AND event='E'");
    @mailed = ();
    send_reminder_emails(24);
    ok((grep { $_ == $other } @mailed), 'a superuser is reminded');
    @mailed = ();
    send_reminder_emails(24);
    is_deeply(\@mailed, [], 'not again within the hours');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE users SET superuser=false WHERE id=$other");
    del_level($level1);
    del_level($level2);
};

subtest 'levels deleted while a request is submitted' => sub {
    db_exec("UPDATE users SET superuser=true WHERE id=$other");
    add_level($level1, 1, $approver);
    my @mailed;
    my $req;
    {
        no warnings 'redefine';
        my $real = \&Sauron::Approval::_request_level;
        local *Sauron::Approval::_request_level =
            sub { del_level($level1); return $real->(@_); };
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]); return 1; };
        $req = submit_modify('deleted-at-submit');
    }
    ok($req, 'request saved');
    is(status_of($req), 'P', 'not applied');
    ok((grep { $_ == $other } @mailed), 'a superuser is asked');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE users SET superuser=false WHERE id=$other");
};

subtest 'a request at a level without approvers' => sub {
    db_exec("UPDATE users SET superuser=true WHERE id=$other");
    add_level($level2, 2, $approver);
    my $req = submit_modify('empty-level');
    # a level put first, its approvers not added yet
    db_exec("INSERT INTO approval_levels (id,policy_id,level_order," .
            "level_type,name) VALUES ($level1,$polid,1,'A','empty')");
    is(approval_sync_request($req), 0, 'synced');
    is(level_of($req), 1, 'waits at the empty level');
    db_exec("UPDATE dns_change_audit_log SET created_at=CURRENT_TIMESTAMP - " .
            "interval '48 hours' WHERE request_id=$req AND event='E'");
    my @mailed;
    {
        no warnings 'redefine';
        local *Sauron::Approval::_send_approval_email =
            sub { push(@mailed, $_[1]) if ($_[0] == $req);
                  Sauron::Approval::_audit($_[0], undef, 'system', 'E',
                                           undef, "mail $_[1]");
                  return 1; };
        send_reminder_emails(24);
    }
    ok((grep { $_ == $other } @mailed), 'a superuser is reminded');
    ok(!(grep { $_ == $approver } @mailed), 'not the level 2 approver');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE users SET superuser=false WHERE id=$other");
    del_level($level1);
    del_level($level2);
};

subtest 'a stored rejection is completed by a sync' => sub {
    add_level($level1, 1, $approver);
    my $req = submit_modify('rejected-later');
    db_exec("UPDATE dns_change_approvals SET decision='R', reason='no' " .
            "WHERE request_id=$req AND user_id=$approver");
    is(approval_sync_request($req), 0, 'synced');
    is(status_of($req), 'R', 'request rejected');
    del_level($level1);
};

subtest 'a stored rejection survives deleting its level' => sub {
    add_level($level1, 1, $approver);
    add_level($level2, 2, $approver2);
    my $req = submit_modify('rejected-deleted');
    as_user($approver);
    {
        no warnings 'redefine';
        local *Sauron::Approval::_reject_request =
            sub { return ('error', 'Request is busy, try again'); };
        record_approval_decision_web($req, $approver, 'R', 'no');
    }
    is(status_of($req), 'P', 'rejecting failed');
    as_admin();
    ok(Sauron::CGI::Approvals::delete_level($level1) >= 0, 'level deleted');
    is(status_of($req), 'R', 'request rejected all the same');
    as_user($approver2);
    my ($st) = record_approval_decision_web($req, $approver2, 'A', 'ok');
    isnt($st, 'ok', 'cannot be approved');
    del_level($level2);
};

subtest 'a decision is for the level the user saw' => sub {
    add_level($level1, 1, $approver, $approver2);
    db_exec("UPDATE approval_levels SET level_type='O' WHERE id=$level1");
    add_level($level2, 2, $approver);
    my $req = submit_modify('seen-level');
    is(request_waiting_level($req), $level1, 'waits at level 1');
    as_user($approver);
    # the decision is recorded, then moving on fails
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok',
                                                  $level1);
    $fail_query = undef;
    is($st, 'error', 'moving on failed');
    # "try again" with the same page
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again',
                                               $level1);
    is($st, 'error', 'not taken for level 2');
    like($msg, qr/changed since/, 'the user is told');
    is(level_of($req), 2, 'moved on to level 2');
    is(field("SELECT count(*) FROM dns_change_approvals WHERE request_id=$req " .
             "AND level_id=$level2 AND decision IS NOT NULL"), 0,
       'no decision at level 2');
    is(status_of($req), 'P', 'not applied');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'l2',
                                               $level2);
    is($st, 'ok', 'decided at level 2 seen as such') or diag($msg);
    is(info_of(), 'seen-level', 'change applied');
    db_exec("UPDATE approval_levels SET level_type='A' WHERE id=$level1");
    del_level($level2);
    del_level($level1);
};

subtest 'the request page shows the level the form decides at' => sub {
    add_level($level1, 1, $approver, $approver2);
    db_exec("UPDATE approval_levels SET level_type='O' WHERE id=$level1");
    add_level($level2, 2, $approver);
    my $req = submit_modify('page-level');
    as_user($approver);
    ($fail_query, $fail_skip) = (qr/ORDER BY level_order, id/, 3);
    record_approval_decision_web($req, $approver, 'A', 'ok', $level1);
    $fail_query = undef;
    is(level_of($req), 1, 'cached level is behind');
    %state = (uid => $approver, superuser => 'yes', zoneid => $zoneid);
    my $html = '';
    {
        open(my $fh, '>', \$html) or die;
        my $old = select($fh);
        Sauron::CGI::Approvals::_show_request($req, $zoneid, 'sauron.cgi');
        select($old);
        close($fh);
    }
    like($html, qr/name="level_id" value="$level2"/, 'form decides at level 2');
    like($html, qr/Current Level:<\/td><td>2\b/, 'page shows level 2');
    db_exec("UPDATE dns_change_requests SET status='R' WHERE id=$req");
    db_exec("UPDATE approval_levels SET level_type='A' WHERE id=$level1");
    del_level($level2);
    del_level($level1);
};

subtest 'deduplication of entries keeps a rejection' => sub {
    my @sql = grep { /^DELETE FROM dns_change_approvals a USING/ }
              do { open(my $f, '<', 'sql/dbconvert_1.8_approval_levels')
                     or die; <$f> };
    is(scalar(@sql), 3, 'deduplication statements found');
    # a copy without the unique index, in front of the table
    db_exec("CREATE TEMP TABLE dns_change_approvals " .
            "(LIKE public.dns_change_approvals)");
    db_exec("INSERT INTO dns_change_approvals (id,request_id,level_id," .
            "user_id,decision) VALUES (1,1,1,1,'A'),(2,1,1,1,'R')," .
            "(3,1,1,1,NULL),(4,2,1,1,NULL),(5,2,1,1,'A'),(6,3,1,1,NULL)," .
            "(7,3,1,1,NULL)");
    ok(db_exec($_) >= 0, 'runs') for (@sql);
    is(field("SELECT string_agg(id || ':' || COALESCE(decision,'-'), ',' " .
             "ORDER BY id) FROM dns_change_approvals"),
       '2:R,5:A,6:-', 'rejection, decision, oldest kept');
    db_exec("DROP TABLE pg_temp.dns_change_approvals");
};

subtest 'a policy without levels applies the change at once' => sub {
    my $req = submit_modify('no-levels');
    is(status_of($req), 'A', 'request applied');
    is(info_of(), 'no-levels', 'change applied');
};

cleanup();
done_testing();
