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

sub cleanup {
    my $rq = "SELECT id FROM dns_change_requests WHERE zone_id=$zoneid";
    db_exec("DELETE FROM dns_change_audit_log WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_approvals WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_requests WHERE zone_id=$zoneid");
    db_exec("DELETE FROM approval_level_approvers " .
            "WHERE level_id IN ($level1,$level2)");
    db_exec("DELETE FROM approval_levels WHERE id IN ($level1,$level2)");
    db_exec("DELETE FROM approval_policies WHERE id=$polid");
    db_exec("DELETE FROM a_entries WHERE host IN " .
            "(SELECT id FROM hosts WHERE zone=$zoneid)");
    db_exec("DELETE FROM hosts WHERE zone=$zoneid");
    db_exec("DELETE FROM zones WHERE id=$zoneid");
    db_exec("DELETE FROM servers WHERE id=$srvid");
    db_exec("DELETE FROM users WHERE id IN ($approver,$approver2,$other)");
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
# fails
my $fail_query;
{
    no warnings qw(redefine prototype);
    my $real = \&Sauron::Approval::db_query;
    *Sauron::Approval::db_query = sub {
        return -1 if (defined $fail_query && $_[0] =~ $fail_query);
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

sub del_level {
    my ($id) = @_;
    db_exec("DELETE FROM approval_level_approvers WHERE level_id=$id");
    db_exec("DELETE FROM approval_levels WHERE id=$id");
}

cleanup();
db_exec("INSERT INTO users (id,username) VALUES ($approver,'level-approver')");
db_exec("INSERT INTO users (id,username) VALUES ($approver2,'level-approver2')");
db_exec("INSERT INTO users (id,username) VALUES ($other,'level-admin')");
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
    $fail_query = qr/FROM approval_levels/;
    my $req = submit_modify('db-error');
    $fail_query = undef;
    ok(!$req, 'submitting fails');
    is(field("SELECT status FROM dns_change_requests WHERE zone_id=$zoneid " .
             "ORDER BY id DESC LIMIT 1"), 'C', 'the request is cancelled');
    is(info_of(), $before, 'change not applied');
    del_level($level1);
};

subtest 'a failed query of the next level does not apply the change' => sub {
    add_level($level1, 1);
    add_level($level2, 2);
    my $before = info_of();
    my $req = submit_modify('advance-error');
    as_user($approver);
    $fail_query = qr/level_order > /;
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_query = undef;
    is($st, 'error', 'decision not completed');
    is(status_of($req), 'P', 'request pending');
    is(level_of($req), 1, '... at level 1');
    is(info_of(), $before, 'change not applied');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'R', 'no');
    is($st, 'error', 'another decision is refused');
    like($msg, qr/already recorded/, '... already recorded');
    is(level_of($req), 1, '... still at level 1');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'the same decision again moves it on') or diag($msg);
    is(level_of($req), 2, '... to level 2');
    is(info_of(), $before, 'change not applied yet');
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok2');
    is($st, 'ok', 'level 2 approved') or diag($msg);
    is(info_of(), 'advance-error', 'change applied');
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
    ($st) = record_approval_decision_web($req, $other, 'A', 'x');
    is($st, 'error', '... not even a superuser');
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

subtest 'a renumbered level keeps its waiting requests' => sub {
    add_level($level1, 1);
    add_level($level2, 2, $approver2);
    my $before = info_of();
    my $req = submit_modify('swapped');
    as_admin();
    # swap the levels, through a free number
    renumber($level1, 3);
    renumber($level2, 1);
    renumber($level1, 2);
    is(level_of($req), 2, 'request follows level 1 (now 2)');
    is(field("SELECT count(*) FROM dns_change_approvals " .
             "WHERE request_id=$req AND user_id=$approver"), 1,
       'its approver is not asked twice');
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'approved') or diag($msg);
    is(info_of(), 'swapped', 'change applied (no level above 2)');
    del_level($level1);
    del_level($level2);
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

subtest 'a policy without levels applies the change at once' => sub {
    my $req = submit_modify('no-levels');
    is(status_of($req), 'A', 'request applied');
    is(info_of(), 'no-levels', 'change applied');
};

cleanup();
done_testing();
