#!/usr/bin/perl
# t/47-approval-apply-retry.t - an approved request whose apply failed
#
# When applying an approved request failed, apply_change() left it
# pending, but every approver had already decided: another decision was
# refused ("Decision already recorded") and the request stayed pending
# for ever. A request without approval levels whose apply failed at
# submission was stuck too ("Level not found").
#
# Now Approve on such a request applies it again and Reject closes it;
# a request that is no longer pending takes no decisions, so an applied
# change is not applied twice.
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/47-approval-apply-retry.t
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
    plan skip_all => 'Set SAURON_TEST_DSN to run approval retry DB tests';
}

use Sauron::DB;
use Sauron::BackEnd;
use Sauron::Approval;

db_connect2() or plan skip_all => 'Cannot connect to test database';
set_muser('approval-retry-test');

my $srvid    = 970001;
my $zoneid   = 970002;
my $hostid   = 970003;
my $approver = 970004;
my $other    = 970005;
my $polid    = 970006;   # one AND level, $approver
my $levelid  = 970007;
my $pol0     = 970008;   # no levels: applied at submission
my $level2   = 970009;   # added after a failed apply

sub cleanup {
    my $rq = "SELECT id FROM dns_change_requests WHERE zone_id=$zoneid";
    db_exec("DELETE FROM dns_change_audit_log WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_approvals WHERE request_id IN ($rq)");
    db_exec("DELETE FROM dns_change_requests WHERE zone_id=$zoneid");
    db_exec("DELETE FROM approval_level_approvers WHERE level_id=$levelid");
    db_exec("DELETE FROM approval_levels WHERE id IN ($levelid,$level2)");
    db_exec("DELETE FROM approval_policies WHERE id IN ($polid,$pol0)");
    db_exec("DELETE FROM a_entries WHERE host IN " .
            "(SELECT id FROM hosts WHERE zone=$zoneid)");
    db_exec("DELETE FROM hosts WHERE zone=$zoneid");
    db_exec("DELETE FROM zones WHERE id=$zoneid");
    db_exec("DELETE FROM servers WHERE id=$srvid");
    db_exec("DELETE FROM users WHERE id IN ($approver,$other)");
}

sub field {
    my ($sql) = @_;
    my @q;
    db_query($sql, \@q);
    return $q[0][0];
}

sub status_of { field("SELECT status FROM dns_change_requests WHERE id=$_[0]") }
sub info_of   { field("SELECT info FROM hosts WHERE id=$hostid") }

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

# update_host() as seen by Sauron::Approval; $fail_apply 1 makes it
# fail, 2 makes it change the host and fail afterwards, 3 die afterwards;
# $during_apply runs first (inside the apply transaction)
my $fail_apply = 0;
my $during_apply;
{
    no warnings qw(redefine prototype);
    my $real = \&Sauron::Approval::update_host;
    *Sauron::Approval::update_host = sub {
        $during_apply->() if ($during_apply);
        return -99 if ($fail_apply == 1);
        my $res = $real->(@_);
        die "update_host died\n" if ($fail_apply == 3);
        return ($fail_apply == 2 ? -98 : $res);
    };
}

sub submit_modify {
    my ($policy, $info) = @_;
    my (%orig, %rec);
    get_host($hostid, \%orig);
    get_host($hostid, \%rec);
    $rec{info} = $info;
    return submit_change_request($zoneid, $policy, $approver, '', 'M',
                                 $hostid, \%rec, \%orig, 'test');
}

sub as_user {
    my ($uid, $superuser) = @_;
    %state = (uid => $uid, superuser => ($superuser ? 'yes' : 'no'));
}

cleanup();
db_exec("INSERT INTO users (id,username) VALUES ($approver,'retry-approver')");
db_exec("INSERT INTO users (id,username) VALUES ($other,'retry-other')");
db_exec("INSERT INTO servers (id,name) VALUES ($srvid,'approval-retry-srv')");
db_exec("INSERT INTO zones (id,server,type,name) " .
        "VALUES ($zoneid,$srvid,'M','approval-retry.example.')");
db_exec("INSERT INTO approval_policies (id,zone_id,name,on_modify) " .
        "VALUES ($polid,$zoneid,'retry-test',true)");
db_exec("INSERT INTO approval_policies (id,zone_id,name,on_modify) " .
        "VALUES ($pol0,$zoneid,'retry-test-nolevel',true)");
db_exec("INSERT INTO approval_levels (id,policy_id,level_order,level_type,name) " .
        "VALUES ($levelid,$polid,1,'A','level 1')");
db_exec("INSERT INTO approval_level_approvers (level_id,user_id) " .
        "VALUES ($levelid,$approver)");
db_exec("INSERT INTO hosts (id,zone,type,domain,info) " .
        "VALUES ($hostid,$zoneid,1,'retry-host','start')");
db_exec("INSERT INTO a_entries (host,ip) VALUES ($hostid,'192.0.2.47')");

subtest 'failed apply: Approve applies again' => sub {
    my $req = submit_modify($polid, 'retried');
    ok($req, 'request submitted');
    is(request_apply_failed($req), 0, 'undecided request is not failed');

    as_user($approver);
    $fail_apply = 1;
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'error', 'apply fails');
    is(status_of($req), 'P', 'request stays pending');
    is(request_apply_failed($req), 1, 'request is marked as failed');

    as_user($other);
    ($st, $msg) = record_approval_decision_web($req, $other, 'A', 'me too');
    is($st, 'error', 'a non-approver cannot apply it again');
    like($msg, qr/not an approver/, '... not an approver');

    as_user($approver);
    $fail_apply = 0;
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'Approve applies it again') or diag($msg);
    is(status_of($req), 'A', 'request approved');
    is(info_of(), 'retried', 'change applied');
    is(field("SELECT COUNT(*) FROM dns_change_audit_log WHERE request_id=$req " .
             "AND event='A' AND message LIKE 'Apply again:%'"), 1,
       'retry is in the audit log');

    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'more');
    is($st, 'error', 'an applied request takes no more decisions');
    is(apply_change($req), 1, 'apply_change() on an applied request: done');
    is(field("SELECT COUNT(*) FROM dns_change_audit_log WHERE request_id=$req " .
             "AND event='P'"), 1, 'change applied only once');
};

subtest 'failed apply: Reject closes the request' => sub {
    my $req = submit_modify($polid, 'closed');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    is(status_of($req), 'P', 'request pending after failed apply');

    my ($st) = record_approval_decision_web($req, $approver, 'R', 'give up');
    is($st, 'rejected', 'Reject closes it');
    is(status_of($req), 'R', 'request rejected');
    is(request_apply_failed($req), 0, 'no longer marked as failed');
    is(info_of(), 'retried', 'change not applied');
};

subtest 'no approval level: superuser applies again' => sub {
    $fail_apply = 1;
    my $req = submit_modify($pol0, 'nolevel');
    $fail_apply = 0;
    ok($req, 'request submitted');
    is(status_of($req), 'P', 'apply at submission failed, request pending');
    is(request_apply_failed($req), 1, 'request is marked as failed');

    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'x');
    is($st, 'error', 'not for a non-superuser');

    as_user($other, 1);
    ($st, $msg) = record_approval_decision_web($req, $other, 'A', 'again');
    is($st, 'ok', 'superuser applies it again') or diag($msg);
    is(status_of($req), 'A', 'request approved');
    is(info_of(), 'nolevel', 'change applied');
};

subtest 'a change applied before the failure is rolled back' => sub {
    my $req = submit_modify($polid, 'half-done');
    as_user($approver);
    $fail_apply = 2;
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    is($st, 'error', 'apply fails');
    is(info_of(), 'nolevel', 'host change rolled back');
    is(status_of($req), 'P', 'request pending');
    is(request_apply_failed($req), 1, 'request is marked as failed');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'close');
    is($st, 'rejected', 'closed');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'again');
    is($st, 'error', 'a closed request takes no more decisions');
};

subtest 'an apply that dies is rolled back and can be retried' => sub {
    my $before = info_of();
    my $req = submit_modify($polid, 'after-die');
    as_user($approver);
    $fail_apply = 3;
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    is($st, 'error', 'apply fails');
    is(info_of(), $before, 'host change rolled back');
    is(request_apply_failed($req), 1, 'request is marked as failed');
    like(field("SELECT message FROM dns_change_audit_log WHERE request_id=$req " .
               "ORDER BY id DESC LIMIT 1"), qr/internal error/,
         'error in the audit log');
    ($st) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'retry applies it (transaction and lock released)');
    is(info_of(), 'after-die', 'change applied');
};

subtest 'a retry that could not run keeps the request failed' => sub {
    my $req = submit_modify($polid, 'not-run');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    # the retry's audit entry with no outcome after it (apply_change()
    # failed before writing one, e.g. on a lock error)
    db_exec("INSERT INTO dns_change_audit_log " .
            "(request_id,user_id,user_name,event,message) " .
            "VALUES ($req,$approver,'retry-approver','A','Apply again: x')");
    is(request_apply_failed($req), 1, 'still marked as failed');
    my ($st) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'Approve applies it');
    is(info_of(), 'not-run', 'change applied');
};

subtest 'a level added after the failure does not apply' => sub {
    my $req = submit_modify($polid, 'late-level');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    db_exec("INSERT INTO approval_levels (id,policy_id,level_order,level_type,name) " .
            "VALUES ($level2,$polid,2,'A','level 2')");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'ok', 'Approve applies it') or diag($msg);
    is(status_of($req), 'A', 'request approved, not moved to level 2');
    is(info_of(), 'late-level', 'change applied');
    db_exec("DELETE FROM approval_levels WHERE id=$level2");
};

subtest 'a decision does not wait for another one' => sub {
    my $req = submit_modify($polid, 'busy');
    # another session (approver) holds the request
    require DBI;
    my $other_dbh = DBI->connect($DB_DSN, $DB_USER, $DB_PASSWORD,
                                 { PrintError => 0 });
    ok($other_dbh, 'second connection') or return;
    $other_dbh->do("SELECT pg_advisory_lock(" .
                   Sauron::Approval::APPLY_LOCK_KEY() . ", $req)");
    as_user($approver);
    my $t0 = time();
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'error', 'decision refused');
    like($msg, qr/busy/, '... request is busy');
    cmp_ok(time() - $t0, '<', 5, '... without waiting');
    # unlock first: disconnect() does not wait for the backend to exit
    $other_dbh->do("SELECT pg_advisory_unlock(" .
                   Sauron::Approval::APPLY_LOCK_KEY() . ", $req)");
    $other_dbh->disconnect();
    ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'ok');
    is($st, 'ok', 'decision taken after the other session let go') or diag($msg);
};

subtest 'no retry over a host changed since the submission' => sub {
    db_exec("UPDATE hosts SET mdate=1000 WHERE id=$hostid");
    my $req = submit_modify($polid, 'stale');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    # someone edits the host meanwhile
    db_exec("UPDATE hosts SET info='edited', mdate=2000 WHERE id=$hostid");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    like($msg, qr/host has changed/, '... host changed');
    is(info_of(), 'edited', 'the newer edit is kept');
    is(request_apply_failed($req), 1, 'still marked as failed');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'outdated');
    is($st, 'rejected', 'the request can be closed');
};

subtest 'no retry over a host first modified after the submission' => sub {
    db_exec("UPDATE hosts SET mdate=NULL WHERE id=$hostid");
    my $req = submit_modify($polid, 'stale2');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    db_exec("UPDATE hosts SET info='edited2', mdate=3000 WHERE id=$hostid");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    is(info_of(), 'edited2', 'the newer edit is kept');
    record_approval_decision_web($req, $approver, 'R', 'outdated');
};

subtest 'host changed just before the apply: checked under a lock' => sub {
    db_exec("UPDATE hosts SET mdate=4000 WHERE id=$hostid");
    my $before = info_of();
    my $req = submit_modify($polid, 'stale3');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    # the edit lands after the check of _retry_or_close()
    db_exec("UPDATE hosts SET info='edited3', mdate=5000 WHERE id=$hostid");
    is(apply_change($req, 1), 0, 'apply refused');
    is(info_of(), 'edited3', 'the newer edit is kept');
    like(field("SELECT message FROM dns_change_audit_log " .
               "WHERE request_id=$req ORDER BY id DESC LIMIT 1"),
         qr/host has changed/, '... audit says why');
    is(request_apply_failed($req), 1, 'still marked as failed');

    # the host row is locked while the change is applied
    db_exec("UPDATE hosts SET info=" . db_encode_str($before) .
            ", mdate=4000 WHERE id=$hostid");
    require DBI;
    my $other_dbh = DBI->connect($DB_DSN, $DB_USER, $DB_PASSWORD,
                                 { PrintError => 0 });
    ok($other_dbh, 'second connection') or return;
    $other_dbh->do("SET lock_timeout = '200ms'");
    my $edited;
    $during_apply = sub {
        $edited = $other_dbh->do("UPDATE hosts SET info='race' " .
                                 "WHERE id=$hostid");
    };
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    $during_apply = undef;
    $other_dbh->disconnect();
    is($st, 'ok', 'retry applied') or diag($msg);
    ok(!$edited, 'an edit meanwhile waits for the host row');
    is(info_of(), 'stale3', 'the change is applied');
};

subtest 'no retry when the original record cannot be read' => sub {
    db_exec("UPDATE hosts SET mdate=6500 WHERE id=$hostid");
    my $req = submit_modify($polid, 'unreadable');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    my $before = info_of();
    # e.g. stored by an old version, or not plain data
    db_exec("UPDATE dns_change_requests SET original_data='do { 1 }' " .
            "WHERE id=$req");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    like($msg, qr/cannot be read\. Reject/, '... reject it');
    is(apply_change($req, 1), 0, 'apply refused');
    like(field("SELECT message FROM dns_change_audit_log " .
               "WHERE request_id=$req ORDER BY id DESC LIMIT 1"),
         qr/original record cannot be read/, '... audit says why');
    is(info_of(), $before, 'change not applied');
    is(request_apply_failed($req), 1, 'still marked as failed');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'unreadable');
    is($st, 'rejected', 'the request can be closed');
};

subtest 'no retry when the host cannot be checked' => sub {
    db_exec("UPDATE hosts SET mdate=6000 WHERE id=$hostid");
    my $req = submit_modify($polid, 'unchecked');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    my $before = info_of();
    $fail_query = qr/SELECT mdate FROM hosts/;
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    like($msg, qr/Cannot check the host/, '... cannot check');
    is(apply_change($req, 1), 0, 'apply refused');
    $fail_query = undef;
    is(info_of(), $before, 'change not applied');
    is(request_apply_failed($req), 1, 'still marked as failed');
    record_approval_decision_web($req, $approver, 'R', 'unchecked');
};

subtest 'no failed apply: levels deleted is not a failure' => sub {
    my $before = info_of();
    my $req = submit_modify($polid, 'level-gone');
    # the levels of the request disappear
    db_exec("UPDATE approval_levels SET policy_id=$pol0 WHERE id=$levelid");
    is(request_apply_failed($req), 0, 'not marked as failed');
    as_user($approver);
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'x');
    is($st, 'error', 'an approver of no level cannot apply it');
    like($msg, qr/Level not found/, '... level not found');
    is(status_of($req), 'P', 'request pending');
    is(info_of(), $before, 'change not applied');
    as_user($other, 1);
    ($st, $msg) = record_approval_decision_web($req, $other, 'R', 'x');
    is($st, 'rejected', 'a superuser can close it');
    db_exec("UPDATE approval_levels SET policy_id=$polid WHERE id=$levelid");
};

subtest 'no retry over a host changed without a new mdate' => sub {
    db_exec("UPDATE hosts SET mdate=8000, expiration=NULL WHERE id=$hostid");
    my $req = submit_modify($polid, 'unexpired');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    # expire-hosts sets the expiration only
    db_exec("UPDATE hosts SET expiration=1 WHERE id=$hostid");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    like($msg, qr/host has changed/, '... host changed');
    is(field("SELECT expiration FROM hosts WHERE id=$hostid"), 1,
       'the host stays expired');
    record_approval_decision_web($req, $approver, 'R', 'expired');
    db_exec("UPDATE hosts SET expiration=NULL WHERE id=$hostid");
};

# last: deletes the test host
subtest 'no retry over a deleted host' => sub {
    db_exec("UPDATE hosts SET mdate=7000 WHERE id=$hostid");
    my $req = submit_modify($polid, 'gone');
    as_user($approver);
    $fail_apply = 1;
    record_approval_decision_web($req, $approver, 'A', 'ok');
    $fail_apply = 0;
    db_exec("DELETE FROM a_entries WHERE host=$hostid");
    db_exec("DELETE FROM hosts WHERE id=$hostid");
    my ($st, $msg) = record_approval_decision_web($req, $approver, 'A', 'again');
    is($st, 'error', 'retry refused');
    like($msg, qr/was deleted/, '... host deleted');
    is(apply_change($req, 1), 0, 'apply refused');
    is(status_of($req), 'P', 'request not marked as applied');
    is(request_apply_failed($req), 1, 'still marked as failed');
    ($st) = record_approval_decision_web($req, $approver, 'R', 'gone');
    is($st, 'rejected', 'the request can be closed');
};

cleanup();
done_testing();
