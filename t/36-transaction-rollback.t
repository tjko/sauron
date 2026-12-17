#!/usr/bin/perl
# t/36-transaction-rollback.t - error paths do not leave a transaction open
#
# update_zone() returned -199 (no zone type) and -200 (master zone without
# its '@' host record), add_host() -10 (%{id} sequence lookup failed) and
# add_net() -100/-101 (invalid network) after db_begin() without
# db_rollback(). The transaction stayed open: the next db_begin() failed
# with "Already in a transaction" and the half-done change could be
# committed by a later, unrelated db_commit()
# (GitHub issues svamberg/sauron#45, #46, #47).
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/36-transaction-rollback.t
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
our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run transaction rollback DB tests';
}

use Sauron::DB;
use Sauron::BackEnd;

db_connect2() or plan skip_all => 'Cannot connect to test database';
set_muser('txn-rollback-test');

my $srvid  = 960001;
my $zoneid = 960002;

sub cleanup {
    db_exec("DELETE FROM hosts WHERE zone=$zoneid");
    db_exec("DELETE FROM zones WHERE id=$zoneid");
    db_exec("DELETE FROM nets WHERE server=$srvid");
    db_exec("DELETE FROM servers WHERE id=$srvid");
}

# A transaction left open makes begin_work() fail; start and roll back a
# new one to tell. Warnings from DBI ("Already in a transaction") are
# collected so they do not clutter the output.
sub no_open_transaction {
    my ($name) = @_;
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $ok = eval { db_begin() };
    if ($ok) {
        db_rollback();
    } else {
        # leave a clean connection for the next test
        eval { db_rollback() };
    }
    ok($ok, "$name: no transaction left open")
        or diag(join('', @warn), $@);
}

sub zone_name {
    my @q;
    db_query("SELECT name FROM zones WHERE id=$zoneid", \@q);
    return @q ? $q[0][0] : undef;
}

cleanup();
db_exec("INSERT INTO servers (id,name) VALUES ($srvid,'txn-test-srv')");
db_exec("INSERT INTO zones (id,server,type,name,reverse) " .
        "VALUES ($zoneid,$srvid,'M','txn-test.example','f')");

subtest 'update_zone without a type (-199)' => sub {
    # no type key at all: an empty type would fail the zones CHECK
    my $r = update_zone({ id => $zoneid, name => 'renamed.example',
                          reverse => 'f' });
    is($r, -199, 'update_zone returns -199');
    no_open_transaction('update_zone -199');
    is(zone_name(), 'txn-test.example', 'zone rename was rolled back');
};

subtest "update_zone of a master zone without '\@' host (-200)" => sub {
    db_exec("DELETE FROM hosts WHERE zone=$zoneid AND domain='\@'");
    my $r = update_zone({ id => $zoneid, name => 'renamed.example',
                          reverse => 'f', type => 'M' });
    is($r, -200, 'update_zone returns -200');
    no_open_transaction('update_zone -200');
    is(zone_name(), 'txn-test.example', 'zone rename was rolled back');
};

subtest 'add_net with an invalid network (-100)' => sub {
    my $r = add_net({ server => $srvid, net => 'not-a-net',
                      subnet => 't', dummy => 'f' });
    is($r, -100, 'add_net returns -100');
    no_open_transaction('add_net -100');
};

subtest 'add_host when the %{id} lookup fails (-10)' => sub {
    no warnings 'redefine';
    # make the nextval() query fail as a database error would
    local *Sauron::BackEnd::db_query = sub {
        return -1 if ($_[0] =~ /nextval/);
        return &Sauron::DB::db_query(@_);
    };
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $r = add_host({ zone => $zoneid, type => 1,
                       domain => 'h-%{id}', ip => '192.0.2.10' });
    is($r, -10, 'add_host returns -10');
    no_open_transaction('add_host -10');
    my @q;
    Sauron::DB::db_query("SELECT count(*) FROM hosts WHERE zone=$zoneid " .
                         "AND domain LIKE 'h-%'", \@q);
    is($q[0][0], 0, 'no host was added');
};

cleanup();
done_testing();
