#!/usr/bin/perl
# t/42-array-field-owner.t - an edit form changes only rows of its record
#
# The rows of a list field (MX, TXT, ... of a host) carry their ids in
# hidden form fields. update_array_field() deleted or updated the row with
# the id sent, so an id of another host's row changed that row (GitHub
# issue svamberg/sauron#25). Runs update_array_field() against the
# database: the row of another record is left alone (and the call fails,
# so the edit is not reported as saved), the record's own rows are
# changed, and the statements are valid SQL.
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/42-array-field-owner.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

BEGIN {
    my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
    unless (-e $db_link) {
        symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
    }
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;
our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run update_array_field DB tests';
}

use Sauron::DB;
use Sauron::BackEnd;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $srvid  = 960301;
my $zoneid = 960302;
my $hosta  = 960303;
my $hostb  = 960304;

sub cleanup {
    db_exec("DELETE FROM txt_entries WHERE type=2 AND ref IN ($hosta,$hostb)");
    db_exec("DELETE FROM a_entries WHERE host IN ($hosta,$hostb)");
    db_exec("DELETE FROM hosts WHERE zone=$zoneid");
    db_exec("DELETE FROM zones WHERE id=$zoneid");
    db_exec("DELETE FROM servers WHERE id=$srvid");
}

my $cleanup_needed = 0;
END { local $?; cleanup() if $cleanup_needed; }

sub setup_ok {
    my ($sql) = @_;
    db_exec($sql) >= 0 or BAIL_OUT("setup failed: $sql: " . db_lasterrormsg());
}

# id of a new row; the INSERT returns it
sub new_id {
    my ($sql) = @_;
    my @q;
    db_query("$sql RETURNING id", \@q) >= 0 && @q
        or BAIL_OUT("setup failed: $sql: " . db_lasterrormsg());
    return $q[0][0];
}

sub txt_of {
    my ($id) = @_;
    my @q;
    db_query("SELECT txt FROM txt_entries WHERE id=$id", \@q);
    return @q ? $q[0][0] : undef;
}

# update_array_field() for the TXT rows of host A, as update_host() calls it
sub update_txt_a {
    my (@rows) = @_;
    return update_array_field('txt_entries', 3, 'txt,comment,type,ref',
                              'txt_l', { id => $hosta, txt_l => [[], @rows] },
                              "2,$hosta");
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO servers (id,name) VALUES ($srvid,'owner-test')");
setup_ok("INSERT INTO zones (id,server,name,type,reverse) " .
         "VALUES ($zoneid,$srvid,'owner.example','M',false)");
for my $h ([$hosta, 'a'], [$hostb, 'b']) {
    setup_ok("INSERT INTO hosts (id,zone,type,domain) " .
             "VALUES ($h->[0],$zoneid,1,'$h->[1]')");
}
my $txta = new_id("INSERT INTO txt_entries (type,ref,txt) " .
                  "VALUES (2,$hosta,'a-txt')");
my $txtb = new_id("INSERT INTO txt_entries (type,ref,txt) " .
                  "VALUES (2,$hostb,'b-txt')");
my $ipb  = new_id("INSERT INTO a_entries (host,ip) VALUES ($hostb,'192.0.2.42')");

subtest 'rows of another record are left alone' => sub {
    is(update_txt_a([$txtb, 'changed', '', 1]), -8, 'update with the id of B: -8');
    is(txt_of($txtb), 'b-txt', "B's row is not changed");
    is(update_txt_a([$txtb, 'b-txt', '', -1]), -8, 'delete with the id of B: -8');
    is(txt_of($txtb), 'b-txt', "B's row is not deleted");
    is(update_array_field('a_entries', 4, 'ip,reverse,forward,host', 'ip',
                          { id => $hosta, ip => [[], [$ipb, '192.0.2.42',
                                                      't', 't', -1]] },
                          "$hosta"), -8, 'delete an address of B as A: -8');
    my @q;
    db_query("SELECT host FROM a_entries WHERE id=$ipb", \@q);
    is($q[0][0], $hostb, "B's address is not deleted");
};

subtest 'rows of the record are changed' => sub {
    is(update_txt_a([$txta, 'a-new', 'c', 1]), 0, 'update own row');
    is(txt_of($txta), 'a-new', 'changed');
    is(update_txt_a([$txta, 'a-new', 'c', -1]), 0, 'delete own row');
    is(txt_of($txta), undef, 'deleted');
};

subtest 'a non-numeric id is refused' => sub {
    is(update_txt_a(["$txtb OR true", 'x', '', -1]), -4, '-4');
    is(txt_of($txtb), 'b-txt', 'nothing deleted');
};

done_testing();
