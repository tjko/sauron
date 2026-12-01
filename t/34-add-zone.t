#!/usr/bin/perl
# t/34-add-zone.t - add_zone() refuses a zone that already exists
#
# zones_key covers only the literal (name,server) pair; add_zone() also
# refuses the same name with/without the trailing dot or in another case
# (IPv6 reverse zones were stored with a trailing dot by cidr2arpa()),
# returning -201. Other servers are not affected. copy_zone() does the
# same check.
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/34-add-zone.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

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
    plan skip_all => 'Set SAURON_TEST_DSN to run add_zone DB tests';
}

use Sauron::DB;
use Sauron::BackEnd;

db_connect2() or plan skip_all => 'Cannot connect to test database';
set_muser('addzone-test');

my $srvid  = 934001;
my $srvid2 = 934002;

sub cleanup {
    for my $id ($srvid, $srvid2) {
        my @q;
        db_query("SELECT id FROM servers WHERE id=$id", \@q);
        delete_server($id) if (@q > 0);
    }
}

sub zone {
    my ($server, $name, $reverse) = @_;
    return add_zone({ server => $server, name => $name, type => 'M',
                      reverse => ($reverse ? 't' : 'f') });
}

cleanup();
db_exec("INSERT INTO servers (id,name) VALUES ($srvid,'addzone-srv')");
db_exec("INSERT INTO servers (id,name) VALUES ($srvid2,'addzone-srv2')");

ok(zone($srvid, 'dup.example') > 0, 'new zone added');
is(zone($srvid, 'dup.example'), -201, 'same name refused');
is(zone($srvid, 'dup.example.'), -201, 'trailing dot refused');
is(zone($srvid, 'DUP.Example'), -201, 'other case refused');
ok(zone($srvid2, 'dup.example') > 0, 'same name on another server added');

my $v6 = '0.1.0.0.8.b.d.0.1.0.0.2.ip6.arpa';
db_exec("INSERT INTO zones (server,type,reverse,name) " .
        "VALUES ($srvid,'M',true,'$v6.')");
is(zone($srvid, $v6, 1), -201,
   'IPv6 reverse zone stored with trailing dot refused');

my @q;
db_query("SELECT id FROM zones WHERE server=$srvid AND name='dup.example'", \@q);
my $dupid = $q[0][0];
is(copy_zone($dupid, $srvid, 'DUP.example.', 0), -201,
   'copy_zone to an existing name (other case, trailing dot) refused');
my $copyid = copy_zone($dupid, $srvid, 'dup-copy.example', 0);
ok($copyid > 0, 'copy_zone to a new name works') or diag("res=$copyid");

db_query("SELECT count(*) FROM zones WHERE server=$srvid", \@q);
is($q[0][0], 3, 'no extra zones on the server');

cleanup();
done_testing();
