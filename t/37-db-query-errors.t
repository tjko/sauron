#!/usr/bin/perl
# t/37-db-query-errors.t - a failed database query is not "free / not in use"
#
# ip_in_use(), domain_in_use(), hostname_in_use(), the *_with_pending()
# checks, auto_address(), next_free_ip() and get_free_ip_by_net() ignored
# the db_query() result. A failed query left an empty result, which read as
# "address/name not in use", so a duplicate address or name could be
# assigned (GitHub issues svamberg/sauron#27, #48).
#
# db_query() is replaced by a fake, so no database is needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

# Ensure DB.pm symlink exists for transitive imports
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;
our %perms = (alevel => 0);

use Sauron::BackEnd;
use Sauron::Approval;

# Each rule is [qr/sql/, rc, [rows]]; the first rule matching the query
# decides: a negative rc fails the query, otherwise the rows are returned.
# A query no rule matches returns no rows.
my @rules;
sub fake_db_query($$;@) {
    my ($sql, $aref) = @_;
    @{$aref} = ();
    for my $r (@rules) {
        next unless ($sql =~ $r->[0]);
        return $r->[1] if ($r->[1] < 0);
        push @{$aref}, @{$r->[2] || []};
        return 0;
    }
    return 0;
}
{
    no warnings 'redefine';
    *Sauron::BackEnd::db_query = \&fake_db_query;
    *Sauron::Approval::db_query = \&fake_db_query;
}

my $FAIL = -2;  # db_query(): execute failed
my $ALL  = qr/./s;

subtest 'ip_in_use' => sub {
    @rules = ([$ALL, $FAIL]);
    is(ip_in_use(1, '192.0.2.10'), -3, 'query fails: -3');
    @rules = ([qr/a_entries/, 0, [[42]]]);
    is(ip_in_use(1, '192.0.2.10'), 1, 'address in use: 1');
    @rules = ();
    is(ip_in_use(1, '192.0.2.10'), 0, 'address free: 0');
    is(ip_in_use(0, '192.0.2.10'), -1, 'invalid server: -1');
    is(ip_in_use(1, 'bogus'), -2, 'invalid address: -2');
};

subtest 'domain_in_use' => sub {
    @rules = ([$ALL, $FAIL]);
    is(domain_in_use(1, 'www'), -2, 'query fails: -2');
    @rules = ([qr/FROM hosts/, 0, [[7]]]);
    is(domain_in_use(1, 'www'), 7, 'name in use: host id');
    @rules = ();
    is(domain_in_use(1, 'www'), 0, 'name free: 0');
    is(domain_in_use(0, 'www'), -1, 'invalid zone: -1');

    # the name is quoted, not pasted into the SQL
    my $sql;
    local *Sauron::BackEnd::db_query = sub { $sql = $_[0]; @{$_[1]} = (); 0 };
    domain_in_use(1, "x' OR 'a'='a");
    like($sql, qr/domain='x'' OR ''a''=''a'/, 'quote in the name is escaped');
};

subtest 'hostname_in_use' => sub {
    @rules = ([$ALL, $FAIL]);
    is(hostname_in_use(1, 'www2'), -3, 'query fails: -3');
    @rules = ([qr/FROM hosts/, 0, [[9]]]);
    is(hostname_in_use(1, 'www2'), 9, 'name in use: host id');
    @rules = ();
    is(hostname_in_use(1, 'www2'), 0, 'name free: 0');
    is(hostname_in_use(1, '_bad'), -2, 'invalid name: -2');
};

subtest 'ip_in_use_with_pending' => sub {
    @rules = ([qr/a_entries/, $FAIL]);
    is_deeply([ip_in_use_with_pending(1, '192.0.2.10', 0)], ['error', -3],
              'hosts query fails');
    @rules = ([qr/dns_change_requests/, $FAIL]);
    is_deeply([ip_in_use_with_pending(1, '192.0.2.10', 0)], ['error', -3],
              'pending requests query fails');
    @rules = ([qr/dns_change_requests/, 0,
               [[5, "\$VAR1 = { 'ip' => [ [ 0, '192.0.2.10' ] ] };"]]]);
    is_deeply([ip_in_use_with_pending(1, '192.0.2.10', 0)], ['pending', 5],
              'pending request found');
    @rules = ();
    is_deeply([ip_in_use_with_pending(1, '192.0.2.10', 0)], [undef, undef],
              'address free');
};

subtest 'domain_in_use_with_pending' => sub {
    @rules = ([qr/FROM hosts/, $FAIL]);
    is_deeply([domain_in_use_with_pending(1, 'www', 0)], ['error', -3],
              'hosts query fails');
    @rules = ([qr/dns_change_requests/, $FAIL]);
    is_deeply([domain_in_use_with_pending(1, 'www', 0)], ['error', -3],
              'pending requests query fails');
    @rules = ([qr/FROM hosts/, 0, [[3]]]);
    is_deeply([domain_in_use_with_pending(1, 'www', 0)], ['hosts', 3],
              'name in use');
    @rules = ();
    is_deeply([domain_in_use_with_pending(1, 'www', 0)], [undef, undef],
              'name free');
};

subtest 'approval conflict check' => sub {
    my $rec = { domain => 'www', ip => [[0, '192.0.2.10']] };
    @rules = ([qr/FROM hosts h WHERE/, $FAIL]);
    my ($msg, $failed) =
        Sauron::Approval::_check_resource_conflict('A', 0, 1, 1, $rec, 0);
    ok($failed, 'domain check fails: reported as a failed check');
    like($msg, qr/database error/, 'message says database error');

    @rules = ([qr/a_entries/, $FAIL]);
    ($msg, $failed) =
        Sauron::Approval::_check_resource_conflict('A', 0, 1, 1, $rec, 0);
    ok($failed, 'IP check fails: reported as a failed check');

    my $mod = { ip => [[], [1, '192.0.2.11', 't', 't', 1]] };
    ($msg, $failed) =
        Sauron::Approval::_check_resource_conflict('M', 5, 1, 1, $mod, 0);
    ok($failed, 'IP check on modify fails: reported as a failed check');

    @rules = ([qr/FROM hosts h WHERE/, 0, [[3]]]);
    ($msg, $failed) =
        Sauron::Approval::_check_resource_conflict('A', 0, 1, 1, $rec, 0);
    like($msg, qr/Domain conflict/, 'a real conflict is still a conflict');
    ok(!$failed, '... and not a failed check');

    @rules = ();
    ($msg, $failed) =
        Sauron::Approval::_check_resource_conflict('A', 0, 1, 1, $rec, 0);
    ok(!defined $msg && !$failed, 'no conflict');
};

subtest 'auto_address' => sub {
    my $range = [qr/FROM nets/, 0, [['192.0.2.0/24', '192.0.2.10', '192.0.2.20']]];
    @rules = ([qr/FROM nets/, $FAIL]);
    is(auto_address(1, '192.0.2.0/24'), 'Database error', 'nets query fails');
    @rules = ($range, [qr/a_entries/, $FAIL]);
    is(auto_address(1, '192.0.2.0/24'), 'Database error',
       'used addresses query fails: no address offered');
    @rules = ($range, [qr/a_entries/, 0, [['192.0.2.10']]]);
    is(auto_address(1, '192.0.2.0/24'), '192.0.2.11', 'first free address');
};

subtest 'next_free_ip' => sub {
    @rules = ([qr/FROM nets/, $FAIL]);
    is(next_free_ip(1, '192.0.2.10'), '', 'nets query fails');
    @rules = ([qr/FROM nets/, 0, [['192.0.2.0/24']]], [qr/a_entries/, $FAIL]);
    is(next_free_ip(1, '192.0.2.10'), '',
       'used addresses query fails: no address offered');
    @rules = ([qr/FROM nets/, 0, [['192.0.2.0/24']]],
              [qr/a_entries/, 0, [['192.0.2.11']]]);
    is(next_free_ip(1, '192.0.2.10'), '192.0.2.12', 'next free address');
};

subtest 'get_free_ip_by_net' => sub {
    my $net   = '192.0.2.0/24';
    my $range = [qr/range_start/, 0, [['192.0.2.10', '192.0.2.20']]];
    my $dberr = 'S:Database error';

    for my $policy (0, 10) {
        @rules = ([qr/range_start/, $FAIL]);
        is(get_free_ip_by_net(1, $net, '', '', $policy), $dberr,
           "policy $policy: range query fails");
        @rules = ($range, [qr/a\.ip = /, $FAIL]);
        is(get_free_ip_by_net(1, $net, '', '', $policy), $dberr,
           "policy $policy: ip_in_use fails");
        @rules = ($range, [qr/a\.ip = /, 0, [[1]]], [qr/not in/, $FAIL]);
        is(get_free_ip_by_net(1, $net, '', '', $policy), $dberr,
           "policy $policy: free address query fails");
    }
    @rules = ($range);
    is(get_free_ip_by_net(0, $net, '', '', 0), 'S:Invalid server or address',
       'invalid server is not reported as a database error');
    is(get_free_ip_by_net(1, $net, '', '', 0), '192.0.2.10',
       'policy 0: start of the range is free');
    is(get_free_ip_by_net(1, $net, '', '', 10), '192.0.2.20',
       'policy 10: end of the range is free');

    my $net6 = '2001:db8::/64';
    @rules = ([qr/a_entries/, $FAIL]);
    is(get_free_ip_by_net(1, $net6, '001122334455', '', 20), $dberr,
       'policy 20 (MAC based): query fails');
    is(get_free_ip_by_net(1, $net6, '', '192.0.2.5', 30), $dberr,
       'policy 30 (IPv4 based): query fails');
    @rules = ();
    like(get_free_ip_by_net(1, $net6, '001122334455', '', 20),
         qr/^2001:db8::11:2233:4455$/i, 'policy 20: address from the MAC');
};

done_testing();
