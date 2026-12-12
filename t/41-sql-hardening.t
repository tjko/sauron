#!/usr/bin/perl
# t/41-sql-hardening.t - values put into SQL by the backend are checked or
# quoted
#
# update_array_field() put the row ids of hidden form fields into DELETE
# and UPDATE as they were, and changed a row of any record (GitHub issue
# svamberg/sauron#25). save_state(), get_net_ip_policy(), delete_user(),
# get_user_group_id() and get_free_ip_by_net() interpolated text and ids
# without quoting or checking them (svamberg/sauron#21, #30).
#
# db_query()/db_exec() are replaced by fakes that record the SQL, so no
# database is needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

# Ensure DB.pm symlink exists; in BEGIN, as 'use Sauron::BackEnd' below
# loads Sauron/DB.pm at compile time.
BEGIN {
    my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
    unless (-e $db_link) {
        symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
    }
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;

use Sauron::BackEnd;

# every statement run; queries return the rows in @rows (once), db_exec()
# returns $exec_rows
my (@sql, @rows);
my $exec_rows = 1;
{
    no warnings 'redefine';
    *Sauron::BackEnd::db_query = sub ($$;@) {
        my ($s, $aref) = @_;
        push @sql, $s;
        @{$aref} = @rows;
        @rows = ();
        return 0;
    };
    *Sauron::BackEnd::db_exec = sub ($) { push @sql, $_[0]; return $exec_rows; };
    *Sauron::BackEnd::db_begin = sub () { return 0; };
    *Sauron::BackEnd::db_commit = sub () { return 0; };
    *Sauron::BackEnd::db_rollback = sub () { return 0; };
    *Sauron::BackEnd::update_history = sub { return 0; };
}

my $Q = "x' OR 1=1 --";        # a value that ends a quoted string
my $Q_SQL = "'x'' OR 1=1 --'"; # ... quoted by db_encode_str()

subtest 'update_array_field' => sub {
    my $call = sub {
        my (@list) = @_;
        @sql = ();
        return update_array_field('txt_entries', 3, 'txt,comment,type,ref',
                                  'txt_l', { id => 7, txt_l => [[], @list] },
                                  '2,7');
    };
    is($call->([12, 'a', '', -1]), 0, 'delete an existing row');
    is($sql[0], "DELETE FROM txt_entries WHERE id=12 AND type='2' AND ref='7' RETURNING id",
       '... only if it belongs to the record');
    is($call->([12, 'a', 'c', 1]), 0, 'update an existing row');
    like($sql[0], qr/ WHERE id=12 AND type='2' AND ref='7' RETURNING id$/,
         '... only if it belongs to the record');
    $exec_rows = 0;
    is($call->([12, 'a', '', -1]), -8, 'no such row in the record: -8');
    is($call->([12, 'a', 'c', 1]), -8, '... also for update');
    $exec_rows = 1;
    is($call->(['12 OR 1=1', 'a', '', -1]), -4, 'non-numeric id: -4');
    is($call->(['12; DELETE FROM hosts', 'a', '', 1]), -4, '... also for update');
    is(scalar(@sql), 0, '... and nothing is run');
    is($call->(['', 'new', '', 2]), 0, 'a new row needs no id');
    like($sql[0], qr/^INSERT INTO txt_entries \(txt,comment,type,ref\) VALUES\('new', NULL,2,7\)$/,
         '... and is added to the record');
    is($call->(['x', 'a', '', 0]), 0, 'an unchanged row is not looked at');
    is(update_array_field('txt_entries', 3, 'txt,comment,type,ref', 'txt_l',
                          { id => 7, txt_l => [[]] }, '7'),
       -3, 'record values not matching the columns: -3');
};

subtest 'save_state' => sub {
    @sql = ();
    @rows = ([1, 'abc']);
    is(save_state('abc', { auth => 'yes', mode => 0, uid => '5 OR 1=1',
                           sid => 9, serverid => 3, server => $Q,
                           zoneid => -1, zone => $Q, user => $Q,
                           addr => $Q, login => 100 }), 1, 'saved');
    my $u = $sql[-1];
    like($u, qr/server=\Q$Q_SQL\E /, 'server name quoted');
    like($u, qr/zone=\Q$Q_SQL\E /, 'zone name quoted');
    like($u, qr/uname=\Q$Q_SQL\E /, 'user name quoted');
    like($u, qr/addr=\Q$Q_SQL\E /, 'address quoted');
    unlike($u, qr/uid=/, 'a non-numeric uid is left out');
    like($u, qr/sid=9 .*serverid=3 .*zoneid=-1 .*login=100 /s, 'numbers kept');
    @sql = ();
    is(save_state("abc' OR '1'='1", {}), -1, 'a session id that is not hex: -1');
    is(scalar(@sql), 0, '... and nothing is run');
    my %st;
    is(load_state("abc'--", \%st), 0, 'load_state: not hex: 0');
    is(remove_state("abc'--"), -1, 'remove_state: not hex: -1');
    is(scalar(@sql), 0, '... and nothing is run');
};

subtest 'get_net_ip_policy' => sub {
    @sql = ();
    is(get_net_ip_policy(1, "192.0.2.1' OR '1'='1"), 0, 'invalid address: 0');
    is(get_net_ip_policy('1 OR 1=1', '192.0.2.1'), 0, 'invalid server: 0');
    is(scalar(@sql), 0, '... and nothing is run');
    @rows = ([10]);
    is(get_net_ip_policy(1, '192.0.2.1/32'), 10, 'policy of the net');
};

subtest 'get_free_ip_by_net' => sub {
    @sql = ();
    is(get_free_ip_by_net(1, "192.0.2.0/24' OR '1'='1", '', '', 0),
       'S:Invalid server or address', 'invalid net');
    is(get_free_ip_by_net('1 OR 1=1', '192.0.2.0/24', '', '', 0),
       'S:Invalid server or address', 'invalid server');
    is(scalar(@sql), 0, '... and nothing is run');
};

subtest 'delete_user and get_user_group_id' => sub {
    @sql = ();
    is(delete_user(5, 'u', 0, '', 1000, $Q), 0, 'user anonymized');
    my ($upd) = grep { /^update users/ } @sql;
    like($upd, qr/'LOCKED:REMOVED', NULL, 1000, \Q$Q_SQL\E\)/,
         'no expiration: NULL; muser quoted');
    @sql = ();
    get_user_group_id($Q);
    is($sql[0], "SELECT id FROM user_groups WHERE name=$Q_SQL",
       'group name quoted');
};

done_testing();
