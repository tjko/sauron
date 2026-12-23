#!/usr/bin/perl
# t/49-approval-payload-sig.t - signature of the approval form payload
#
# The payload was signed with md5(SAURON_KEY|uid|payload), and
# SAURON_KEY is empty by default: any user could sign a forged payload.
# Now it is an HMAC-SHA256 with a random key in the settings table.
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/49-approval-payload-sig.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;
use Digest::MD5 qw(md5_hex);

my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run approval signature DB tests';
}

use Sauron::DB;
use Sauron::Approval;

db_connect2() or plan skip_all => 'Cannot connect to test database';

sub key_of {
    my @q;
    db_query("SELECT value FROM settings WHERE setting='approval_key'", \@q);
    return (@q > 0 ? $q[0][0] : undef);
}

my $saved = key_of();
db_exec("DELETE FROM settings WHERE setting='approval_key'");

my $sig = approval_payload_signature(5, 'payload');
like($sig, qr/^[0-9a-f]{64}\z/, 'HMAC-SHA256 signature');
like(key_of(), qr/^[0-9a-f]{64}\z/, 'a random key is made on first use');
is(approval_payload_signature(5, 'payload'), $sig, 'the same key next time');
isnt(approval_payload_signature(6, 'payload'), $sig, 'bound to the user');
isnt(approval_payload_signature(5, 'payload2'), $sig, 'bound to the payload');
isnt($sig, md5_hex('|5|payload'), 'not the old signature without a key');

db_exec("UPDATE settings SET value='short' WHERE setting='approval_key'");
is(approval_payload_signature(5, 'payload'), undef,
   'no signature with an unusable key');

db_exec("DELETE FROM settings WHERE setting='approval_key'");
db_exec("INSERT INTO settings (setting,value) VALUES ('approval_key'," .
        db_encode_str($saved) . ")") if (defined $saved);

done_testing();
