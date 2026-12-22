#!/usr/bin/perl
# t/50-approval-payload-cgi.t - a forged approval form payload
#
# The approval form carries the change as a signed Data::Dumper payload.
# Its signature was md5(SAURON_KEY|uid|payload) with an empty
# SAURON_KEY by default, and sauron.cgi read the payload with eval: any
# user who could edit a host ran Perl code in the web server. Now the
# signature is an HMAC with a secret key and the payload is read as
# data only.
# Runs cgi/sauron.cgi as a CGI subprocess.
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/50-approval-payload-cgi.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..", "$FindBin::Bin/lib";
use Test::More;
use File::Temp ();
use MIME::Base64 qw(encode_base64);
use Digest::MD5 qw(md5_hex);
use SauronCGIRun;

# Ensure DB.pm symlink (mirrors t/10)
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run approval payload CGI tests';
}

use Sauron::DB;
use Sauron::Util;
use Sauron::Approval;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $uid    = 960501;
my $srvid  = 960502;
my $zoneid = 960503;
my $polid  = 960504;
my $hostid = 960505;
my $user   = 'payload-test';
my $pwd    = 'payload-test-pwd';
my @sessions;

sub cleanup {
    my $s = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($s)") if ($s);
    my $rq = "SELECT id FROM dns_change_requests WHERE zone_id=$zoneid";
    for my $sql ("DELETE FROM dns_change_audit_log WHERE request_id IN ($rq)",
                 "DELETE FROM dns_change_approvals WHERE request_id IN ($rq)",
                 "DELETE FROM dns_change_requests WHERE zone_id=$zoneid",
                 "DELETE FROM approval_policies WHERE id=$polid",
                 "DELETE FROM hosts WHERE zone=$zoneid",
                 "DELETE FROM utmp WHERE uid=$uid",
                 "DELETE FROM lastlog WHERE uid=$uid",
                 "DELETE FROM users WHERE id=$uid",
                 "DELETE FROM zones WHERE id=$zoneid",
                 "DELETE FROM servers WHERE id=$srvid") {
        db_exec($sql) >= 0 or diag("cleanup failed: $sql: " . db_lasterrormsg());
    }
}
my $cleanup_needed = 0;
END { local $?; cleanup() if $cleanup_needed; }

sub setup_ok {
    my ($sql) = @_;
    db_exec($sql) >= 0 or BAIL_OUT("setup failed: $sql: " . db_lasterrormsg());
}

sub req {
    my $out = cgi_request(@_);
    if (my $c = cookie_of($out)) { push @sessions, $c; }
    return $out;
}

sub requests {
    my @q;
    db_query("SELECT count(*) FROM dns_change_requests WHERE zone_id=$zoneid",
             \@q);
    return $q[0][0];
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid,'$user','" . pwd_make($pwd, 0) . "',true)");
setup_ok("INSERT INTO servers (id,name) VALUES ($srvid,'payload-test-srv')");
setup_ok("INSERT INTO zones (id,server,type,name,reverse) " .
         "VALUES ($zoneid,$srvid,'M','payload.example',false)");
setup_ok("INSERT INTO approval_policies (id,zone_id,name,on_delete) " .
         "VALUES ($polid,$zoneid,'payload-test',true)");
setup_ok("INSERT INTO hosts (id,zone,type,domain) " .
         "VALUES ($hostid,$zoneid,1,'victim')");

my $out = req();
my $c = cookie_of($out);
unless ($c) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'sauron.cgi did not start a session: ' .
                     ($err // 'no output (config file missing?)');
}
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { login => 'yes', login_name => $user,
                      login_pwd => $pwd });
like($out, qr/Login ok/, 'logged in') or BAIL_OUT('cannot log in');
$c = cookie_of($out);
req(cookie => $c, param => { menu => 'servers', server_list => $srvid });
req(cookie => $c, param => { menu => 'zones',
                             selected_zone => 'payload.example' });

my $dir = File::Temp->newdir;
my $marker = "$dir/pwned";

sub submit {
    my ($payload, $sig) = @_;
    my $b64 = encode_base64($payload, '');
    return req(cookie => $c, method => 'POST', token => 1,
               param => { menu => 'hosts', sub => 'approval_submit',
                          approval_payload => $b64,
                          approval_sig => $sig->($b64),
                          approval_reason => 'test',
                          approval_submit_btn => 'Submit for approval' });
}

my $code = "do { open(my \$f, '>', '$marker'); close(\$f); " .
           "{ zoneid => $zoneid } }";
my $old_sig = sub { md5_hex('|' . $uid . '|' . $_[0]) };
my $new_sig = sub { approval_payload_signature($uid, $_[0]) };

$out = submit($code, $old_sig);
like($out, qr/Invalid or expired approval submission/,
     'a payload with the old keyless signature is refused');
ok(!-e $marker, '... its code is not run');

$out = submit($code, $new_sig);
like($out, qr/Cannot read pending approval request data/,
     'a signed payload with code is not read');
ok(!-e $marker, '... its code is not run');

my $change = "do { open(my \$f, '>', '$marker'); close(\$f); {} }";
my $payload = approval_serialize({ zoneid => $zoneid, operation => 'D',
                                   host_type => 1, domain => 'victim',
                                   host_id => $hostid,
                                   change_data => $change });
$out = submit($payload, $new_sig);
like($out, qr/Invalid change data/, 'change data with code is not read');
ok(!-e $marker, '... its code is not run');
is(requests(), 0, 'no request made');

$payload = approval_serialize({
    zoneid => $zoneid, operation => 'D', host_type => 1, domain => 'victim',
    host_id => $hostid,
    change_data => approval_serialize({ id => $hostid, domain => 'victim' }),
    original_data => approval_serialize({ id => $hostid, domain => 'victim',
                                          info => "it's \\ \x{e9}" }) });
$out = submit($payload, $new_sig);
like($out, qr/Change submitted for approval \(request \d+\)/,
     'a payload signed by the server makes the request');
is(requests(), 1, '... one request');
my @q;
db_query("SELECT original_data FROM dns_change_requests WHERE zone_id=$zoneid",
         \@q);
is_deeply(approval_deserialize($q[0][0]),
          { id => $hostid, domain => 'victim', info => "it's \\ \x{e9}" },
          '... with its data');

done_testing();
