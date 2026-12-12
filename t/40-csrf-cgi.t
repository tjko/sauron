#!/usr/bin/perl
# t/40-csrf-cgi.t - form token checked by sauron.cgi
#
# A submitted form (or a link that changes something) without the form
# token of the session is not acted on; the login form must be posted
# with the token of the login page (GitHub issue svamberg/sauron#40).
# Runs cgi/sauron.cgi as a CGI subprocess.
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/40-csrf-cgi.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..", "$FindBin::Bin/lib";
use Test::More;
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
    plan skip_all => 'Set SAURON_TEST_DSN to run CSRF CGI tests';
}

use Sauron::DB;
use Sauron::Util;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $uid   = 960201;
my $srvid = 960202;
my $zoneid = 960203;
my $user  = 'csrf-test';
my $pwd   = 'csrf-test-pwd';
my @sessions;

sub cleanup {
    my $s = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($s)") if ($s);
    for my $sql ("DELETE FROM utmp WHERE uid=$uid",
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

sub logged_in {
    my ($out) = @_;
    return ($out !~ /name="login_pwd"/ && $out =~ /s-sidebar/) ? 1 : 0;
}

sub user_server {
    my @q;
    db_query("SELECT server FROM users WHERE id=$uid", \@q);
    return $q[0][0];
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid,'$user','" . pwd_make($pwd, 0) . "',true)");
setup_ok("INSERT INTO servers (id,name) VALUES ($srvid,'csrf-test-srv')");
setup_ok("INSERT INTO zones (id,server,type,name,reverse) " .
         "VALUES ($zoneid,$srvid,'M','csrf.example',false)");

my $out = req();
my $c = cookie_of($out);
unless ($c) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'sauron.cgi did not start a session: ' .
                     ($err // 'no output (config file missing?)');
}
like($out, qr/name="csrf_token" value="\Q${\ csrf_token_of($c)}\E"/,
     'the login form carries the token of the session');

my %login = (login => 'yes', login_name => $user, login_pwd => $pwd);

$out = req(cookie => $c, method => 'GET', param => \%login, token => 1);
unlike($out, qr/Login ok/, 'login by GET (a link) is refused');
like($out, qr/login form has expired/, '... with a message');

$out = req(cookie => $c, method => 'POST', param => \%login);
unlike($out, qr/Login ok/, 'login without the token is refused');

$out = req(cookie => $c, method => 'POST', param => \%login, token => 1);
like($out, qr/Login ok/, 'login with the token') or BAIL_OUT('cannot log in');
$c = cookie_of($out);
like($out, qr/name="csrf_token" value="\Q${\ csrf_token_of($c)}\E"/,
     'the Continue form carries the token of the new session');

$out = req(cookie => $c, param => { menu => 'servers', server_list => $srvid });
ok(logged_in($out), 'navigation without a token works');
like($out, qr/name="csrf_token" value="\Q${\ csrf_token_of($c)}\E"/,
     'forms on the page carry the token');
req(cookie => $c, param => { menu => 'zones', selected_zone => 'csrf.example' });

$out = req(cookie => $c, param => { menu => 'login' });
like($out, qr/sub=save&amp;csrf_token=\Q${\ csrf_token_of($c)}\E|sub=save&csrf_token=\Q${\ csrf_token_of($c)}\E/,
     'the "Save defaults" menu link carries the token');

$out = req(cookie => $c, param => { menu => 'login', sub => 'save' });
like($out, qr/form was not accepted/, 'sub=save without the token is refused');
unlike($out, qr/Defaults saved/, '... not acted on');
is(user_server(), -1, '... nothing saved');

$out = req(cookie => $c, method => 'POST',
           param => { menu => 'login', sub => 'save',
                      csrf_token => csrf_token_of('sauron-x=' . ('ab' x 16)) });
like($out, qr/form was not accepted/, 'a token of another session is refused');
is(user_server(), -1, '... nothing saved');

$out = req(cookie => $c, param => { menu => 'login', sub => 'save' },
           token => 1);
like($out, qr/Defaults saved/, 'sub=save with the token is acted on');
is(user_server(), $srvid, '... the default server is saved');

done_testing();
