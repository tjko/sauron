#!/usr/bin/perl
# t/38-session-login.t - session id replaced at login, account checked on
# every request
#
# The session id did not change at login, so an id known before the login
# (one planted in the victim's browser) became an authenticated session
# (GitHub issue svamberg/sauron#39). The superuser flag and the account
# expiration were taken from the session only, so a removed superuser
# flag or an expired account kept working until the session timed out
# (svamberg/sauron#37). Runs cgi/sauron.cgi as a CGI subprocess.
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/38-session-login.t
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

our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run session CGI tests';
}

use Sauron::DB;
use Sauron::Util;
require Sauron::BackEnd;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $cgi  = "$FindBin::Bin/../cgi/sauron.cgi";
my $uid  = 960101;
my $user = 'session-test';
my $pwd  = 'session-test-pwd';

# anonymous sessions (uid -1) the test creates
my @sessions;

sub cleanup {
    my $anon = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($anon)") if ($anon);
    for my $sql ("DELETE FROM utmp WHERE uid=$uid",
                 "DELETE FROM lastlog WHERE uid=$uid",
                 "DELETE FROM users WHERE id=$uid") {
        db_exec($sql) >= 0 or diag("cleanup failed: $sql: " . db_lasterrormsg());
    }
}

# Also on BAIL_OUT/die: do not leave the test superuser behind.
my $cleanup_needed = 0;
END { local $?; cleanup() if $cleanup_needed; }

sub setup_ok {
    my ($sql) = @_;
    db_exec($sql) >= 0 or BAIL_OUT("setup failed: $sql: " . db_lasterrormsg());
}

# Run sauron.cgi as a GET request with the given session id; returns the
# output and the session id of a Set-Cookie header (if any).
sub run_cgi {
    my ($sid, %param) = @_;
    my $path = delete $param{_path} // '';
    my $qs = join('&', map { "$_=$param{$_}" } sort keys %param);
    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    local $ENV{REQUEST_METHOD}    = 'GET';
    local $ENV{QUERY_STRING}      = $qs;
    local $ENV{PATH_INFO}         = $path;
    local $ENV{HTTP_COOKIE}       = $sid ? "$sid" : '';
    local $ENV{REMOTE_ADDR}       = '127.0.0.1';
    local $ENV{SCRIPT_NAME}       = '/cgi-bin/sauron.cgi';
    local $ENV{SERVER_NAME}       = 'localhost';
    local $ENV{SERVER_PORT}       = '80';
    # Load the script with 'do' (see t/23-context-bar.t)
    open(my $fh, '-|', $^X, '-e',
         'unshift @INC, shift; $0 = shift; do $0; die $@ if $@;',
         "$FindBin::Bin/..", $cgi) or die "Cannot run $cgi: $!";
    local $/;
    my $out = <$fh>;
    close($fh);
    $out //= '';
    my ($set) = $out =~ /^Set-Cookie:\s*(sauron-[^=;\s]+=[0-9A-Fa-f]+)/mi;
    push @sessions, $set if ($set);
    return ($out, $set);
}

# utmp row of a "sauron-<id>=<hex>" cookie: [auth, superuser, uid],
# or [] if there is none
sub utmp_row {
    my ($c) = @_;
    my ($hex) = $c =~ /=([0-9A-Fa-f]+)$/;
    my @q;
    db_query("SELECT auth,superuser,uid FROM utmp WHERE cookie='$hex'", \@q);
    return @q ? $q[0] : [];
}

sub logged_in {
    my ($out) = @_;
    return ($out !~ /name="login_pwd"/ && $out =~ /s-sidebar/) ? 1 : 0;
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid,'$user','" . pwd_make($pwd, 0) . "',true)");

my ($out, $before) = run_cgi('');
unless ($before) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'sauron.cgi did not start a session: ' .
                     ($err // 'no output (config file missing?)');
}

# $before is the id an attacker could have planted before the login
my $after;
($out, $after) = run_cgi($before, login => 'yes', login_name => $user,
                         login_pwd => $pwd);
like($out, qr/Login ok/, 'login') or BAIL_OUT('cannot log in');
ok($after, 'the login sends a session cookie');
isnt($after, $before, 'the login replaces the session id');
is(utmp_row($before)->[0], 'f', 'the old session id is not authenticated');

{
    # a second (double-clicked) login with the same session id
    my ($o, $c) = run_cgi($before, login => 'yes', login_name => $user,
                          login_pwd => $pwd);
    unlike($o, qr/Login ok/, 'a second login with the replaced id does not log in');
    ok(!$c, '... and sends no new cookie');
}

# logging in again from a logged-in session (/login): the replaced row
# keeps no user
my ($second, $third);
($out, $second) = run_cgi('');
($out, $second) = run_cgi($second, login => 'yes', login_name => $user,
                          login_pwd => $pwd);
run_cgi($second, _path => '/login');
($out, $third) = run_cgi($second, login => 'yes', login_name => $user,
                         login_pwd => $pwd);
like($out, qr/Login ok/, 'login again after /login');
ok($third && $third ne $second, '... with a new session id');
is_deeply([@{utmp_row($second)}[0,2]], ['f', -1],
          'the replaced session is anonymous');

my $set;
($out, $set) = run_cgi($before, menu => 'hosts');
ok(!logged_in($out), 'the old session id does not give access');
ok(!$set, '... and a request sent with it during the login does not ' .
          'replace the new cookie');

($out) = run_cgi($after, menu => 'servers');
ok(logged_in($out), 'the new session id gives access');
is(utmp_row($after)->[1], 't', 'session is a superuser session');

# The replaced session stays retired (mode -1): a request that loaded it
# before the login and saves its state afterwards does not make it
# authenticated again, and the login form shown for it does not make it
# login-pending again (a delayed login with it would replace the cookie).
subtest 'the replaced session stays retired' => sub {
    my ($hex) = $before =~ /=([0-9A-Fa-f]+)$/;
    my @m;
    db_query("SELECT mode FROM utmp WHERE cookie='$hex'", \@m);
    is($m[0][0], -1, 'the replaced session is retired');
    # a request that loaded the session as logged in saves it late
    Sauron::BackEnd::save_state($hex, { auth => 'yes', superuser => 'yes',
                                        uid => $uid, user => $user,
                                        addr => '127.0.0.1', mode => 0 });
    is_deeply(utmp_row($before), ['f', 'f', -1],
              'a late save_state() does not authenticate it again');
    my ($o, $c) = run_cgi($before, menu => 'servers');
    ok(!logged_in($o), '... and it gives no access');
    ok(!$c, '... and sends no new cookie');
    @m = ();
    db_query("SELECT mode FROM utmp WHERE cookie='$hex'", \@m);
    is($m[0][0], -1, 'the login form shown for it does not re-arm the login');
    ($o, $c) = run_cgi($before, login => 'yes', login_name => $user,
                       login_pwd => $pwd);
    unlike($o, qr/Login ok/, 'a delayed login with it does not log in');
    ok(!$c, '... and sends no new cookie');
};

subtest 'failed login replaces the session id too' => sub {
    my ($o, $c0) = run_cgi('');
    my ($o2, $c1) = run_cgi($c0, login => 'yes', login_name => $user,
                            login_pwd => 'wrong');
    like($o2, qr/Login failed/, 'login fails');
    ok($c1 && $c1 ne $c0, 'new session id');
    is(utmp_row($c0)->[0], 'f', 'old session not authenticated');
};

setup_ok("UPDATE users SET superuser=false WHERE id=$uid");
($out) = run_cgi($after, menu => 'servers');
ok(logged_in($out), 'still logged in after the superuser flag was removed');
is(utmp_row($after)->[1], 'f', 'session is no longer a superuser session');

my @sid;
db_query("SELECT sid FROM utmp WHERE cookie='" .
         ($after =~ /=([0-9A-Fa-f]+)$/)[0] . "'", \@sid);
setup_ok("UPDATE users SET expiration=" . (time() - 60) . " WHERE id=$uid");
($out) = run_cgi($after, menu => 'servers');
ok(!logged_in($out), 'an expired account is logged out');
like($out, qr/Your account is not valid/, '... with a message');
is_deeply(utmp_row($after), [], 'the session is removed');
my @ll;
db_query("SELECT state FROM lastlog WHERE sid=" . ($sid[0][0] // -1), \@ll);
is($ll[0][0], 2, 'lastlog: logged out');

setup_ok("UPDATE users SET expiration=NULL WHERE id=$uid");
($out, $after) = run_cgi('');
($out, $after) = run_cgi($after, login => 'yes', login_name => $user,
                         login_pwd => $pwd);
like($out, qr/Login ok/, 'login again');

# Logout of an account that just expired is still a logout
setup_ok("UPDATE users SET expiration=" . (time() - 60) . " WHERE id=$uid");
($out) = run_cgi($after, _path => '/logout');
like($out, qr/You have been logged out/, 'logout works for an expired account');
setup_ok("UPDATE users SET expiration=NULL WHERE id=$uid");

($out, $after) = run_cgi('');
($out, $after) = run_cgi($after, login => 'yes', login_name => $user,
                         login_pwd => $pwd);
like($out, qr/Login ok/, 'login once more');
setup_ok("DELETE FROM users WHERE id=$uid");
($out) = run_cgi($after, menu => 'servers');
ok(!logged_in($out), 'a deleted account is logged out');

done_testing();
