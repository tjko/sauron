#!/usr/bin/perl
# t/44-login-limit.t - limit on failed web logins, weak hashes replaced at
# login
#
# Passwords could be guessed without any limit, and old MD5/DES hashes
# stayed in the database (GitHub issue svamberg/sauron#44). Runs
# cgi/sauron.cgi as a CGI subprocess with the default limits (5 failures of
# one user from one address, 20 from one address, 900 s window).
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/44-login-limit.t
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
    plan skip_all => 'Set SAURON_TEST_DSN to run login limit CGI tests';
}

use Sauron::DB;
use Sauron::Util;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $uid  = 960401;
my $user = 'login-limit-test';
my $pwd  = 'login-limit-pwd';
# documentation addresses (RFC 5737): no other test logs in from them
my ($A, $B, $C, $D) = map { "192.0.2.$_" } (41, 42, 43, 44);
my $addrs = join(',', map { "'$_'" } ($A, $B, $C, $D));

my @sessions;

sub cleanup {
    my $anon = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($anon)") if ($anon);
    for my $sql ("DELETE FROM utmp WHERE uid=$uid",
                 "DELETE FROM lastlog WHERE uid=$uid",
                 "DELETE FROM login_failures WHERE addr IN ($addrs)",
                 "DELETE FROM users WHERE id=$uid") {
        db_exec($sql) >= 0 or diag("cleanup failed: $sql: " . db_lasterrormsg());
    }
}

my $cleanup_needed = 0;
my $renamed = 0;
END {
    local $?;
    db_exec("ALTER TABLE login_failures_t44 RENAME TO login_failures") if $renamed;
    cleanup() if $cleanup_needed;
}

sub setup_ok {
    my ($sql) = @_;
    db_exec($sql) >= 0 or BAIL_OUT("setup failed: $sql: " . db_lasterrormsg());
}

sub one_value {
    my ($sql) = @_;
    my @q;
    db_query($sql, \@q) >= 0 or BAIL_OUT("query failed: $sql: " . db_lasterrormsg());
    return @q ? $q[0][0] : undef;
}

# a login from $addr in a new session; returns the page
sub login {
    my ($addr, $name, $password) = @_;
    my $out = cgi_request(addr => $addr);
    my $c = cookie_of($out);
    return '' unless ($c);
    push @sessions, $c;
    $out = cgi_request(cookie => $c, addr => $addr, method => 'POST',
                       token => 1,
                       param => { login => 'yes', login_name => $name,
                                  login_pwd => $password });
    my $set = cookie_of($out);
    push @sessions, $set if ($set);
    return $out;
}

sub failures {
    my ($addr, $name) = @_;
    my $sql = "SELECT COUNT(*) FROM login_failures WHERE addr='$addr'";
    $sql .= " AND username='$name'" if (defined $name);
    return one_value($sql);
}

cleanup();
$cleanup_needed = 1;

if (db_query("SELECT 1 FROM login_failures LIMIT 1", []) < 0) {
    plan skip_all => 'no login_failures table (run sql/dbconvert_1.7to1.8)';
}

my $md5 = pwd_make($pwd, 0);
setup_ok("INSERT INTO users (id,username,password,last_pwd) " .
         "VALUES ($uid,'$user','$md5',12345)");

my $out = cgi_request(addr => $A);
unless (cookie_of($out)) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'sauron.cgi did not start a session: ' .
                     ($err // 'no output (config file missing?)');
}

# --- a weak hash is replaced at login ---------------------------------
like(login($A, $user, $pwd), qr/Login ok/, 'login with an MD5 hash');
my $new = one_value("SELECT password FROM users WHERE id=$uid");
like($new, qr{\ACRYPT:\$6\$rounds=\d+\$}, 'the MD5 hash is replaced by SHA-512 crypt');
is(one_value("SELECT last_pwd FROM users WHERE id=$uid"), 12345,
   '... the password change time is kept');
like(login($A, $user, $pwd), qr/Login ok/, 'login with the new hash');
is(one_value("SELECT password FROM users WHERE id=$uid"), $new,
   'a current hash is not replaced again');

# --- failures of one user from one address -----------------------------
for my $i (1..5) {
    my $o = login($A, $user, "wrong-$i");
    unlike($o, qr/Login ok/, "wrong password $i fails");
}
is(failures($A, $user), 5, 'five failures recorded');
$out = login($A, $user, $pwd);
unlike($out, qr/Login ok/, 'the right password is refused after five failures');
like($out, qr/Too many failed logins/, '... with a message');
is(failures($A, $user), 5, '... and is not recorded as a failure');

like(login($B, $user, $pwd), qr/Login ok/, 'the same user logs in from another address');

# --- a successful login clears the user's failures from that address ---
login($B, $user, 'wrong') for (1..2);
is(failures($B, $user), 2, 'two failures from the other address');
like(login($B, $user, $pwd), qr/Login ok/, 'login after two failures');
is(failures($B, $user), 0, '... clears them');

# --- an unknown user is a failure too ------------------------------------
unlike(login($C, 'no-such-user-44', 'x'), qr/Login ok/, 'unknown user fails');
is(failures($C, 'no-such-user-44'), 1, '... and is recorded');

# --- failures of any user from one address --------------------------------
my $now = time();
setup_ok("INSERT INTO login_failures (username,addr,date) VALUES " .
         join(',', map { "('guess-$_','$C',$now)" } (1..19)));
is(failures($C), 20, 'twenty failures of other users from one address');
$out = login($C, $user, $pwd);
unlike($out, qr/Login ok/, 'a login from that address is refused');
like($out, qr/Too many failed logins/, '... with a message');

# --- failures older than the window do not count, and are removed -------
my $old = $now - 1000;
setup_ok("INSERT INTO login_failures (username,addr,date) VALUES " .
         join(',', map { "('$user','$D',$old)" } (1..5)));
login($D, $user, 'wrong');
is(failures($D, $user), 1, 'old failures are removed at the next failure');
like(login($D, $user, $pwd), qr/Login ok/, 'old failures do not count');

# --- a DES hash is not replaced by a longer password that matched --------
setup_ok("UPDATE users SET password='" . pwd_crypt_unix('longpassword', 'ab') .
         "' WHERE id=$uid");
db_exec("DELETE FROM login_failures WHERE addr IN ($addrs)");
like(login($A, $user, 'longpassXXXX'), qr/Login ok/,
     'DES: the first 8 characters are enough');
like(one_value("SELECT password FROM users WHERE id=$uid"), qr/\ACRYPT:\S{13}\z/,
     '... and the DES hash is kept (the rest may be a typo)');
setup_ok("UPDATE users SET password='" . pwd_crypt_unix('short-pw', 'ab') .
         "' WHERE id=$uid");
like(login($A, $user, 'short-pw'), qr/Login ok/, 'DES: an 8-character password');
like(one_value("SELECT password FROM users WHERE id=$uid"), qr{\ACRYPT:\$6\$},
     '... is replaced by SHA-512 crypt');

# DES ignores the 8th bit: a non-ASCII password may match another one
setup_ok("UPDATE users SET password='" . pwd_crypt_unix('abcdefgh', 'ab') .
         "' WHERE id=$uid");
like(login($A, $user, "\xc3\xa1bcdefgh"), qr/Login ok/,
     "DES: '\x{e1}bcdefgh' matches 'abcdefgh'");
like(one_value("SELECT password FROM users WHERE id=$uid"), qr/\ACRYPT:\S{13}\z/,
     '... and the DES hash is kept');
setup_ok("UPDATE users SET password='" . pwd_crypt_unix('short-pw', 'ab') .
         "' WHERE id=$uid");

# --- without the table the login works (and logs an error) ---------------
setup_ok("ALTER TABLE login_failures RENAME TO login_failures_t44");
$renamed = 1;
like(login($A, $user, 'short-pw'), qr/Login ok/,
     'login works without the login_failures table');
unlike(login($A, $user, 'wrong'), qr/Login ok/, '... a wrong password fails');
setup_ok("ALTER TABLE login_failures_t44 RENAME TO login_failures");
$renamed = 0;

done_testing();
