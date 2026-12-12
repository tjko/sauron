#!/usr/bin/perl
# t/43-motd.t - news (motd) messages in the web UI: only active messages
# are shown at login; a superuser can hide, show, edit and delete them.
# Runs cgi/sauron.cgi as a CGI subprocess.
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/43-motd.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..", "$FindBin::Bin/lib";
use Test::More;
use SauronCGIRun;

# in BEGIN: 'use Sauron::DB' below loads Sauron/DB.pm at compile time
BEGIN {
    my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
    unless (-e $db_link) {
        symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
    }
}

our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run motd CGI tests';
}

use Sauron::DB;
use Sauron::Util;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $uid   = 960301;   # superuser
my $uid2  = 960302;   # plain user
my $srvid = 960303;
my $user  = 'motd-test';
my $user2 = 'motd-test2';
my $pwd   = 'motd-test-pwd';
my $tag   = 'motd-test-msg';
my @sessions;

sub cleanup {
    my $s = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($s)") if ($s);
    for my $sql ("DELETE FROM news WHERE info LIKE '%$tag%'",
                 "DELETE FROM utmp WHERE uid IN ($uid,$uid2)",
                 "DELETE FROM lastlog WHERE uid IN ($uid,$uid2)",
                 "DELETE FROM users WHERE id IN ($uid,$uid2)",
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

sub news_id {
    my ($info) = @_;
    my @q;
    db_query("SELECT id FROM news WHERE info='$info'", \@q);
    return $q[0][0];
}

sub news_exp {
    my ($id) = @_;
    my @q;
    db_query("SELECT coalesce(expiration,0) FROM news WHERE id=$id", \@q);
    return (@q ? $q[0][0] : undef);
}

# log in as $u, returns (cookie, page after login)
sub login {
    my ($u) = @_;
    my $c = cookie_of(req());
    my $out = req(cookie => $c, method => 'POST', token => 1,
                  param => { login => 'yes', login_name => $u,
                             login_pwd => $pwd });
    return (cookie_of($out) || $c, $out);
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid,'$user','" . pwd_make($pwd, 0) . "',true)");
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid2,'$user2','" . pwd_make($pwd, 0) . "',false)");
setup_ok("INSERT INTO servers (id,name) VALUES ($srvid,'motd-test-srv')");

my $now = time();
setup_ok("INSERT INTO news (server,info,cdate,cuser) " .
         "VALUES (-1,'$tag-active',$now,'$user')");
setup_ok("INSERT INTO news (server,info,cdate,cuser,expiration) " .
         "VALUES (-1,'$tag-expired',$now,'$user'," . ($now - 60) . ")");
setup_ok("INSERT INTO news (server,info,cdate,cuser,expiration) " .
         "VALUES (-1,'$tag-future',$now,'$user'," . ($now + 86400) . ")");
my $id_active  = news_id("$tag-active");
my $id_expired = news_id("$tag-expired");

my ($c, $out) = login($user);
unless ($out =~ /Login ok/) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'cannot log in: ' . ($err // 'no output (config file missing?)');
}
like($out, qr/\Q$tag-active\E/, 'login page shows an active message');
like($out, qr/\Q$tag-future\E/, '... and one expiring in the future');
unlike($out, qr/\Q$tag-expired\E/, '... but not an expired one');

$out = req(cookie => $c, param => { menu => 'login', sub => 'motd' });
like($out, qr/\Q$tag-expired\E/, 'News page lists the hidden message too');
like($out, qr/data-motd-state="hidden"/, '... marked as hidden');
like($out, qr/name="motdhide_hide"/, '... superuser gets the Hide button');

# Hide without the form token: refused
$out = req(cookie => $c, method => 'POST',
           param => { menu => 'login', sub => 'motdhide',
                      motdhide_id => $id_active, motdhide_hide => 'Hide' });
is(news_exp($id_active), 0, 'Hide without the token is not acted on');

$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdhide',
                      motdhide_id => $id_active, motdhide_hide => 'Hide' });
like($out, qr/News message hidden/, 'Hide with the token');
ok(news_exp($id_active) > 0 && news_exp($id_active) <= time(),
   '... expiration set to now');

$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdhide',
                      motdhide_id => $id_expired, motdhide_show => 'Show' });
like($out, qr/News message shown again/, 'Show a hidden message');
is(news_exp($id_expired), 0, '... expiration cleared');

my (undef, $page) = login($user);
unlike($page, qr/\Q$tag-active\E/, 'hidden message is not shown at login');
like($page, qr/\Q$tag-expired\E/, 'shown message is back at login');

# Edit: set an expiration date in the past through the form
$out = req(cookie => $c, param => { menu => 'login', sub => 'motdedit',
                                    news_id => $id_expired });
like($out, qr/name="motdedit_info"/, 'Edit form');
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdedit',
                      motdedit_id => $id_expired, motdedit_re_edit => 1,
                      motdedit_server => -1,
                      motdedit_info => "$tag-edited",
                      motdedit_expiration => '01-01-2020',
                      motdedit_submit => 'Apply' });
like($out, qr/News record successfully updated/, 'Edit applied');
my @q;
db_query("SELECT info, expiration FROM news WHERE id=$id_expired", \@q);
is($q[0][0], "$tag-edited", '... message changed');
ok($q[0][1] > 0 && $q[0][1] < $now, '... expiration date set');

# Edit the text only: the expiration keeps its time of day (the form shows
# only the date, which would be turned into midnight)
my $id_future = news_id("$tag-future");
my $exp_future = news_exp($id_future);
my ($fd, $fm, $fy) = (localtime($exp_future))[3,4,5];
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdedit',
                      motdedit_id => $id_future, motdedit_re_edit => 1,
                      motdedit_server => -1,
                      motdedit_info => "$tag-future-edited",
                      motdedit_expiration => sprintf('%02d.%02d.%04d', $fd, $fm+1, $fy+1900),
                      motdedit_submit => 'Apply' });
like($out, qr/News record successfully updated/, 'Edit the text only');
is(news_exp($id_future), $exp_future, '... expiration time unchanged');

# A message with HTML put in by SQL keeps its markup when only its
# expiration date is edited (the form encodes < and > of a changed text)
my $html = "$tag-html <b>bold</b>";
setup_ok("INSERT INTO news (server,info,cdate,cuser) " .
         "VALUES (-1,E'\\n\\n$html\\t ',$now,'$user')");
# as the browser sends it back: one newline after <textarea> dropped,
# trailing whitespace cut by the form, CRLF line ends
my $html_stored = "\n\n$html\t ";
my $id_html = news_id($html_stored);
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdedit',
                      motdedit_id => $id_html, motdedit_re_edit => 1,
                      motdedit_server => -1,
                      motdedit_info => "\r\n$html",
                      motdedit_expiration => '+3d',
                      motdedit_submit => 'Apply' });
like($out, qr/News record successfully updated/, 'Edit the date of an HTML message');
ok(defined news_id($html_stored), '... markup and whitespace kept');
ok(news_exp($id_html) > time() + 2*86400, '... expiration date set');

# An impossible date is refused as invalid data (timelocal() used to die)
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdedit',
                      motdedit_id => $id_html, motdedit_re_edit => 1,
                      motdedit_server => -1, motdedit_info => $html,
                      motdedit_expiration => '31-02-2027',
                      motdedit_submit => 'Apply' });
like($out, qr/Invalid data in form/, 'impossible expiration date refused');

# Delete
$out = req(cookie => $c, param => { menu => 'login', sub => 'motddel',
                                    news_id => $id_active });
like($out, qr/name="motddel_confirm"/, 'Delete asks for confirmation');
ok(defined news_exp($id_active), '... nothing deleted yet');
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motddel',
                      motddel_id => $id_active, motddel_confirm => 'Delete' });
like($out, qr/News record successfully deleted/, 'Delete confirmed');
ok(!defined news_exp($id_active), '... message deleted');

# Add a message with an expiration date
$out = req(cookie => $c, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'addmotd',
                      motdadd_re_edit => 1, motdadd_server => -1,
                      motdadd_info => "$tag-added",
                      motdadd_expiration => '+2d',
                      motdadd_submit => 'Create News' });
like($out, qr/News record successfully added/, 'Add with an expiration date');
my $id_added = news_id("$tag-added");
ok($id_added && news_exp($id_added) > time() + 86400,
   '... expiration date stored');

# A plain user: no actions, cannot hide
my ($c2) = login($user2);
$out = req(cookie => $c2, param => { menu => 'login', sub => 'motd' });
unlike($out, qr/name="motdhide_hide"/, 'plain user gets no Hide button');
like($out, qr/\Q$tag-added\E/, 'plain user sees an active message');
unlike($out, qr/\Q$tag-edited\E/, '... but not a hidden one');
$out = req(cookie => $c2, method => 'POST', token => 1,
           param => { menu => 'login', sub => 'motdhide',
                      motdhide_id => $id_expired, motdhide_hide => 'Hide' });
like($out, qr/administrator priviliges required/, 'plain user cannot hide');

done_testing();
