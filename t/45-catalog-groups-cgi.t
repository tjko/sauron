#!/usr/bin/perl
# t/45-catalog-groups-cgi.t - deleting and adding catalog zone groups in
# the web UI
#
# The confirmation page of "Delete" kept grp_action=delete in its hidden
# field (a sticky CGI value), so "Confirm Delete" showed the page again
# and the group was never deleted; "Cancel" sent grp_action=confirm_delete
# as well; after a delete, the add form sent the old action. Group
# comments were shown without HTML escaping. Runs cgi/sauron.cgi as a CGI
# subprocess.
#
# Needs the installed config file (the CGI connects with its DB settings);
# skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/45-catalog-groups-cgi.t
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
    plan skip_all => 'Set SAURON_TEST_DSN to run catalog group CGI tests';
}

use Sauron::DB;
use Sauron::Util;

db_connect2() or plan skip_all => 'Cannot connect to test database';

my $uid    = 960501;
my $srvid  = 960502;
my $catid  = 960503;
my $memid  = 960504;
my $user   = 'catgrp-test';
my $pwd    = 'catgrp-test-pwd';
my @sessions;

sub cleanup {
    my $s = join(',', map { /=([0-9A-Fa-f]+)$/ ? "'$1'" : () } @sessions);
    db_exec("DELETE FROM utmp WHERE cookie IN ($s)") if ($s);
    for my $sql ("DELETE FROM utmp WHERE uid=$uid",
                 "DELETE FROM lastlog WHERE uid=$uid",
                 "DELETE FROM users WHERE id=$uid",
                 "DELETE FROM zone_catalog_groups WHERE zone_catalog_id IN " .
                 "(SELECT id FROM zone_catalogs WHERE catalog_zone_id=$catid)",
                 "DELETE FROM zone_catalogs WHERE catalog_zone_id=$catid",
                 "DELETE FROM catalog_group_defs WHERE catalog_zone_id=$catid",
                 "DELETE FROM zones WHERE id IN ($catid,$memid)",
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

sub count {
    my ($sql) = @_;
    my @q;
    db_query($sql, \@q) >= 0 or BAIL_OUT("query failed: $sql: " . db_lasterrormsg());
    return $q[0][0];
}

sub groups {
    my ($name) = @_;
    return count("SELECT COUNT(*) FROM catalog_group_defs " .
                 "WHERE catalog_zone_id=$catid AND group_name='$name'");
}

my $c;
sub req {
    my (%p) = @_;
    my $out = cgi_request(cookie => $c, %p);
    if (my $n = cookie_of($out)) { push @sessions, $n; $c = $n; }
    return $out;
}

# a form of the catalog group page, as the browser sends it
sub post {
    my (%param) = @_;
    return req(method => 'POST', token => 1,
               param => { menu => 'zones', sub => 'CatalogGroups', %param });
}

cleanup();
$cleanup_needed = 1;
setup_ok("INSERT INTO users (id,username,password,superuser) " .
         "VALUES ($uid,'$user','" . pwd_make($pwd, 0) . "',true)");
setup_ok("INSERT INTO servers (id,name) VALUES ($srvid,'catgrp-test-srv')");
setup_ok("INSERT INTO zones (id,server,type,name,reverse) " .
         "VALUES ($catid,$srvid,'C','catgrp-cat.example',false)");
setup_ok("INSERT INTO zones (id,server,type,name,reverse) " .
         "VALUES ($memid,$srvid,'M','catgrp-member.example',false)");
setup_ok("INSERT INTO catalog_group_defs (catalog_zone_id,group_name,comment) " .
         "VALUES ($catid,'grpA','<script>alert(1)</script>')");
setup_ok("INSERT INTO zone_catalogs (catalog_zone_id,member_zone_id) " .
         "VALUES ($catid,$memid)");
setup_ok("INSERT INTO zone_catalog_groups (zone_catalog_id,group_name) " .
         "SELECT id,'grpA' FROM zone_catalogs WHERE catalog_zone_id=$catid");

my $out = req();
unless (cookie_of($out)) {
    my ($err) = $out =~ /(Error: [^<\n]*|Can't locate \S+)/;
    plan skip_all => 'sauron.cgi did not start a session: ' .
                     ($err // 'no output (config file missing?)');
}
$out = req(method => 'POST', token => 1,
           param => { login => 'yes', login_name => $user, login_pwd => $pwd });
like($out, qr/Login ok/, 'login') or BAIL_OUT('cannot log in');
req(param => { menu => 'servers', server_list => $srvid });
req(param => { menu => 'zones', selected_zone => 'catgrp-cat.example' });

$out = req(param => { menu => 'zones', sub => 'CatalogGroups' });
like($out, qr/Catalog Zone Groups/, 'group list');
like($out, qr/selected_zone=catgrp-cat\.example">&laquo; Back to zone catgrp-cat\.example</,
     'the back link');
like($out, qr/&lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'the comment is escaped');
unlike($out, qr/<script>alert\(1\)/, '... not put into the page as HTML');

# Delete: the confirmation page
$out = post(grp_action => 'delete', grp_del_name => 'grpA');
like($out, qr/Delete group: grpA/, 'Delete shows the confirmation page');
like($out, qr/catgrp-member\.example/, '... with the zone using the group');
like($out, qr/name="grp_action" value="confirm_delete"/,
     '... whose form confirms the delete');
unlike($out, qr/name="grp_action" value="delete"/,
       '... not the sticky value of this request');

# Cancel keeps the group
$out = post(grp_action => 'confirm_delete', grp_del_name => 'grpA',
            grp_cancel_del => 'Cancel');
like($out, qr/Group not deleted/, 'Cancel');
is(groups('grpA'), 1, '... keeps the group');

# Confirm deletes it, with its assignments
$out = post(grp_action => 'confirm_delete', grp_del_name => 'grpA',
            grp_confirm_del => 'Confirm Delete');
like($out, qr/Group (?:'|&#39;)grpA(?:'|&#39;) deleted/, 'Confirm Delete');
is(groups('grpA'), 0, '... deletes the group');
is(count("SELECT COUNT(*) FROM zone_catalog_groups WHERE group_name='grpA' " .
         "AND zone_catalog_id IN (SELECT id FROM zone_catalogs " .
         "WHERE catalog_zone_id=$catid)"), 0, '... and its assignments');
like($out, qr/name="grp_action" value="add"/,
     'the add form on that page adds (no sticky confirm_delete)');

# Add after a delete
$out = post(grp_action => 'add', grp_new_name => 'grpB',
            grp_new_comment => 'second', grp_add_submit => 'Add Group');
like($out, qr/Group (?:'|&#39;)grpB(?:'|&#39;) added/, 'Add Group');
is(groups('grpB'), 1, '... adds the group');
unlike($out, qr/name="grp_new_name"[^>]*value="grpB"/,
       '... and the add form is empty again');

done_testing();
