#!/usr/bin/perl
# t/35-login-security.t - session id, session cookie and login form hardening
#
# Covers fixes for GitHub issues #39 (session token entropy, client-chosen
# prefix, cookie attributes), #40/#63 (login form forwarding every request
# parameter) and #44 (CR/LF injection into the external auth program).
# No database needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use File::Temp qw(tempdir);
use Test::More;

# Ensure DB.pm symlink exists for transitive imports
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SERVER_ID = 'test';
our $SAURON_SECURE_COOKIES = 0;
our %state;

use NetAddr::IP;
use CGI qw/:standard/;
use Sauron::Util;
use Sauron::CGI::Utils;

# =========================================================================
# random_hex (session id source)
# =========================================================================
{
    my $a = random_hex(16);
    my $b = random_hex(16);
    like($a, qr/\A[0-9a-f]{32}\z/, 'random_hex(16) gives 32 hex characters');
    isnt($a, $b, 'two session ids differ');
    is(random_hex(0), undef, 'random_hex(0) gives undef');
}

# =========================================================================
# session_cookie: HttpOnly, SameSite=Lax, Secure on request
# =========================================================================
{
    my $c = session_cookie('/sauron', 'abc', '+7d');
    like($c, qr/\Asauron-test=abc;/, 'cookie name and value');
    like($c, qr/; HttpOnly/, 'cookie is HttpOnly');
    like($c, qr/; SameSite=Lax/, 'cookie is SameSite=Lax');
    unlike($c, qr/; secure/i, 'no Secure without SAURON_SECURE_COOKIES');

    local $main::SAURON_SECURE_COOKIES = 1;
    like(session_cookie('/sauron', 'abc', '+7d'), qr/; secure/i,
         'Secure with SAURON_SECURE_COOKIES');
}

# =========================================================================
# make_cookie ignores the sauronSessionId cookie (no client-chosen prefix)
# =========================================================================
{
    no warnings 'redefine';
    my $saved;
    local *Sauron::CGI::Utils::save_state = sub { $saved = $_[0]; return 1 };
    local $ENV{HTTP_COOKIE} = 'sauronSessionId=1234567890';
    local $ENV{REMOTE_ADDR} = '192.0.2.1';
    CGI::initialize_globals();
    my $sid;
    my $c = make_cookie('/sauron', \$sid);
    like($sid, qr/\A[0-9a-f]{32}\z/, 'session id is 32 hex characters');
    unlike($sid, qr/\A1234567890/, 'session id has no client-chosen prefix');
    is($saved, $sid, 'the new session is saved under that id');
    like($c, qr/; HttpOnly/, 'new session cookie is HttpOnly');
}

# =========================================================================
# login_forward_params: only navigation parameters pass the login form
# =========================================================================
sub forwarded {
    my ($query) = @_;
    local $ENV{REQUEST_METHOD} = 'GET';
    local $ENV{QUERY_STRING} = $query;
    CGI::initialize_globals();
    CGI::delete_all();
    my $q = CGI->new;
    $CGI::Q = $q;
    my %h;
    my $html = login_forward_params();
    while ($html =~ /<input type="hidden" name="([^"]+)" value="([^"]*)"/g) {
        $h{$1} = $2;
    }
    return \%h;
}

{
    my $h = forwarded('menu=hosts&h_id=42&sub=Delete&selected_zone=example.cz');
    is_deeply($h, { menu => 'hosts', h_id => 42, sub => 'Delete',
                    selected_zone => 'example.cz' },
              'navigation parameters are forwarded');

    $h = forwarded('menu=hosts&h_id=42&sub=Delete&ap_confirm=1'
                   . '&passwd_new1=x&new_ip=10.0.0.1&login_name=bob'
                   . '&login_pwd=secret&login=yes&submit=Login');
    is_deeply($h, { menu => 'hosts', h_id => 42, sub => 'Delete' },
              'confirm buttons, form fields and login fields are dropped');

    $h = forwarded('h_id=1%20OR%201=1&menu=%3Cscript%3E&id=7');
    is_deeply($h, { id => 7 }, 'invalid values are dropped');

    for my $sub ('AddDefaults', 'save', 'clear', 'Disable', 'Ping Sweep') {
        (my $q = $sub) =~ s/ /%20/g;
        $h = forwarded("menu=zones&sub=$q&h_id=42");
        is_deeply($h, { menu => 'zones', h_id => 42 },
                  "sub=$sub (changes data or runs a command on GET) is dropped");
    }

    $h = forwarded('menu=login&user_id=bob.smith@example.cz');
    is_deeply($h, { menu => 'login', user_id => 'bob.smith@example.cz' },
              'user_id is a username (Users plugin link) and is forwarded');

    $h = forwarded('menu=login&user_id=bob%22%3E&user_id2=x');
    is_deeply($h, { menu => 'login' }, 'invalid user_id is dropped');

    $h = forwarded('menu=hosts&sub=browse&bh_page=3&bh_pattern=www%25'
                   . '&lastsearch=1&bh_submit=Search&bh_x_confirm=1');
    is_deeply($h, { menu => 'hosts', sub => 'browse', bh_page => 3,
                    bh_pattern => 'www%', lastsearch => 1,
                    bh_submit => 'Search' },
              'browse search and paging parameters are forwarded');

    $h = forwarded('menu=zones&selected_zone=0/25.1.168.192.in-addr.arpa');
    is_deeply($h, { menu => 'zones',
                    selected_zone => '0/25.1.168.192.in-addr.arpa' },
              'classless reverse zone name is forwarded');

    $h = forwarded('menu=login&sub=session&session_sid=123&server_list=4'
                   . '&aa_level_id=5&server_list2=6');
    is_deeply($h, { menu => 'login', sub => 'session', session_sid => 123,
                    server_list => 4, aa_level_id => 5 },
              'session_sid, server_list and multi-part ids are forwarded');
}

# =========================================================================
# pwd_external_check rejects CR/LF (one line per login on the pipe)
# =========================================================================
{
    my $dir = tempdir(CLEANUP => 1);
    my $log = "$dir/stdin.log";
    my $prog = "$dir/auth.sh";
    open(my $fh, '>', $prog) or die "$prog: $!";
    print $fh "#!/bin/sh\ncat >> '$log'\nexit 0\n";
    close($fh);
    chmod(0755, $prog);

    is(pwd_external_check($prog, 'bob', "pw\nroot x"), 3,
       'LF in the password is rejected');
    is(pwd_external_check($prog, 'bob', "pw\rx"), 3,
       'CR in the password is rejected');
    is(pwd_external_check($prog, "bob\nroot", 'pw'), 2,
       'LF in the user name is rejected');
    ok(!-e $log, 'the auth program was not run for any of them');

    is(pwd_external_check($prog, 'bob', 'pass word'), 0,
       'a password with a space is passed on');
    open($fh, '<', $log) or die "$log: $!";
    local $/;
    is(scalar(<$fh>), "bob pass word\n", 'one line reaches the program');
    close($fh);

    my $crash = "$dir/crash.sh";
    open($fh, '>', $crash) or die "$crash: $!";
    print $fh "#!/bin/sh\ncat >/dev/null\nkill -TERM \$\$\n";
    close($fh);
    chmod(0755, $crash);
    is(pwd_external_check($crash, 'bob', 'pw'), 255,
       'a program killed by a signal does not accept the password');

    my $early = "$dir/early.sh";
    open($fh, '>', $early) or die "$early: $!";
    print $fh "#!/bin/sh\nexit 1\n";
    close($fh);
    chmod(0755, $early);
    is(pwd_external_check($early, 'bob', 'x' x 200000), 1,
       'a program that does not read its input refuses, no SIGPIPE');

    my $sigpipe = "$dir/sigpipe.pl";
    open($fh, '>', $sigpipe) or die "$sigpipe: $!";
    print $fh "#!/bin/sh\nexec \"\$SAURON_TEST_PERL\" -e '"
      . 'local $/; <STDIN>; exit(($SIG{PIPE} // "") eq "IGNORE" ? 9 : 0);'
      . "'\n";
    close($fh);
    chmod(0755, $sigpipe);
    {
        # as when the web server starts the CGI with SIGPIPE ignored
        local $SIG{PIPE} = 'IGNORE';
        local $ENV{SAURON_TEST_PERL} = $^X;
        is(pwd_external_check($sigpipe, 'bob', 'pw'), 0,
           'the auth program does not inherit an ignored SIGPIPE');
    }

    my $plain = "$dir/plain.sh";
    open($fh, '>', $plain) or die "$plain: $!";
    print $fh "#!/bin/sh\nexit 0\n";
    close($fh);
    chmod(0644, $plain);
    is(pwd_external_check($plain, 'bob', 'pw'), 1,
       'a file that is not executable refuses');
    is(pwd_external_check($dir, 'bob', 'pw'), 1, 'a directory refuses');
    chmod(0755, $plain);
    {
        require Cwd;
        my $cwd = Cwd::getcwd();
        chdir($dir) or die "$dir: $!";
        local $ENV{PATH} = '/nonexistent';
        my $r = eval { pwd_external_check('plain.sh', 'bob', 'pw') };
        chdir($cwd) or die "$cwd: $!";
        is($r, 0, 'a relative path runs the file in the current directory');
    }

    my $noexec = "$dir/noexec.sh";
    open($fh, '>', $noexec) or die "$noexec: $!";
    print $fh "#!$dir/no-such-interpreter\n";
    close($fh);
    chmod(0755, $noexec);
    is(pwd_external_check($noexec, 'bob', 'pw'), 127,
       'a program that cannot be executed refuses with 127');

    my $deny = "$dir/deny.sh";
    open($fh, '>', $deny) or die "$deny: $!";
    print $fh "#!/bin/sh\ncat >/dev/null\nexit 1\n";
    close($fh);
    chmod(0755, $deny);
    is(pwd_external_check($deny, 'bob', 'pw'), 1,
       'the exit code of the program is returned');
}

done_testing();
