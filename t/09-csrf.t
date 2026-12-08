#!/usr/bin/perl
# t/09-csrf.t - form token against cross-site request forgery
#
# Every web UI action could be triggered by a link or by a page of another
# site: the handlers read the parameters of GET and POST alike and the
# session cookie is sent with a top-level navigation (SameSite=Lax). Forms
# now carry a token derived from the session id, and a request with more
# than navigation parameters needs it (GitHub issue svamberg/sauron#40).
# No database needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;
use Digest::SHA ();

# Ensure DB.pm symlink exists for transitive imports
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SERVER_ID = 'test';
our %state;

use NetAddr::IP;
use CGI qw/:standard/;
use Sauron::CGI::Utils;

my $sid   = '0123456789abcdef0123456789abcdef';
my $token = Digest::SHA::sha256_hex("sauron-csrf:$sid");

sub request {
    my ($method, $query) = @_;
    local $ENV{REQUEST_METHOD} = $method;
    local $ENV{QUERY_STRING} = $query;
    CGI::initialize_globals();
    CGI::delete_all();
    $CGI::Q = CGI->new($query);
}

is(csrf_set_session($sid), $token, 'token is derived from the session id');
is(csrf_token(), $token, 'csrf_token() returns it');
isnt(csrf_set_session('fedcba9876543210fedcba9876543210'), $token,
     'another session has another token');
csrf_set_session($sid);

subtest 'forms carry the token' => sub {
    request('GET', 'menu=hosts');
    my $form = start_form(-method=>'POST') . hidden('x', 1) . end_form;
    like($form, qr/<input type="hidden" name="csrf_token" value="$token"/,
         'end_form adds the token');
    is(() = $form =~ /csrf_token/g, 1, 'once');
    my $form2 = start_form(-method=>'GET') . end_form;
    like($form2, qr/name="csrf_token" value="$token"/, 'also to a GET form');
};

subtest 'navigation requests need no token' => sub {
    for my $q ('', 'menu=hosts', 'menu=hosts&sub=browse&h_id=5',
               'menu=zones&selected_zone=example.cz',
               'menu=servers&server_list=3', 'menu=hosts&sub=browse&bh_page=2',
               'menu=approvals&sub=delete_policy&id=4',
               'menu=hosts&sub=Pl_Lab&lang=cs',
               'menu=hosts&sub=browse&bh_submit=Search&bh_pattern=a%26b',
               'menu=zones&sub=select&select_filter=cz&filter=Go',
               'menu=nets&list=all&foobar=Go%20to%20Nets/All') {
        request('GET', $q);
        ok(navigation_request(), "navigation: '$q'");
        ok(csrf_check(), "... accepted without a token");
    }
};

subtest 'other requests need the token' => sub {
    for my $q ('menu=hosts&sub=Delete&h_id=5&h_confirm=Delete',
               'menu=login&sub=save', 'menu=zones&sub=AddDefaults',
               'menu=hosts&sub=Disable&h_id=5',
               'menu=zones&sub=CatalogGroups&grp_action=add&grp_new_name=x',
               'menu=hosts&h_id=5&h_id=6') {
        request('POST', $q);
        ok(!navigation_request(), "not navigation: '$q'");
        ok(!csrf_check(), '... refused without a token');
        request('POST', "$q&csrf_token=" . ('0' x 64));
        ok(!csrf_check(), '... refused with a wrong token');
        request('POST', "$q&csrf_token=$token");
        ok(csrf_check(), '... accepted with the token');
    }
    # wide characters (UTF-8 input decoded) must not make the check die
    request('POST', 'menu=login&sub=save&csrf_token=x');
    param('csrf_token', "\x{100}" x 64);
    ok(!eval { csrf_check() } && !$@, 'a token with wide characters is refused');
    param('csrf_token', uc($token));
    ok(!csrf_check(), 'a token in upper case is refused');
    csrf_set_session(undef);
    request('POST', 'menu=login&sub=save&csrf_token=');
    ok(!csrf_check(), 'no session: an empty token is refused');
    csrf_set_session($sid);
};

subtest 'a refused request keeps only its navigation' => sub {
    request('GET', 'menu=hosts&sub=Delete&h_id=5&h_confirm=Delete&bh_x=1');
    csrf_drop_form_params();
    is_deeply([sort(param())], [qw(bh_x h_id menu sub)],
              'h_confirm is dropped');
    request('GET', 'menu=login&sub=save');
    csrf_drop_form_params();
    is_deeply([param()], ['menu'], 'an acting sub= value is dropped');
};

subtest 'links that change something carry the token' => sub {
    is(csrf_link('sub=browse&lastsearch=1'), 'sub=browse&lastsearch=1',
       'navigation link unchanged');
    is(csrf_link('sub=save'), "sub=save&csrf_token=$token", 'sub=save');
    is(csrf_link('sub=browse&bh_submit=Clear&bh_re_edit=1'),
       'sub=browse&bh_submit=Clear&bh_re_edit=1', 'New Search (navigation)');
    is(csrf_link('sub=AddDefaults'), "sub=AddDefaults&csrf_token=$token",
       'sub=AddDefaults');
};

done_testing();
