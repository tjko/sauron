#!/usr/bin/perl
# t/09-news.t - news (motd) backend functions: listing only active messages,
# expiration, update and delete; the values put into SQL are checked.
#
# db_query()/db_exec() are replaced by fakes that record the SQL, so no
# database is needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

BEGIN {
    my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
    unless (-e $db_link) {
        symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
    }
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;

use Sauron::BackEnd;
use Sauron::CGIutil;

my (@sql, @bind, @rows);
{
    no warnings 'redefine';
    *Sauron::BackEnd::db_query = sub ($$;@) {
        my ($s, $aref, @b) = @_;
        push @sql, $s;
        push @bind, [@b];
        @{$aref} = @rows;
        @rows = ();
        return 0;
    };
    *Sauron::BackEnd::db_exec = sub ($) { push @sql, $_[0]; return 1; };
}

sub reset_log { @sql = (); @bind = (); }

subtest 'get_news_list' => sub {
    my @l;
    reset_log();
    is(get_news_list(5, 3, \@l), 0, 'active messages');
    like($sql[0], qr/WHERE \(server=-1 OR server=\?\) AND \(coalesce\(expiration,0\) <= 0 OR expiration > \?\) ORDER BY cdate DESC NULLS LAST, id DESC LIMIT 3$/,
         '... skips expired ones, newest first, limited');
    is($bind[0][0], 5, '... server bound');
    ok(abs($bind[0][1] - time()) < 5, '... compared with now');

    reset_log();
    get_news_list(5, -1, \@l, 1);
    unlike($sql[0], qr/expiration >|LIMIT/, 'all messages, no limit');

    reset_log();
    get_news_list(undef, 0, \@l);
    is($bind[0][0], -1, 'no server selected: global messages only');
    like($sql[0], qr/LIMIT 5$/, '... default limit 5');

    reset_log();
    get_news_list("1 OR 1=1", 3, \@l);
    is($bind[0][0], -1, 'non-numeric server is not used');
};

subtest 'get_news' => sub {
    my %r;
    reset_log();
    is(get_news('1 OR 1=1', \%r), -1, 'non-numeric id refused');
    is(scalar(@sql), 0, '... nothing run');
    is(get_news(7, \%r), -1, 'not found');
    @rows = ([7, -1, 'hello', undef, 100, 'admin', undef, undef]);
    is(get_news(7, \%r), 0, 'found');
    is($r{info}, 'hello', '... message');
    is($r{expiration}, 0, '... no expiration is 0');
};

subtest 'update_news' => sub {
    reset_log();
    is(update_news({ id => 'x', server => -1, info => 'a' }), -130,
       'non-numeric id refused');
    is(update_news({ id => 3, server => '1;', info => 'a' }), -131,
       'non-numeric server refused');
    is(scalar(@sql), 0, '... nothing run');
    update_news({ id => 3, server => -1, info => "x' --", expiration => 0 });
    like($sql[0], qr/^UPDATE news SET server=-1,info='x'' --',expiration=NULL,mdate=\d+,muser=.* WHERE id=3$/,
         'no expiration stored as NULL, text quoted');
    reset_log();
    update_news({ id => 3, server => 2, info => 'a', expiration => 1700000000 });
    like($sql[0], qr/expiration=1700000000,/, 'expiration date stored');
};

subtest 'set_news_expiration / delete_news' => sub {
    reset_log();
    is(set_news_expiration('3 OR 1=1', 0), -130, 'non-numeric id refused');
    is(delete_news('3; DROP TABLE news'), -130, '... also for delete');
    is(scalar(@sql), 0, '... nothing run');
    set_news_expiration(3, 1700000000);
    like($sql[0], qr/^UPDATE news SET expiration=1700000000,mdate=\d+,muser=.* WHERE id=3$/,
         'hide: expiration set');
    set_news_expiration(3, 0);
    like($sql[1], qr/SET expiration=NULL,/, 'show: expiration cleared');
    delete_news(3);
    is($sql[2], 'DELETE FROM news WHERE id=3', 'delete');
};

subtest 'expiration date check (form_check_field)' => sub {
    my $f = { ftype => 1, tag => 'expiration', type => 'expiration' };
    is(form_check_field($f, '1-3-2027', 0), '', 'valid date');
    is(form_check_field($f, '+2d', 0), '', 'relative date');
    isnt(form_check_field($f, '31-02-2027', 0), '', 'impossible day refused');
    isnt(form_check_field($f, '1-13-2027', 0), '', 'impossible month refused');
    is(form_check_field($f, '1-1-2040', 0), '', 'date past 2038 allowed (cut later)');
};

subtest 'expiration date past INT4 is cut (form_check_form)' => sub {
    my $form = { data => [ { ftype => 1, tag => 'expiration',
                             name => 'Expiration', type => 'expiration',
                             empty => 1 } ] };
    for my $v ('1-1-2040', '+20y') {
        my %d;
        CGI::param('x_expiration', $v);
        is(form_check_form('x', \%d, $form), 0, "$v accepted");
        is($d{expiration}, 2147483647, '... cut to the INT4 maximum');
    }
    my %d;
    CGI::param('x_expiration', '+2d');
    form_check_form('x', \%d, $form);
    ok($d{expiration} > time() + 86400 && $d{expiration} < time() + 3*86400,
       'a near date is not changed');
};

done_testing();
