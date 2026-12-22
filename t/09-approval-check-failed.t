#!/usr/bin/perl
# t/09-approval-check-failed.t - no change when the approval check fails
#
# check_approval_needed() returns -1 when the policies or rules cannot
# be read. The web UI then makes no change (it made it without
# approval, as if no policy applied). No database needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;
our %perms = (alevel => 0);

use NetAddr::IP;
use Sauron::CGI::Hosts;
use Sauron::CGI::Approvals;
use Sauron::Approval;

my ($needed, @alerts, $added, %by_domain, $rendered);
{
    no warnings qw(redefine prototype);
    *Sauron::CGI::Hosts::check_approval_needed = sub {
        return (%by_domain ? $by_domain{$_[3]} : $needed);
    };
    *Sauron::CGI::Hosts::_render_approval_reason_form = sub { $rendered = 1; };
    *Sauron::CGI::Hosts::alert1 = sub { push(@alerts, $_[0]); };
    *Sauron::CGI::Hosts::write2log = sub { };
    *Sauron::CGI::Hosts::check_perms = sub { return 0; };
    *Sauron::CGI::Hosts::_host_required_data_error = sub { return ''; };
    *Sauron::CGI::Hosts::add_host = sub { $added = 1; return 42; };
}

my $state = { zoneid => 5 };

# edit, delete, add through the host menus
$needed = -1;
@alerts = ();
is(Sauron::CGI::Hosts::_maybe_submit_approval($state, 'M', 1, 'www', 7,
                                               { id => 7 }, { id => 7 }),
   1, 'check failed: the change is not made');
like($alerts[0] // '', qr/Cannot check whether the change needs approval/,
     '... the user is told');

$needed = undef;
@alerts = ();
is(Sauron::CGI::Hosts::_maybe_submit_approval($state, 'M', 1, 'www', 7,
                                               { id => 7 }, { id => 7 }),
   0, 'no approval needed: the change is made');
is(scalar @alerts, 0, '... no alert');

# the Alias button and other restricted adds
$needed = -1;
@alerts = ();
$added = 0;
my $rec = { zone => 5, type => 1, domain => 'www' };
is(Sauron::CGI::Hosts::restricted_add_host($rec), -112,
   'check failed: the record is not added');
ok(!$added, '... add_host() not called');
like($alerts[0] // '', qr/Cannot check whether the record needs approval/,
     '... the user is told');

$needed = undef;
$added = 0;
is(Sauron::CGI::Hosts::restricted_add_host($rec), 42,
   'no approval needed: the record is added');

# renaming a protected host: the old name needs approval
# (%by_domain: "op:domain" => policy, else "domain" => policy)
{
    no warnings qw(redefine prototype);
    *Sauron::CGI::Hosts::check_approval_needed = sub {
        my ($z, $op, $type, $domain) = @_;
        return $by_domain{"$op:$domain"} if (exists $by_domain{"$op:$domain"});
        return (%by_domain ? $by_domain{$domain} : $needed);
    };
}
sub policy { Sauron::CGI::Hosts::_approval_policy(5, 'M', 1, $_[0],
                                                   { type => $_[1] // 1,
                                                     domain => $_[2] // 'www' }) }
%by_domain = (www => 3);
$rendered = 0;
is(Sauron::CGI::Hosts::_maybe_submit_approval($state, 'M', 1, 'lab2', 7,
                                               { id => 7, domain => 'lab2' },
                                               { id => 7, type => 1, domain => 'www' }),
   1, 'renamed protected host: approval asked');
ok($rendered, '... the approval form is shown');
is(policy('lab2'), 3, '... with the policy of the old name');
%by_domain = ('D:www' => 5);
is(policy('lab2'), 5, 'an old name protected for delete only');
%by_domain = ('A:lab2' => 6);
is(policy('lab2'), 6, 'a new name protected for add only');
%by_domain = ('D:www' => 5);
is(policy('www'), undef, 'no rename: delete policy not used');
%by_domain = (www => 3, lab2 => 3);
is(policy('lab2'), 3, 'both names under one policy');
%by_domain = (www => 3, lab2 => 4);
is(policy('lab2'), -2, 'two policies: refused');
@alerts = ();
is(Sauron::CGI::Hosts::_maybe_submit_approval($state, 'M', 1, 'lab2', 7,
                                               { id => 7, domain => 'lab2' },
                                               { id => 7, type => 1, domain => 'www' }),
   1, '... the change is not made');
like($alerts[0] // '', qr/more than one policy/, '... the user is told');
%by_domain = (www => -1);
is(policy('lab2'), -1, 'check of the old name failed: -1');
%by_domain = ('D:www' => -1);
is(policy('lab2'), -1, 'delete check of the old name failed: -1');
%by_domain = ('A:www' => 3);
is(Sauron::CGI::Hosts::_approval_policy(5, 'A', 1, 'www',
                                        { type => 1, domain => 'lab2' }),
   3, 'an add is checked for its name only');
%by_domain = ('M:www' => 7);
is(policy('www', 1, 'www'), 7, 'a modify without rename');
%by_domain = ('M:www' => undef, 'D:www' => 8);
is(policy('www', 1, 'www') // 'undef', 'undef', '... the delete policy not used');
%by_domain = ('A:www' => 9);
is(policy('www', 101, 'www'), 9, 'a type change (Enable) checks the add');
# P1: modify of every name, P2: add and delete of www
%by_domain = ('M:www' => 1, 'M:bar' => 1, 'D:www' => 2, 'A:www' => 2);
is(policy('bar'), -2, 'rename www -> bar under two policies: refused');
is(policy('www', 1, 'bar'), -2, 'rename bar -> www under two policies: refused');
# Enable: reservation policy and host policy differ
{
    no warnings qw(redefine prototype);
    local *Sauron::CGI::Hosts::check_approval_needed = sub {
        my ($z, $op, $type) = @_;
        return ($op eq 'M' ? ($type == 101 ? 1 : 2) : undef);
    };
    is(policy('srv1', 101, 'srv1'), 2, 'Enable: the host policy decides');
}
%by_domain = ();

# the approvers see the old name of a renamed record
my $orig = Sauron::Approval::_serialize({ domain => 'www', type => 1 });
is(Sauron::CGI::Approvals::_request_domain_html({ domain => 'lab2' }, 'M', $orig),
   'www --&gt; lab2', 'request page: old --> new');
is(Sauron::CGI::Approvals::_request_domain_html({ domain => 'www' }, 'M', $orig),
   'www', '... not renamed');
is(Sauron::CGI::Approvals::_request_domain_html({ domain => '<b>' }, 'A', undef),
   '&lt;b&gt;', '... an add, escaped');

done_testing();
