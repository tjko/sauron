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
%by_domain = (www => 3, lab2 => undef);
$rendered = 0;
is(Sauron::CGI::Hosts::_maybe_submit_approval($state, 'M', 1, 'lab2', 7,
                                               { id => 7, domain => 'lab2' },
                                               { id => 7, type => 1, domain => 'www' }),
   1, 'renamed protected host: approval asked');
ok($rendered, '... the approval form is shown');
is(Sauron::CGI::Hosts::_approval_policy(5, 'M', 1, 'lab2',
                                        { type => 1, domain => 'www' }),
   3, '... with the policy of the old name');
%by_domain = (www => -1, lab2 => undef);
is(Sauron::CGI::Hosts::_approval_policy(5, 'M', 1, 'lab2',
                                        { type => 1, domain => 'www' }),
   -1, 'check of the old name failed: -1');
%by_domain = (www => undef, lab2 => 4);
is(Sauron::CGI::Hosts::_approval_policy(5, 'M', 1, 'lab2',
                                        { type => 1, domain => 'www' }),
   4, 'the new name needs approval');
is(Sauron::CGI::Hosts::_approval_policy(5, 'A', 1, 'www',
                                        { type => 1, domain => 'lab2' }),
   undef, 'an add is checked for its name only');
%by_domain = ();

done_testing();
