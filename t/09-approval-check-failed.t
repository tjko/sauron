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

my ($needed, @alerts, $added);
{
    no warnings qw(redefine prototype);
    *Sauron::CGI::Hosts::check_approval_needed = sub { return $needed; };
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

# a rule with an invalid regexp is not saved
sub rule_err { Sauron::CGI::Approvals::_rule_regexp_error({ @_ }) }
is(rule_err(domain_regexp => '^www\\.', record_types => 'HOST,re:^A'), '',
   'valid rule');
is(rule_err(domain_regexp => '', record_types => ''), '', 'empty rule');
like(rule_err(domain_regexp => '^(www'), qr/^Invalid domain regexp/,
     'invalid domain regexp');
like(rule_err(record_types => 'HOST, re:(A'), qr/^Invalid record types regexp 're:\(A'/,
     'invalid record types regexp');
like(rule_err(domain_regexp => '^\\p{IsAlnm}'), qr/^Invalid domain regexp/,
     'domain regexp failing only when matched (unknown property)');
like(rule_err(domain_regexp => '(?R)'), qr/^Invalid domain regexp/,
     'domain regexp failing only when matched (recursion)');
like(rule_err(record_types => 're:\\p{InFoo}'), qr/^Invalid record types regexp/,
     'record types regexp failing only when matched');

# the Pg backend (no db_lastid()): a request is not submitted half
{
    no warnings qw(redefine prototype once);
    my $exec = 0;
    local *Sauron::Approval::db_exec = sub { $exec++; return 1; };
    local *Sauron::Approval::write2log = sub { };
    local *Sauron::Approval::db_lastid;
    is(Sauron::Approval::submit_change_request(5, 3, 2, '', 'M', 7, {}, {}, 'x'),
       undef, 'Pg backend: no request');
    is($exec, 0, '... nothing written');
}

done_testing();
