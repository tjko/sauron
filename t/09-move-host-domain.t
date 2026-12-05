#!/usr/bin/perl
# t/09-move-host-domain.t - host name when moving a host into a subzone
#
# Moving host "www.sub" from example.com to sub.example.com should rename it
# to "www". The rename never happened: the regex in Sauron/CGI/Hosts.pm used
# ($.), the input line number variable, instead of a capture group
# (GitHub issue svamberg/sauron#72, TYPO-06). The duplicate check of the
# move compares relative and absolute names. No database needed.
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

# Ensure DB.pm symlink exists for transitive imports
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $SAURON_DNSNAME_CHECK_LEVEL = 0;
our %perms = (alevel => 0);

use NetAddr::IP;
use Sauron::CGI::Hosts;

sub moved { return &Sauron::CGI::Hosts::_move_host_domain(@_); }

is(moved('www.sub', 'example.com', 'sub.example.com'), 'www',
   'www.sub moved into sub.example.com becomes www');
is(moved('www.sub', 'example.com.', 'sub.example.com.'), 'www',
   'trailing dots on zone names');
is(moved('a.b.sub', 'example.com', 'sub.example.com'), 'a.b',
   'more labels before the subzone label');
is(moved('www.x.y', 'example.com', 'x.y.example.com'), 'www',
   'subzone two labels deep');
is(moved('WWW.Sub', 'Example.COM', 'sub.example.com'), 'WWW',
   'zone names compare case-insensitively');

is(moved('www', 'example.com', 'sub.example.com'), undef,
   'a name not ending in the subzone label stays');
is(moved('sub', 'example.com', 'sub.example.com'), undef,
   'the subzone label alone stays');
is(moved('wwwXsub', 'example.com', 'sub.example.com'), undef,
   'a dot in the subzone label is not a wildcard');
is(moved('www.sub', 'example.com', 'other.org'), undef,
   'the new zone is not a subzone: name stays');
is(moved('www.sub', 'example.com', 'subexample.com'), undef,
   'a zone that only ends with the same characters is not a subzone');
is(moved('www.sub.example.com.', 'example.com', 'sub.example.com'), undef,
   'an absolute name stays');

# names a host can have in the target zone, checked for a duplicate
sub spellings { return [ &Sauron::CGI::Hosts::_domain_spellings(@_) ]; }

is_deeply(spellings('www', 'sub.example.com'),
          [ 'www', 'www.sub.example.com.' ], 'relative name');
is_deeply(spellings('WWW.sub.Example.com.', 'sub.example.com.'),
          [ 'www', 'www.sub.example.com.' ], 'absolute name in the zone');
is_deeply(spellings('@', 'Sub.example.com'),
          [ '@', 'sub.example.com.' ], 'zone apex');
is_deeply(spellings('sub.example.com.', 'sub.example.com'),
          [ '@', 'sub.example.com.' ], 'zone apex written absolute');
is_deeply(spellings('www.other.org.', 'sub.example.com'),
          [ 'www.other.org.' ], 'absolute name outside the zone');
is_deeply(spellings('www.xsub.example.com.', 'sub.example.com'),
          [ 'www.xsub.example.com.' ],
          'a zone that only ends with the same characters');

done_testing();
