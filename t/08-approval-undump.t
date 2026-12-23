#!/usr/bin/perl
# t/08-approval-undump.t - approval data is read without running it
#
# change_data and original_data of approval requests, and the payload of
# the approval form, are Data::Dumper dumps. They were read with eval,
# so a forged form payload ran as Perl code in the web server.
# approval_deserialize() reads them as data only.
#
use strict;
use warnings;
use utf8;
use Test::More;
use Data::Dumper;

use lib '.';
use Sauron::Approval;

our $pwned;

my $rec = {
    id => 12, domain => 'www', info => "it's a \\ test",
    comment => undef, neg => -5, float => '1.5', zero => 0,
    text => "line1\nline2\t\"q\" \$x \@y",
    wide => "Žluťoučký kůň \x{263A}",
    ip => [['IP', 'reverse'], [0, '192.0.2.1', 't']],
    empty_h => {}, empty_a => [],
    nested => { a => { b => [1, [2, { c => 'd' }]] } },
};

is_deeply(approval_deserialize(approval_serialize($rec)), $rec,
          'a serialized record reads back');

{
    my $d = Data::Dumper->new([$rec]);
    $d->Useqq(1);
    is_deeply(approval_deserialize($d->Dump()), $rec,
              'a multi-line "$VAR1 = ...;" dump with double quotes');
}

{
    # a shared array dumped without Deepcopy refers to $VAR1
    my $a = ['x'];
    my $d = Data::Dumper->new([{ a => $a, b => $a }]);
    $d->Terse(1);
    $d->Indent(0);
    is(approval_deserialize($d->Dump()), undef,
       'a $VAR1 reference is not read');
    is_deeply(approval_deserialize(approval_serialize({ a => $a, b => $a })),
              { a => ['x'], b => ['x'] },
              'approval_serialize() copies a shared part');
}

my $p = { change_data => approval_serialize($rec), zoneid => 3 };
is_deeply(approval_deserialize(approval_deserialize(
              approval_serialize($p))->{change_data}), $rec,
          'a dump within a dump (form payload)');

is(approval_deserialize(undef), undef, 'undef');
is(approval_deserialize(''), undef, 'empty text');

my @code = (
    q{do { $main::pwned = 1 }},
    q{{'a' => do { $main::pwned = 1 }}},
    q{{'a' => `true`}},
    q{{'a' => 1}; $main::pwned = 1},
    q{$main::pwned = 1},
    q{{'a' => sub { $main::pwned = 1 }}},
    q{bless({}, 'main')},
    q{{'a' => qr/x/}},
    q{{'a' => \'x'}},
    q{{'a' => 1 + 1}},
    q{{'a' => $main::pwned}},
    q{{'a'}},
    q{['a' 'b']},
    q{{'a' => 'b'},},
);
foreach my $t (@code) {
    $pwned = undef;
    is(approval_deserialize($t), undef, "not data: $t");
    ok(!$pwned, '... not run');
}

$pwned = undef;
is_deeply(approval_deserialize(q{{'a' => "@{[ $main::pwned = 1 ]}"}}),
          { a => '@{[ $main::pwned = 1 ]}' },
          'no interpolation in a double-quoted string');
ok(!$pwned, '... not run');

is_deeply(approval_deserialize(q{{'a' => "\x41\101\x{263a}\\\\\$"}}),
          { a => "AA\x{263a}\\\$" }, 'escapes of a double-quoted string');
is_deeply(approval_deserialize(q{{'a' => 'x\\y\\\\z\''}}),
          { a => "x\\y\\z'" }, 'single quotes keep other backslashes');

{
    my $deep = '[' x 100 . ']' x 100;
    is(approval_deserialize($deep), undef, 'too deep');
}

{
    my $long = 'x' x 100000 . "\\'";
    is(approval_deserialize(approval_serialize({ a => $long }))->{a}, $long,
       'a long string');
}

done_testing();
