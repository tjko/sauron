#!/usr/bin/perl
# t/06-approval-level-advance.t - the outcome of an approved level
#
# _advance_or_apply() hands the request to process_approval_level(),
# which moves it to the level it waits at now or applies the change,
# and reports the outcome.

use strict;
use warnings;
use Test::More;

use lib '.';
use Sauron::Approval;

my @process_calls;
my $process_result;

no warnings qw(redefine prototype);
*Sauron::Approval::process_approval_level = sub {
	my ($request_id, $no_apply) = @_;
	push @process_calls, [$request_id, $no_apply];
	return $process_result;
};
*Sauron::Approval::write2log = sub { };

my %cases = (
	1  => ['ok', 'Advanced to next level'],
	2  => ['ok', 'Approved and applied'],
	3  => ['error', 'Failed to apply change'],
	-1 => ['error', 'Cannot read the approval levels, try again'],
);

foreach my $r (sort { $a <=> $b } keys %cases) {
	@process_calls = ();
	$process_result = $r;
	my ($status, $msg) = Sauron::Approval::_advance_or_apply(13);
	is($status, $cases{$r}[0], "result $r: status");
	is($msg, $cases{$r}[1], "result $r: message");
	is(scalar @process_calls, 1, "result $r: one process_approval_level() call");
	is($process_calls[0][0], 13, "result $r: with the request id");
	ok(!$process_calls[0][1], "result $r: allowed to apply");
}

# _level_approved(): OR, AND, override, rejection
my $or  = { type => 'O', approvers => [1, 2] };
my $and = { type => 'A', approvers => [1, 2] };
ok(!Sauron::Approval::_level_approved($or, {}), 'OR: no decision');
ok(Sauron::Approval::_level_approved($or, { 1 => 'A' }), 'OR: one approval');
ok(!Sauron::Approval::_level_approved($or, { 9 => 'A' }),
   'OR: approval of a user who is no approver (any more)');
ok(!Sauron::Approval::_level_approved($and, { 1 => 'A' }), 'AND: one of two');
ok(Sauron::Approval::_level_approved($and, { 1 => 'A', 2 => 'A' }),
   'AND: all approvers');
ok(Sauron::Approval::_level_approved($and, { 9 => 'A' }, 1),
   'AND: superuser override');
ok(!Sauron::Approval::_level_approved($and, { 1 => 'A', 2 => 'R' }),
   'AND: a rejection');
ok(!Sauron::Approval::_level_approved({ type => 'A', approvers => [] }, {}),
   'a level without approvers');

done_testing();
