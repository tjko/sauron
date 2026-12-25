#!/usr/bin/perl
# t/33-lab.t - Sauron training lab: seed, checks and reference solution
#
# Loads the lab data (lab/seed.sh), checks the lab user's rights needed by
# the user tasks and that no task is done yet, completes all tasks with
# the reference solution (lab/solve) and checks
# that lab-check reports every task as done. Keeps the lab tasks working
# when Sauron changes.
#
# Requires an installed Sauron (SAURON_INSTALL_DIR) with an initialized DB
# reachable through the PG* variables, i.e. the E2E stack (make test-e2e).
#
use strict;
use warnings;
use Test::More;
use JSON::PP;
use File::Temp qw(tempfile);

my $install = $ENV{SAURON_INSTALL_DIR} || '';
plan skip_all => 'Set SAURON_TEST_DSN and SAURON_INSTALL_DIR for E2E tests'
  unless ($ENV{SAURON_TEST_DSN} && $install && -x "$install/lab/lab-check");

my $lab = "$install/lab";

my (undef, $errfile) = tempfile(UNLINK => 1);

# lab-check --json; stderr (warnings) kept apart from the JSON report
sub run_check {
  my $out = `"$lab/lab-check" --json --lang=en 2>"$errfile"`;
  my $rc = $? >> 8;
  my $err = do { local (@ARGV, $/) = ($errfile); <> } // '';
  diag("lab-check stderr: $err") if $err ne '';
  my $res = eval { JSON::PP->new->utf8->decode($out) };
  BAIL_OUT("lab-check output is not JSON: $out") unless ref $res eq 'HASH';
  return ($rc, $res);
}

my $out = `"$lab/seed.sh" 2>&1`;
is($? >> 8, 0, 'seed.sh succeeds') or BAIL_OUT($out);

$out = `"$lab/seed.sh" 2>&1`;
is($? >> 8, 0, 'seed.sh is idempotent') or diag($out);

# solve does the user tasks with admin rights through the back end, so
# check the rights the web UI needs for U7 (IPv6 address added by 'user')
sub psql_one {
  my ($sql) = @_;
  my $r = `psql -At -v ON_ERROR_STOP=1 -c "$sql" 2>&1`;
  chomp $r;
  return $r;
}
my $grp = "(SELECT id FROM user_groups WHERE name='lab-users')";
is(psql_one("SELECT rref FROM user_rights WHERE type=1 AND ref=$grp " .
            "AND rtype=12 AND rule='duid'"), '1',
   'lab-users: DUID optional (U7: IPv6 address as user)');
is(psql_one("SELECT count(*) FROM user_rights r JOIN nets n ON n.id=r.rref " .
            "WHERE r.type=1 AND r.ref=$grp AND r.rtype=3 " .
            "AND n.net='2001:db8:10:1::/64'"), '1',
   'lab-users: privilege for 2001:db8:10:1::/64 (U7)');

my ($rc, $res) = run_check();
is($rc, 1, 'lab-check fails before the tasks are done');
ok($res->{total} >= 15, "lab-check knows $res->{total} tasks");
is($res->{accounts}{user}, $ENV{SAURON_LAB_USER} || 'user', 'report names the lab user');
is($res->{done}, 0, 'no task is done on fresh lab data')
  or diag(join("\n", map { "$_->{id} done" } grep { $_->{ok} } @{$res->{tasks}}));

$out = `"$lab/solve" 2>&1`;
is($? >> 8, 0, 'reference solution succeeds') or diag($out);

($rc, $res) = run_check();
is($rc, 0, 'lab-check succeeds after the reference solution');
for my $t (@{$res->{tasks}}) {
  ok($t->{ok}, "$t->{id} $t->{title}") or diag(join("\n", @{$t->{messages}}));
}

done_testing();
