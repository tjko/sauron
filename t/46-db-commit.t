#!/usr/bin/perl
# t/46-db-commit.t - db_commit() reports changes that were not committed
#
# With the DBI backend db_commit() returned DBI's commit() result: 1 on
# success, '' with no transaction open, and 1 also when PostgreSQL did
# not commit (a statement in the transaction had failed, or a deferred
# constraint failed at COMMIT). The many "db_commit() < 0" checks never
# fired. db_commit() now returns 0 on success and -1 when the changes were
# not committed, with the reason in db_lasterrormsg().
#
# Skipped unless SAURON_TEST_DSN is set:
#   SAURON_TEST_DSN="dbi:Pg:dbname=sauron_test" prove -lv t/46-db-commit.t
#
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/..";
use Test::More;

# Ensure DB.pm symlink (mirrors t/10)
my $db_link = "$FindBin::Bin/../Sauron/DB.pm";
unless (-e $db_link) {
    symlink("DB-DBI.pm", $db_link) or die "Cannot create DB.pm symlink: $!";
}

our $DB_DSN      = $ENV{SAURON_TEST_DSN}      || '';
our $DB_USER     = $ENV{SAURON_TEST_USER}     || '';
our $DB_PASSWORD = $ENV{SAURON_TEST_PASSWORD} || '';

unless ($DB_DSN) {
    plan skip_all => 'Set SAURON_TEST_DSN to run db_commit DB tests';
}

use Sauron::DB;

db_connect2() or plan skip_all => 'Cannot connect to test database';

# temporary tables live only in this session
db_exec("CREATE TEMP TABLE t46_parent (id INT PRIMARY KEY)") >= 0
    or BAIL_OUT('cannot create temp table: ' . db_lasterrormsg());
db_exec("CREATE TEMP TABLE t46_child (p INT REFERENCES t46_parent(id) " .
        "DEFERRABLE INITIALLY DEFERRED)") >= 0
    or BAIL_OUT('cannot create temp table: ' . db_lasterrormsg());

sub count_rows($) {
    my ($table) = @_;
    my @q;
    db_query("SELECT COUNT(*) FROM $table", \@q);
    return $q[0][0];
}

my @warnings;
local $SIG{__WARN__} = sub { push @warnings, @_ };

# --- successful commit
db_begin();
db_exec("INSERT INTO t46_parent VALUES (1)");
is(db_commit(), 0, 'successful commit returns 0');
is(count_rows('t46_parent'), 1, 'committed row is there');

# --- no transaction open (AutoCommit)
is(db_commit(), 0, 'commit without db_begin() returns 0');

# --- a statement in the transaction failed
db_begin();
db_exec("INSERT INTO t46_parent VALUES (2)");
{
    local $SIG{__WARN__} = sub {};  # DBI PrintError of the failing statement
    cmp_ok(db_exec("SELECT no_such_column FROM t46_parent"), '<', 0,
           'statement fails');
}
is(db_commit(), -1, 'commit after a failed statement returns -1');
like(db_lasterrormsg(), qr/aborted/, 'error message tells why');
is(count_rows('t46_parent'), 1, 'row inserted before the failure is gone');
cmp_ok(db_exec("INSERT INTO t46_parent VALUES (3)"), '>=', 0,
       'connection is usable again (transaction ended)');

# --- COMMIT itself fails (deferred constraint)
db_begin();
db_exec("INSERT INTO t46_child VALUES (99)");
{
    local $SIG{__WARN__} = sub {};  # DBI PrintError of the failing COMMIT
    is(db_commit(), -1, 'commit failing on a deferred constraint returns -1');
}
like(db_lasterrormsg(), qr/foreign key/i, 'error message is the DB error');
is(count_rows('t46_child'), 0, 'nothing committed');
cmp_ok(db_exec("INSERT INTO t46_parent VALUES (4)"), '>=', 0,
       'connection is usable again');

# --- commits ignored (outer transaction of an import)
db_begin();
db_ignore_begin_and_commit(1);
db_begin();
db_exec("INSERT INTO t46_parent VALUES (5)");
is(db_commit(), 0, 'ignored commit returns 0');
db_ignore_begin_and_commit(0);
db_rollback();
is(count_rows('t46_parent'), 3, 'ignored commit did not commit');

is_deeply(\@warnings, [], 'no warnings (e.g. "commit ineffective")');

done_testing();
