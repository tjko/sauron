#!/usr/bin/perl
# t/43-password-hash.t - password hashes: SHA-512 crypt, random salts,
# replacing weak hashes
#
# New passwords were stored as one MD5 round or DES crypt with salts from
# rand() (GitHub issue svamberg/sauron#44). No database needed.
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

use Sauron::Util;

my $rounds = Sauron::Util::PWD_SHA512_ROUNDS();
my $crypt_ok = (crypt('x', '$6$rounds=1000$ab$') // '') =~ /^\$6\$/;

subtest 'pwd_salt' => sub {
    my $n = () = Sauron::Util::pwd_salt(64) =~ /[.\/0-9A-Za-z]/g;
    is($n, 64, 'only salt alphabet characters');
    my $s = Sauron::Util::pwd_salt(16);
    like($s, qr{\A[./0-9A-Za-z]{16}\z}, '16 salt characters');
    isnt(Sauron::Util::pwd_salt(16), $s, 'two salts differ');
    like(Sauron::Util::pwd_salt(2), qr{\A[./0-9A-Za-z]{2}\z}, '2 salt characters');
};

subtest 'SHA-512 crypt (mode 2, default)' => sub {
    plan skip_all => 'crypt() has no SHA-512 support' unless ($crypt_ok);

    my $h = pwd_make('secret pwd', 2);
    like($h, qr{\ACRYPT:\$6\$rounds=$rounds\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}\z},
         'mode 2 gives SHA-512 crypt with the configured rounds');
    is(pwd_check('secret pwd', $h), 0, 'correct password matches');
    is(pwd_check('secret pwX', $h), -1, 'wrong password fails');
    is(pwd_check('secret pwd and more', $h), -1, 'a longer password fails');
    isnt(pwd_make('secret pwd', 2), $h, 'a new salt every time');
    like(pwd_make('secret pwd', undef), qr{\ACRYPT:\$6\$}, 'undefined mode = 2');
    like(pwd_make('secret pwd', 7), qr{\ACRYPT:\$6\$}, 'unknown mode = 2');
    is(pwd_needs_rehash($h, 2), 0, 'a current hash is kept');

    my $few = pwd_crypt_sha512('secret pwd', 'abcdefgh', 5000);
    is(pwd_check('secret pwd', $few), 0, 'fewer rounds still match');
    is(pwd_needs_rehash($few, 2), 1, '... but are replaced');
    my $plain = 'CRYPT:' . crypt('secret pwd', '$6$abcdefgh$');
    is(pwd_check('secret pwd', $plain), 0, 'SHA-512 without rounds= matches');
    is(pwd_needs_rehash($plain, 2), 1, '... and is replaced');

    is(pwd_crypt_sha512('x', 'bad$salt', 1000), undef, 'invalid salt: undef');
    is(pwd_crypt_sha512('x', 'abc', 'many'), undef, 'invalid rounds: undef');
};

subtest 'other modular crypt hashes' => sub {
    my $y = crypt('secret pwd', '$y$j9T$abcdefghijklmnop$');
    plan skip_all => 'crypt() has no yescrypt support'
        unless (defined $y && $y =~ /^\$y\$/);
    is(pwd_check('secret pwd', "CRYPT:$y"), 0, 'yescrypt matches');
    is(pwd_check('wrong', "CRYPT:$y"), -1, 'yescrypt: wrong password fails');
    is(pwd_needs_rehash("CRYPT:$y", 2), 0, 'yescrypt is kept');
    is(pwd_check('x', 'CRYPT:$zz$nosuchmethod$abc'), -1,
       'an unsupported method does not match');
};

subtest 'legacy hashes' => sub {
    my $md5 = pwd_make('secret pwd', 0);
    like($md5, qr{\AMD5:[./0-9A-Za-z]{8}:[0-9a-f]{32}\z}, 'mode 0 gives MD5');
    is(pwd_check('secret pwd', $md5), 0, 'MD5 matches');
    is(pwd_check('wrong', $md5), -1, 'MD5: wrong password fails');
    is(pwd_needs_rehash($md5, 2), 1, 'MD5 is replaced in mode 2');
    is(pwd_needs_rehash($md5, 0), 0, '... but not in mode 0');

    my $des = pwd_make('secret', 1);
    like($des, qr{\ACRYPT:\S{13}\z}, 'mode 1 gives DES crypt');
    is(pwd_check('secret', $des), 0, 'DES matches');
    is(pwd_needs_rehash($des, 2), 1, 'DES is replaced in mode 2');
    is(pwd_needs_rehash($des, 1), 0, '... but not in mode 1');

    my $md5crypt = crypt('secret', '$1$abcdefgh$');
    if (defined $md5crypt && $md5crypt =~ /^\$1\$/) {
        is(pwd_check('secret', "CRYPT:$md5crypt"), 0, 'MD5 crypt matches');
        is(pwd_needs_rehash("CRYPT:$md5crypt", 2), 1, 'MD5 crypt is replaced');
    }
};

subtest 'pwd_pad_time' => sub {
    plan skip_all => 'crypt() has no SHA-512 support' unless ($crypt_ok);
    require Time::HiRes;
    my $t = sub { my $t0 = Time::HiRes::time(); $_[0]->();
                  return Time::HiRes::time() - $t0 };
    my $cur = pwd_make('secret pwd', 2);
    # the time of a failed check of a current hash
    my $ref = $t->(sub { pwd_check('wrong', $cur) });

    my $unknown = $t->(sub { pwd_pad_time('wrong', undef, 2) });
    cmp_ok($unknown, '>', 0.5 * $ref, 'unknown user: about one current check');
    cmp_ok($t->(sub { pwd_pad_time('wrong', $cur, 2) }), '<', 0.2 * $ref,
           'current hash: no padding');
    my $md5 = pwd_make('secret pwd', 0);
    cmp_ok($t->(sub { pwd_check('wrong', $md5); pwd_pad_time('wrong', $md5, 2) }),
           '>', 0.5 * $ref, 'MD5 hash: padded');
    cmp_ok($t->(sub { pwd_pad_time('wrong', 'LOCKED:MD5:1:abc', 2) }),
           '>', 0.5 * $ref, 'locked account: padded');
    my $half = pwd_crypt_sha512('secret pwd', 'abcdefgh', int($rounds / 2));
    my $both = $t->(sub { pwd_check('wrong', $half); pwd_pad_time('wrong', $half, 2) });
    cmp_ok($both, '<', 1.6 * $ref, 'fewer rounds: only the missing rounds');
    cmp_ok($both, '>', 0.5 * $ref, '... but they are added');
    cmp_ok($t->(sub { pwd_pad_time('wrong', undef, 0) }), '<', 0.2 * $ref,
           'mode 0: a cheap padding');

    # a cheap imported modular hash (bcrypt cost 4): padded by the time
    # the check took
    my $bc = crypt('secret pwd', '$2b$04$abcdefghijklmnopqrstuu');
    if (defined $bc && $bc =~ /^\$2b\$/) {
        my $total = $t->(sub {
            my $t0 = Time::HiRes::time();
            pwd_check('wrong', "CRYPT:$bc");
            pwd_pad_time('wrong', "CRYPT:$bc", 2, Time::HiRes::time() - $t0);
        });
        cmp_ok($total, '>', 0.5 * $ref, 'cheap bcrypt hash: padded');
        cmp_ok($total, '<', 1.6 * $ref, '... to about one current check');
        cmp_ok($t->(sub { pwd_pad_time('wrong', "CRYPT:$bc", 2, 2 * $ref) }),
               '<', 0.2 * $ref, 'a check slower than a current one: no padding');
    }

    my $sha256 = crypt('secret pwd', '$5$abcdefgh$');
    is(pwd_needs_rehash("CRYPT:$sha256", 2), 1, 'SHA-256 crypt is replaced')
        if (defined $sha256 && $sha256 =~ /^\$5\$/);
};

subtest 'locked or missing passwords' => sub {
    is(pwd_check('x', undef), -2, 'no password: -2');
    is(pwd_check('x', 'LOCKED:MD5:1:abc'), -2, 'locked account: -2');
    is(pwd_check(undef, pwd_crypt_md5('', 'ab')), 0,
       'undefined password is the empty one');
    is(pwd_needs_rehash('LOCKED:MD5:1:abc', 2), 0, 'a locked hash is kept');
    is(pwd_needs_rehash(undef, 2), 0, 'no password: nothing to replace');
};

done_testing();
