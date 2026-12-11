# Sauron::Util.pm
#
# Copyright (c) Michal Kostenec <kostenec@civ.zcu.cz> 2013-2014.
# Copyright (c) Timo Kokkonen <tjko@iki.fi>  2000-2003,2005.
# $Id:$
#
package Sauron::Util;
require Exporter;
use Sauron::SetupIO;
use Time::Local 'timelocal_nocheck';
use Digest::MD5;
use Time::HiRes ();
use File::Basename ();
use File::Spec;
use Cwd ();
use Crypt::Cipher::RC5;
# use Net::Netmask;
use POSIX qw(strftime);
use Net::IP qw(:PROC);
use strict;
use vars qw($VERSION @ISA @EXPORT);
use Sys::Syslog qw(:DEFAULT setlogsock);
eval { local $SIG{__WARN__} = sub {}; Sys::Syslog::setlogsock('unix') };
use open ':locale';

sub write2log{
  my $msg       = shift;
  my $filename  = File::Basename::basename($0);

  Sys::Syslog::openlog($filename, "cons,pid", "debug");
  Sys::Syslog::syslog("info", encode_str("$msg"));
  Sys::Syslog::closelog();
} # End of write2log


$VERSION = '$Id:$ ';

@ISA = qw(Exporter); # Inherit from Exporter
@EXPORT = qw(
             valid_base64
	     valid_domainname_check
	     valid_domainname
             valid_hex
	     valid_texthandle
	     valid_tsig_keyname
	     valid_tls_protocols
	     valid_tls_ciphers
	     valid_tls_hostname
             cidrok
             cidr4ok
             cidr6ok
             cidr64ok
             ipv64unmix
             ipv6compress
             ipv6decompress
	     is_cidr
	     is_ip
	     decode_cidr
             is_in_netblock
	     is_cidr_within_cidr
	     arpa2cidr
	     cidr2arpa
	     ip2int
	     int2ip
	     adjust_ip
	     is_ip6_prefix
	     is_ip6
	     normalize_ip6
	     ip6_to_ip6int
	     net_ip_list
	     remove_origin
	     add_origin
	     pwd_crypt_md5
	     pwd_crypt_unix
	     pwd_crypt_sha512
	     pwd_needs_rehash
	     pwd_pad_time
	     pwd_make
	     pwd_check
	     pwd_external_check
	     random_hex
	     fatal
	     error
	     show_hash
	     check_ipmask
	     dhcpether
	     run_command
	     run_command_quiet
	     print_csv
	     parse_csv
	     join_strings
	     new_serial
	     decode_daterange_str
	     utimefmt
             url2link
         is_iaid
         trim
         dhcpduid
	     tsig_secret_encrypt
	     tsig_secret_decrypt
	    );

sub valid_base64($) {
  my($base64)= @_;

  return 1
    if ($base64 =~ /^[a-zA-Z0-9\/\+=]*$/);

  return 0;
}

# returns nonzero in case given domainname is valid
sub valid_domainname_check($$) {
  my($domain,$mode)= @_;
  my($dom);

  $dom="\L$domain";

  if ($dom =~ /^(\d{1,3}\.)?(\d{1,3}\.)?(\d{1,3}\.)?\d{1,3}\.in-addr\.arpa\.?$/)  {
    return 1;
  }

  if ($dom =~ /^([a-f0-9]\.){32}ip6\.arpa\.?$/) {
    return 1;
  }

  my %perms = %main::perms; # 2020-10-12 TVu

  if ($mode == 1) {

# Accept a cidr. This can be
# - A reverse zone name, which will be changed to an ip6.arpa format name later.
# - An erroneous forward zone name, which will be caught later.
# (In this sub we can't know if the zone is forward or reverse.)
      if (is_cidr($dom) && $dom =~ /\/\d{1,3}$/) {
	  return 1;
      }

    # test for valid zone name
    if ($dom =~ /([^a-z0-9\-\._])/) {
      #warn("invalid character '$1' in domainname: '$domain'");
      return 0;
    }

    unless ($dom =~ /^[a-z0-9_]/) {
      #warn("domainname starts with invalid character: '$domain'");
      return 0;
    }
  }
  elsif ($mode == 2) {
    # test for valid SRV record domain name
    if ($dom =~ /([^a-z0-9\-\.\*_])/) {
      warn("invalid character '$1' in domainname: '$domain'");
      return 0;
    }

    unless ($dom =~ /^[a-z_\*]/) {
      warn("domainname starts with invalid character: '$domain'");
      return 0;
    }
    return 1;
  }
  else {
#   if ($main::SAURON_DNSNAME_CHECK_MODE == 1) {;
    if ($main::SAURON_DNSNAME_CHECK_LEVEL <= $perms{'alevel'}) { # 2020-10-12 TVu
      if ($dom =~ /([^a-z0-9\-\._])/) {
        #warn("invalid character '$1' in domainname: '$domain'");
        return 0;
      }

      unless ($dom =~ /^[a-z0-9_]/) {
        #warn("domainname starts with invalid character: '$domain'");
        return 0;
      }
    } else {
      if ($dom =~ /([^a-z0-9\-\.])/) {
        #warn("invalid character '$1' in domainname: '$domain'");
        return 0;
      }

      unless ($dom =~ /^[a-z0-9]/) {
        #warn("domainname starts with invalid character: '$domain'");
        return 0;
      }
    }
  }


# if ($main::SAURON_DNSNAME_CHECK_MODE == 1) {
  if ($main::SAURON_DNSNAME_CHECK_LEVEL <= $perms{'alevel'}) { # 2020-10-12 TVu
    if ($dom =~ /([^a-z0-9_])\./) {
      #warn("invalid character '$1' before dot in domainname: '$domain'");
      return 0;
    }
  } else {
    if ($dom =~ /([^a-z0-9])\./) {
      #warn("invalid character '$1' before dot in domainname: '$domain'");
      return 0;
    }
  }

  return 1;
}

sub valid_domainname($) {
  my($domain) = @_;

  return valid_domainname_check($domain,0);
}

sub valid_hex($) {
  my($hex)= @_;

  return 1
    if ($hex =~ /^[a-fA-F0-9]*$/);

  return 0;
}

sub valid_texthandle($) {
  my($str) = @_;

  return ($str =~ /^[a-zA-Z0-9_\-]+$/ ? 1 : 0);
}

# Validate TSIG key name according to RFC8945.
# TSIG key name is a DNS domain name (relative or FQDN), e.g. <id>.<fqdn>
# Allowed characters: alphanumeric, hyphens, dots, underscores
# - Labels (parts between dots) must start with alphanumeric
# - No consecutive dots
# - Trailing dot is allowed (FQDN notation)
sub valid_tsig_keyname($) {
  my($str) = @_;
  
  return 0 unless (defined $str && $str ne '');
  return 0 if ($str =~ /^\./);                   # cannot start with dot
  return 0 if ($str =~ /\.\./);                  # no consecutive dots
  
  # Strip trailing dot if present (FQDN notation)
  $str =~ s/\.$//;
  return 0 if ($str eq '');                      # was just a single dot
  
  # Check each label (part between dots)
  my @labels = split(/\./, $str);
  for my $label (@labels) {
    return 0 if ($label eq '');                  # empty label
    return 0 unless ($label =~ /^[a-zA-Z0-9_\-]+$/);  # valid chars only
    return 0 unless ($label =~ /^[a-zA-Z0-9]/);  # must start with alphanumeric
    return 0 if ($label =~ /-$/);                # cannot end with hyphen
  }
  
  return 1;
}

# Validate a TLS protocols list for a BIND tls{} block: space or comma
# separated TLSv1.2 / TLSv1.3 (the only versions BIND accepts), no duplicates.
sub valid_tls_protocols($) {
  my($str) = @_;
  my(%seen);

  return 0 unless (defined $str && $str =~ /\S/);
  for my $p (split(/[\s,]+/, $str)) {
    next if ($p eq '');
    return 0 unless ($p eq 'TLSv1.2' || $p eq 'TLSv1.3');
    return 0 if ($seen{$p}++);
  }
  return 1;
}

# Validate a TLS remote-hostname (name expected in the peer certificate):
# a fully qualified host name with at least two labels, written without
# the trailing dot (certificate names do not carry it).
sub valid_tls_hostname($) {
  my($str) = @_;

  return 0 unless (defined $str && $str =~ /^[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+\z/);
  return 0 if ($str =~ /(^|\.)-|-(\.|$)/);
  return (valid_domainname($str) ? 1 : 0);
}

# Validate an OpenSSL cipher list (BIND tls{} `ciphers`, TLSv1.2 and older).
# Returns 1 if valid, 0 if invalid, and -1 if the list could only be checked
# for allowed characters because Net::SSLeay is not installed.
# Uses SSL_CTX_set_cipher_list() the same way named-checkconf does, so a list
# that matches no cipher at all (e.g. "crc8" or only TLSv1.3 suites) fails.
sub valid_tls_ciphers($) {
  my($str) = @_;

  return 0 unless (defined $str && $str =~ /^[A-Za-z0-9_!+\-:@=.,]+\z/);
  return -1 unless (eval { require Net::SSLeay; 1 });

  Net::SSLeay::load_error_strings();
  Net::SSLeay::library_init();
  my $ctx = Net::SSLeay::CTX_new();
  return -1 unless ($ctx);
  my $ok = Net::SSLeay::CTX_set_cipher_list($ctx, $str);
  Net::SSLeay::CTX_free($ctx);
  return ($ok ? 1 : 0);
}

# Change an URL to a link, not showing "http(s)://", possible parameters and fragment identifier.
# Text not containing an URL or already having an anchor will not be affected.
# Links will open in new target windows / tabs. TVu
sub url2link($) {
  my($url) = @_;
  return $url if ($url =~ /<a.+href.+>/i); # There is already an anchor tag.
  $url =~ s/&nbsp;//g if ($url =~ /https?:\/\//i); # Drop any "&nbsp;"s if there is an URL.
  $url =~ s!https?://([^?#]+).*$!<a target="_blank" href="$&">$1</a>!i;
  return $url;
}

# Verify IPv4 CIDR is formally correct.
# d.d.d.d/m, where the number of ds is 1-4 and each d may be 0-255
# and m 0-32; /m may also be omitted.
# Does not test if masked portion is actually all zeros,
# nor are private/reserved addresses checked.
sub cidr4ok($) {
    my ($addr) = @_;

    my $ip = NetAddr::IP->new($addr) or return 0;
    return $ip->bits == 32 ? 1 : 0; # only IPv4 address is allowed
}

# Verify IPv6 CIDR is formally correct.
# x:x:x:x:x:x:x:x/m, where each x is up to 4-digit hex number and m 0-128,
# or fewer than 8 x's with (exactly) one :: somewhere;
# leading or trailing : allowed only if it's double,
# and /m may be omitted.
# Does not test if masked portion is actually all zeros,
# nor are private/reserved addresses checked.
# Mixed IPv6-IPv4 notation x:x:x:x:x:x:d.d.d.d is not allowed.
# Netmask, if present, must be a multiple of 4.
sub cidr6ok($) {
    my ($addr) = @_;

    # NetAddr::IP returns object or undef (invalid address)
    my $ip = NetAddr::IP->new($addr) or return 0;
    return 0 unless $ip->bits == 128; # only IPv6 address is allowed
    return 0 if $ip->masklen % 4;  # mask must be a multiple of 4
    return 1;
}

# Verify mixed IPv6-IPv4 CIDR:
# x:x:x:x:x:x:d.d.d.d/m
# compression within IPv6 part is allowed, e.g., x::x:d.d.d.d
# Netmask, if present, must be a multiple of 4.
sub cidr64ok($) {
    my ($addr) = @_;

    my $ip = NetAddr::IP->new($addr) or return 0;
    return 0 unless $ip->bits == 128; # only IPv6 address is allowed
    return 0 if $ip->masklen % 4; # mask must be a multiple of 4

    # We will check that the original string ends with a classic IPv4 notation.
    # NetAddr::IP can already parse the IPv4 part, but we need to
    # verify that the user has actually entered the form "xxx.xxx.xxx.xxx".
    return ($addr =~ /(?:\d{1,3}\.){3}\d{1,3}$/) ? 1 : 0;
}

# Verify CIDR is correct, either IPv4 or IPv6 (including mixed).
sub cidrok($) {
    my ($x) = @_;
    cidr4ok($x) || cidr6ok($x) || cidr64ok($x);
}


# Convert mixed IPv6-IPv4 notation to pure IPv6.
# Leaves pure IPv6 CIDRs intact.
# No input checking - GiGo applies.
sub ipv64unmix($) {
    local ($_) = @_;
    s/(\d+)\.(\d+)\.(\d+)\.(\d+)/sprintf "%x:%x",256*$1+$2,256*$3+$4/e;
    return $_;
}

# Compress IPv6 address.
# Discard superfluous leading zeros and
# replace longest :0:0: -sequence (of at least two 0's) with ::
# (leftmost in case of several of equal length).
# Possible trailing IPv4 -part is left intact,
# ditto any /mask (leading zeros are stripped though).
# No input checking - GiGo applies
# (already compressed addresses are left intact).
sub ipv6compress($) {
    local ($_) = @_;
    s/\b0*(\w+)/$1/g;
    s/\b([0:]{4,})\b(?!\.|.*\1[0:])/::/x if !/::/;
    return $_;
}

# Decompress IPv6 address (one with a double colon, "::").
# Replace :: with :0:0:... -sequence of appropriate length
# and pad fields with less than 4 digits with leading zeros.
# Possible trailing IPv4 -part is left intact,
# as are already uncompressed addresses.
# No input checking - GiGo applies.
sub ipv6decompress($) {
    local ($_) = @_;
    s+::+substr(":0:0:0:0:0:0:",2*(s/:/:/g-8)-1)+e;
    s/^\B|\B$/0/g;
    s/(?<![.\/])\b(\w+)(?!\.)/substr("000".$1,-4)/xeg;
    return $_;
}

# End additions for IPv6.


# check if parameter contains a valid CIDR...returns 0 if not.
sub is_cidr($) {
  my($cidr) = @_;

  return (new Net::IP($cidr) ? 1 : 0);
}

sub is_ip($) {
  my($ip) = @_;

  return 1 if (is_cidr($ip) && $ip !~ /\/\d{1,3}$/);
  return 0;
}

# For IPv6.
# Is ip or cidr included in any of cidrs in an array?
# Ip or cidr is a string.
# Array elements must be NetAddr:IP objects.
sub is_in_netblock($$) {
    my ($ip, $blockref) = @_;
    my $a = new NetAddr::IP($ip);

    for my $ind1 (@$blockref) {
	return 1 if ($a->within($ind1));
    }
    return 0;
}

# decode CIDR into base/mask...
sub decode_cidr($$$) {
    my($cidr,$baseref,$maskref) = @_;

    my @base;

    return -1 unless (is_cidr($cidr));
    return -2 unless ( ( @base = ($cidr =~ /^\s*(\d{1,3})(\.(\d{1,3}))?(\.(\d{1,3}))?(\.(\d{1,3}))?(\/(\d{1,2}))?\s*$/)[0,2,4,6,8] ) );

    $$baseref = (($base[0] & 0xff) << 24) + (($base[1] & 0xff) << 16) +
 	        (($base[2] & 0xff) << 8) + ($base[3] & 0xff);
    $$maskref = unpack("N",
		       pack("B32", substr("1" x ($base[4]) . "0" x 32, 0,32))
		       );

    return 0;
}

# test whether a CIDR block falls within another CIDR block...
sub is_cidr_within_cidr($$) {
    my($a,$b) = @_;

    return 1 unless $b;

    my $net_a = new Net::IP($a) or return -1;
    my $net_b = new Net::IP($b) or return -2;

# Function hex() caused overflow with IPv6 nets.
#   return 0 unless (hex($net_a->hexmask()) > hex($net_b->hexmask()));
    return 0 unless ($net_a->prefixlen() > $net_b->prefixlen());
    return ($net_a->overlaps($net_b) == $IP_A_IN_B_OVERLAP ? 1 : 0);
}



# convert in-addr.arpa format address into CIDR format address
sub arpa2cidr($) {
  my($arpa) = @_;
  my($i,$s,$cidr,@m);
  my($r_begin,$r_end,$range,$mask);

  # support for smaller than class-C delegations
  if ($arpa =~ /^(\d+)\-(\d+)(\..*)$/) {
      $r_begin=$1;
      $r_end=$2;
      $range=$r_end - $r_begin + 1;
      $arpa=$1 . $3;
      return '0.0.0.0/0'
	  unless ($range==2 || $range==4 || $range==8 || $range==16 ||
		  $range==32 || $range==64 || $range==128);
      $range=int(log($range)/log(2));
  }

  if ($arpa =~ /^(\d+)\/(\d+)(\..*)$/) {
      $mask = $1;
      return '0.0.0.0/0' if ($mask > 32);

      $range= (32 - $mask);
      $arpa=$2 . $3;
  }

  if($arpa =~ /^(\d{1,3}\.)?(\d{1,3}\.)?(\d{1,3}\.)?(\d{1,3}\.)in-addr\.arpa/){
    @m = (0,$1,$2,$3,$4);

      $s=4;
      for($i=4;$i>0;$i--) {
        next if ($m[$i] eq '');
        $cidr.=$m[$i];
        $s--;
      }
      for($i=$s;$i>0;$i--) {
        $cidr.='0.';
      }
      $cidr =~ s/\.$//g;
      #print $s;
      if ($range) {
        $s=32-$range;
      } else {
        $s=(32-($s*8));
      }

      my $ret_cidr = $cidr . "/" . $s;

      return '0.0.0.0/0' if !is_cidr($ret_cidr);
      return $ret_cidr;
  }
  elsif($arpa =~ /^(([a-fA-F0-9]\.){1,32})ip6\.(arpa|int)/){
    my @nums  = split /\./, $1;
    my $mask  = scalar @nums;
    my $mask_b = $mask * 4;
    my $index = 0;
    my $cidr  = "";

    foreach my $num (reverse @nums) {
        $cidr .= $num;

        if(++$index == 4) {
            $cidr .= ":";
            $index = 0;
        }

    }

    $cidr .= "0" x (4 - ($mask % 4)) if $mask % 4 != 0;

    #<28 because last hextet is already filled
    $cidr .= "::" if ($mask < 28 and $mask % 4 != 0);
    $cidr .= ":" if ($mask < 32 and $mask % 4 == 0);
    chop($cidr) if $mask == 32;

    #return ip_compress_address($cidr . "/" . $mask_b);
    return $cidr . "/" . $mask_b;
  }

  return '0.0.0.0/0';
}


# Convert CIDR format address into in-addr.arpa or ip6.arpa format address
sub cidr2arpa($) {
    my ($cidr) = @_;
    my ($i, @a, $e, $arpa);

    if (!cidrok($cidr)) { return; }
    if (cidr64ok($cidr)) { $cidr = ipv64unmix($cidr); }

    @a = 4; $e = 0;
    $arpa = '';

    if (cidr4ok($cidr)) { # IPv4.
	if ($cidr =~ /^\s*(\d{1,3})(\.(\d{1,3}))?(\.(\d{1,3}))?(\.(\d{1,3}))?(\/(\d{1,2}))?\s*$/) {
	    #print "1 = $1 3 = $3 5 = $5 7 = $7 9 = $9\n";
	    $a[0] = $1; $e = 8;
	    if (defined $3) { $a[1] = $3; $e = 16; } else { $a[1] = 0; }
	    if (defined $5) { $a[2] = $5; $e = 24; } else { $a[2] = 0; }
	    if (defined $7) { $a[3] = $7; $e = 32; } else { $a[3] = 0; }
	    if ($9) { $e = $9; }
	}
	else {
	    $a[0] = 0; $a[1] = 0; $a[2] = 0; $a[3] = 0; $e = 0;
	}
#	$e = 0 if ($e < 0);
	$e = 32 if ($e > 32);
	$e = $e >> 3;
	for ($i = $e - 1; $i >= 0; $i--) {
	    $arpa .= "$a[$i].";
	}
	$arpa .= '0.' if ($e == 0);
	$arpa .= "in-addr.arpa";
    } else { # IPv6. Adapted from Net::IP->reverse_ip()
	my $len;
	($cidr, $len) = $cidr =~ /^([^\/]+)(?:\/(.+))?$/;
	if (!defined $len) { $len = 128; }
#	$len = 0 if ($len < 0);
	$len = 128 if ($len > 128);
	my @rev_groups = reverse split /:/, ipv6decompress($cidr);
        my @result;
	foreach (@rev_groups) {
            my @revhex = reverse split //;
            push @result, @revhex;
        }
# This takes the zone above if it's not exactly on a nibble.
        my $first_nibble_index = $len ? 32 - (int($len / 4)) : 0;
        # no trailing dot, same as for IPv4 (callers add it where needed)
        return join '.', @result[ $first_nibble_index .. $#result ], 'ip6', 'arpa';
    }

# This didn't work correctly in this context.
#   return new Net::IP($cidr)->reverse_ip();

}


sub ip2int($) {
  my($ip)=@_;
  my($a,$b,$c,$d);

  return -1 unless ($ip =~ /(\d+)\.(\d+)\.(\d+)\.(\d+)(\/\d+)?/);
  $a=($1) & 0xFF;
  $b=($2) & 0xFF;
  $c=($3) & 0xFF;
  $d=($4) & 0xFF;
  return ($a<<24)+($b<<16)+($c<<8)+$d;
}

sub int2ip($) {
  my($i)=@_;
  my($a,$b,$c,$d);

  return '0.0.0.0' if ($i < 0);
  $a=($i>>24) & 0xFF;
  $b=($i>>16) & 0xFF;
  $c=($i>>8) & 0xFF;
  $d=($i) & 0xFF;
  return "$a.$b.$c.$d";
}

sub adjust_ip($$) {
  my($ip,$step)=@_;
  my($i);

  $i = ip2int($ip);
  return '' if ($i < 0);
  $i += $step;
  return int2ip($i);
}

sub normalize_ip6($) {
  my($ip6) = @_;
  my($a,$b,$i,$j,@tmp);

  $ip6 = lc($ip6);
  return '' unless (($a,$b) = ($ip6 =~ /^([a-f0-9:\.]+)(\/(\d{1,3}))?$/)[0,2]);

  # check prefix length
  return '' if ($b && not ($b >= 0 && $b <= 128));
  # check for unspecified address
  return '0000:0000:0000:0000:0000:0000:0000:0000' if ($a eq '::');

  my @list;
  my @l = split(/:/,$a,-1);
  my $l1 = 'x';
  my $l2 = 'x';
  my $count = 0;

  for $i (0..$#l) {
    if ($l[$i] eq '') {
      return '' if ($l1 eq '' && $l2 eq ''); # more than two ":"'s in a row...
      if ($l1 ne '') {
	$count++;
	push @list, '';
      }
    }
    elsif ($l[$i] =~ /^[0-9a-f]{1,4}$/) {
      push @list, substr("0000".$l[$i],-4);
    }
    elsif (@tmp = ($l[$i] =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)) {
      for $j (0..3) { return '' unless ($tmp[$j] >= 0 && $tmp[$j] <= 255); }
      push @list, sprintf("%02x%02x",$tmp[0],$tmp[1]),
	          sprintf("%02x%02x",$tmp[2],$tmp[3]);
    } else {
      return '';
    }

    $l2 = $l1;
    $l1 = $l[$i];
  }

  return '' if ($count > 1); # more than one occurence of "::" ...
  return '' if (@list > 8);

  # expand "::" if necessary...
  for $i (0..$#list) {
    if ($list[$i] eq '') {
      $list[$i]='0000';
      if (@list < 8) {
	for $j (1..(8 - @list)) { splice(@list,$i,0,'0000'); }
      }
      last;
    }
  }

  return join(":",@list)."".($b ? "/$b":"");
}

sub is_ip6_prefix($) {
  my($ip6) = @_;

  if(defined (new Net::IP($ip6))) {
    $ip6 =~ s/\/\d+$//g;
    return 1 if is_ip6($ip6);
  }

  return 0;
}

sub is_ip6($) {
  my($ip6) = @_;

  #return 0 if ($ip6 =~ /\/\d+$/);
  #return 0 unless (normalize_ip6($ip6));
  #return 1;
  return ip_is_ipv6($ip6);
}

# converts IPv6 with prefix into IP6.INT domain name
sub ip6_to_ip6int($) {
  my($ip6) = @_;
  my($a,$b,$i,$prefix,$len);

  return '' unless ($ip6 = normalize_ip6($ip6));
  ($a,$prefix) = $ip6 =~ /^(.*?)(\/\d+)?$/;
  $a =~ s/://g;
  $prefix =~ s/\///;
  $prefix = 128 unless ($prefix > 0);
  return '' if ($prefix % 4);
  $len = $prefix/4;

  for $i (1..$len) {
    $b .= "." if (defined($b));
    $b .= substr($a,$len-$i,1);
  }

  return $b.".ip6.int.";
}

# With IPv6, this sub might generate a list too large for even
# the most modern computers, easily 2^80 entiries (using /48).
sub net_ip_list($) {
  my ($cidr) = @_;
  my (@l,$i);

  if (is_cidr($cidr)) {
#     my $net = new Net::Netmask($cidr);
      my $net = new NetAddr::IP($cidr);
      if ($net) {
#	  for $i (1..$net->size()-1) {
#	      push @l, $net->nth($i);
#	  }
	  @l = $net->hostenum();
	  map { $_->addr(); s=/\d+$==; } @l;
      }
  }
  return @l;
}

# remove_origin($domain,$origin) - strip origin from domain
sub remove_origin($$) {
  my($domain,$origin) = @_;
  $domain="\L$domain" unless ($domain =~ /^\$DOMAIN(\..*)?$/);
  $origin="\L$origin";
  $origin =~ s/\./\\\./g;
  #print "before: $domain $origin\n";
  $domain =~ s/\.$origin$//g;
  #print "after: $domain\n";

  return $domain;
}


# add_origin($domain,$origin) - add origin into domain
sub add_origin($$) {
  my($domain,$origin) = @_;

  $domain="\L$domain" unless ($domain eq "\$DOMAIN");
  $origin="\L$origin";
  if ($domain eq '@') {  $domain=$origin; }
  elsif (! ($domain =~ /\.$/)) {
    $origin='' if ($origin eq '.');
    $domain.=".$origin";
  }
  return $domain;
}


# number of SHA-512 crypt rounds for new password hashes (mode 2); a stored
# hash with fewer rounds is replaced at the next successful login
use constant PWD_SHA512_ROUNDS => 300000;

# pwd_salt($len)
#
# Returns $len random characters of the crypt salt alphabet [./0-9A-Za-z]
# taken from /dev/urandom, or undef if /dev/urandom cannot be read.
sub pwd_salt($) {
  my($len) = @_;
  # the salt alphabet of crypt(3): 64 characters. Each random byte picks
  # one character as byte % 64; the length must divide 256, or some
  # characters would be more likely than others
  my $smap = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  my $n = length($smap);
  return undef if (256 % $n);

  my $hex = random_hex($len);
  return undef unless (defined $hex && length($hex) == 2*$len);
  return join('', map { substr($smap, $_ % $n, 1) } unpack('C*', pack('H*', $hex)));
}

# encrypts given password using salt... (MD5 based)
sub pwd_crypt_md5($$) {
  my($password,$salt) = @_;
  my($ctx);

  $ctx=new Digest::MD5;
  $ctx->add("$salt$password\n");
  return "MD5:" . $salt . ":" . $ctx->hexdigest;
}

sub pwd_crypt_unix($$) {
  my($password,$salt) = @_;

  return "CRYPT:" . crypt($password,$salt);
}

# pwd_crypt_sha512($password,$salt,$rounds)
#
# Returns "CRYPT:$6$rounds=<rounds>$<salt>$<hash>" (SHA-512 crypt of the C
# library), or undef if crypt() does not support SHA-512 or $salt is invalid.
sub pwd_crypt_sha512($$$) {
  my($password,$salt,$rounds) = @_;

  return undef unless (defined $salt && $salt =~ /^[.\/0-9A-Za-z]{1,16}\z/ &&
		       defined $rounds && $rounds =~ /^\d+\z/);
  my $h = crypt($password, '$6$rounds=' . $rounds . '$' . $salt . '$');
  return undef unless (defined $h && $h =~ /^\$6\$rounds=\d+\$[^\$]+\$[.\/0-9A-Za-z]+\z/);
  return "CRYPT:" . $h;
}


# encrypts given password (MD5, weak: use only for compatibility)
sub pwd_make_md5($) {
  my($password) = @_;

  my $salt = pwd_salt(8);
  return undef unless (defined $salt);
  return pwd_crypt_md5($password,$salt);
}

# encrypts given password (DES crypt, weak and only the first 8 characters
# of the password count: use only for compatibility)
sub pwd_make_unix($) {
  my($password) = @_;

  my $salt = pwd_salt(2);
  return undef unless (defined $salt);
  return pwd_crypt_unix($password,$salt);
}

# encrypts given password (SHA-512 crypt, PWD_SHA512_ROUNDS rounds)
sub pwd_make_sha512($) {
  my($password) = @_;

  my $salt = pwd_salt(16);
  return undef unless (defined $salt);
  return pwd_crypt_sha512($password,$salt,PWD_SHA512_ROUNDS);
}

# pwd_make($password,$mode)
#
# Encrypts the password using the method $mode (SAURON_PWD_MODE):
#   0 = MD5 with salt (weak, for compatibility only)
#   1 = DES Unix crypt (weak, for compatibility only)
#   2 or anything else = SHA-512 crypt with PWD_SHA512_ROUNDS rounds
# Returns the string to store in users.password, or undef on error (no
# random data, or crypt() without SHA-512 support).
sub pwd_make($$) {
  my($password,$mode) = @_;

  $mode //= 2;
  return pwd_make_md5($password) if ($mode eq '0');
  return pwd_make_unix($password) if ($mode eq '1');
  return pwd_make_sha512($password);
}


# pwd_check($password,$pwd)
#
# Checks the password against the stored hash $pwd: "CRYPT:" + a modular
# crypt hash ($6$ SHA-512, $y$ yescrypt, $2b$ bcrypt...: whatever the C
# library supports), "CRYPT:" + a DES crypt hash or "MD5:salt:hash".
# Returns 0 if they match, -1 if not, -2 if $pwd is not a known format
# (a locked account, for example).
sub pwd_check($$) {
  my($password,$pwd) = @_;
  my($salt);

  return -2 unless (defined $pwd);
  $password //= '';

  if ($pwd =~ /^CRYPT:(\$[0-9a-z]+\$\S+)\z/) {
    my $hash = $1;
    my $h = crypt($password,$hash);
    return -1 unless (defined $h && $h eq $hash);
    return 0;
  }

  if ($pwd =~ /^CRYPT:(\S{2})(\S{11})$/) {
    $salt=$1;
    return -1 if (pwd_crypt_unix($password,$salt) ne $pwd);
    return 0;
  }

  if ($pwd =~ /^MD5:(\S+):(\S+)$/) {
    $salt=$1;
    return -1 if (pwd_crypt_md5($password,$salt) ne $pwd);
    return 0;
  }

  return -2;
}

# pwd_pad_time($password,$pwd,$mode[,$elapsed])
#
# After a failed check of $password against the stored hash $pwd (undef
# for an unknown user), spends about the time a check of a hash of
# pwd_make($mode) takes, so the answer time does not tell whether the user
# exists or how old its hash is. In mode 2: the full time of SHA-512 crypt
# with PWD_SHA512_ROUNDS rounds for no hash, a locked account or a cheap
# old hash, the missing rounds for SHA-512 crypt with fewer rounds, nothing
# for a current hash. For another modular crypt method (yescrypt, bcrypt...,
# whose cost is not known here) $elapsed, the seconds the failed check
# took, is compared with the time of a current hash (estimated from a
# short SHA-512 crypt) and the rest is spent. In the weak modes 0 and 1:
# one hash of that mode for no hash or a locked account.
sub pwd_pad_time($$$;$) {
  my($password,$pwd,$mode,$elapsed) = @_;
  my $rounds = PWD_SHA512_ROUNDS;

  $mode //= 2;
  $password //= '';
  if ($mode eq '0' || $mode eq '1') {
    pwd_make($password,$mode)
      unless (defined $pwd && $pwd =~ /^(CRYPT|MD5):/);
    return;
  }
  if (defined $pwd && $pwd =~ /^CRYPT:\$6\$(?:rounds=(\d+)\$)?/) {
    my $r = $1 // 5000;
    return if ($r >= $rounds);
    $rounds -= $r;
  }
  elsif (defined $pwd && $pwd =~ /^CRYPT:\$[0-9a-z]+\$/ &&
	 !pwd_needs_rehash($pwd,2)) {
    return unless (defined $elapsed && $elapsed >= 0);
    my $sample = 10000;
    my $t0 = Time::HiRes::time();
    pwd_crypt_sha512($password,'0123456789abcdef',$sample);
    my $t = Time::HiRes::time() - $t0;
    return unless ($t > 0);
    my $full = $t * $rounds / $sample;
    return if ($elapsed + $t >= $full);
    $rounds = int($rounds * (1 - ($elapsed + $t) / $full));
    return if ($rounds < 1000);
  }
  $rounds = 1000 if ($rounds < 1000);
  pwd_crypt_sha512($password,'0123456789abcdef',$rounds);
}

# pwd_needs_rehash($pwd,$mode)
#
# Returns 1 if the stored hash $pwd is weaker than what pwd_make($mode)
# makes now (MD5, DES, MD5 crypt, SHA-256 crypt, or SHA-512 crypt with
# fewer than PWD_SHA512_ROUNDS rounds), so it should be replaced after a
# successful login; 0 otherwise (also for other modular crypt methods such
# as yescrypt or bcrypt). Modes 0 and 1 (weak methods chosen in the
# configuration) never ask for a new hash.
sub pwd_needs_rehash($$) {
  my($pwd,$mode) = @_;

  $mode //= 2;
  return 0 if ($mode eq '0' || $mode eq '1');
  return 0 unless (defined $pwd);
  return 1 if ($pwd =~ /^MD5:\S+:\S+$/);
  return 1 if ($pwd =~ /^CRYPT:\$(1|md5|5)\$/);
  if ($pwd =~ /^CRYPT:\$6\$/) {
    return 0 if ($pwd =~ /^CRYPT:\$6\$rounds=(\d+)\$/ &&
		 $1 >= PWD_SHA512_ROUNDS);
    return 1;
  }
  return 0 if ($pwd =~ /^CRYPT:\$/);
  return 1 if ($pwd =~ /^CRYPT:\S{13}$/);
  return 0;
}

# pwd_external_check($cmd,$user,$password)
#
# Runs the program $cmd (a path, no arguments, no shell; a relative path is
# taken from the current directory, as before) and writes
# "$user $password\n" to its standard input; its output is discarded.
# Returns the program's exit code (0 = password ok), 255 if the program was
# killed by a signal, 127 if it cannot be executed, -1 if no process can be
# started, 1 if $cmd is not an executable file, 2 if $user is empty or
# contains CR/LF, 3 if $password is undefined or contains CR/LF.
# Anything but 0 means the login is refused.
sub pwd_external_check($$$) {
  my($cmd,$user,$password) = @_;

  my($res,$pipe,$pid);

  return 1 unless ($cmd);
  # make the path absolute first, so the file that is checked is the one
  # that runs (exec of a bare name would search $PATH)
  unless (File::Spec->file_name_is_absolute($cmd)) {
    my $cwd = Cwd::getcwd();
    unless (defined $cwd) {
      write2log("pwd_external_check: no current directory for $cmd");
      return 1;
    }
    $cmd = File::Spec->catfile($cwd,$cmd);
  }
  unless (-f $cmd && -x _) {
    write2log("pwd_external_check: $cmd is not an executable file");
    return 1;
  }
  return 2 unless ($user);
  return 3 unless (defined $password);

  # user and password go to the program as one line "user password\n":
  # a CR or LF in either one would inject another line
  return 2 if ($user =~ /[\r\n]/);
  return 3 if ($password =~ /[\r\n]/);

  # a program that exits without reading its input must not kill us with
  # SIGPIPE; close() still gives its exit status in $?
  local $SIG{PIPE} = 'IGNORE';

  $pid = open($pipe,'|-');
  unless (defined $pid) {
    write2log("pwd_external_check: cannot fork for $cmd: $!");
    return -1;
  }
  unless ($pid) {
    # child: default SIGPIPE (an ignored one, ours or inherited from the
    # web server, would pass to the program across exec), no output
    $SIG{PIPE} = 'DEFAULT';
    unless (open(STDOUT,'>','/dev/null') && open(STDERR,'>&',\*STDOUT)) {
      write2log("pwd_external_check: cannot redirect output: $!");
      POSIX::_exit(127);
    }
    { exec {$cmd} $cmd; }
    write2log("pwd_external_check: cannot execute $cmd: $!");
    POSIX::_exit(127);
  }

  print $pipe "$user $password\n";
  close($pipe);
  $res = $?;

  # killed by a signal (or core dump): exit code bits are 0, but the
  # password was not accepted
  if ($res & 127) {
    write2log("pwd_external_check: $cmd killed by signal " . ($res & 127));
    return 255;
  }
  # an exec failure is logged by the child
  return ($res >> 8);
}

# print error message and exit program
sub fatal($) {
  my($msg) = @_;
  my($prog) = $0;
  $prog=$1 if ($prog =~ /^.*\/(.*)$/);
  print STDERR "$prog: $msg\n";
  exit(1);
}

# print error message
sub error($) {
  my($msg) = @_;
  my($prog) = $0;
  $prog=$1 if ($prog =~ /^.*\/(.*)$/);
  print STDERR "$prog: $msg\n";
}

# show hash in HTML format
sub show_hash($) {
  my($rec) = @_;
  my($key);

  unless (ref($rec) eq 'HASH') {
    print "<P>Parameter is not a HASH!\n";
    return;
  }

  print "<TABLE border=\"3\"><TR><TH>key</TH><TH>value</TH></TR>";
  foreach $key (keys %{$rec}) {
    print "<TR><TD>$key</TD><TD>" . $$rec{$key} . "</TD></TR>";
  }
  print "</TABLE>";
}


# checks for valid IP-mask and also can test if given IP is within the mask

sub check_ipmask($$)
{
	my ($mask, $ip) = @_;
	my ($s, $e);

	return 0 unless ($mask =~ /^(((([a-fA-F0-9]{1,4})(\-[a-fA-F0-9]{1,4})?|\*[a-fA-F0-9]{0,3}|[a-fA-F0-9]\*[a-fA-F0-9]{0,2}|[a-fA-F0-9]{0,2}\*[a-fA-F0-9]|[a-fA-F0-9]{0,3}\*)\:){1,7}(([a-fA-F0-9]{1,4})(\-[a-fA-F0-9]{1,4})?|\*[a-fA-F0-9]{0,3}|[a-fA-F0-9]\*[a-fA-F0-9]{0,2}|[a-fA-F0-9]{0,2}\*[a-fA-F0-9]|[a-fA-F0-9]{0,3})|((([a-fA-F0-9]{1,4})(\-[a-fA-F0-9]{1,4})?|\*[a-fA-F0-9]{0,3}|[a-fA-F0-9]\*[a-fA-F0-9]{0,2}|[a-fA-F0-9]{0,2}\*[a-fA-F0-9]|[a-fA-F0-9]{0,3}\*)\:){0,7}\*)$/ or $mask =~ /^((\*|(\d{1,3})(\-\d{1,3})?)\.){3}(\*|(\d{1,3})(\-\d{1,3})?)$/);

	return 1 if $ip eq '';

	my $net = new Net::IP($ip) or return 0;
	my $eip = $net->ip();

	if($net->version() == 4 and $mask =~ /\./) {
	    my @parts  = split /\./, $mask;
	    my @tIP = split /\./, $eip;

	    for(my $block = 0; $block < @parts; $block++) {
            my $p = $parts[$block];
			$s = $e = $p;

			if($p =~ /\*/) {
				$s =~ s/\*/0/;
				$e =~ s/\*/255/;
			}
			elsif($p =~ /\-/) {
				($s, $e) = split "\-", $p;
			}

            return 0 unless (($tIP[$block] >= $s) and ($tIP[$block] <= $e));
		}

	    return 1;
	}
	elsif($net->version() == 6 and $mask =~ /\:/)	{
	    my @parts  = split /\:/, $mask;
	    my @tIP = split /\:/, $eip;

	    for(my $block = 0; $block < @parts; $block++) {
			my $p = $parts[$block];
			$s = $e = $p;

			if($p =~ /\*/) {
				my $len  = length($p);
				$s =~ s/\*/0/ if $len == 4;
				$s =~ s/\*/00/ if $len == 3;
				$s =~ s/\*/000/ if $len == 2;
				$s =~ s/\*/0000/ if $len == 1;

				$e =~ s/\*/f/ if $len == 4;
				$e =~ s/\*/ff/ if $len == 3;
				$e =~ s/\*/fff/ if $len == 2;
				$e =~ s/\*/ffff/ if $len == 1;

				return 1 if ($block + 1  == @parts and @parts < 8);

			}
			elsif($p =~ /\-/) {
				($s, $e) = split "\-", $p;
			}

			return 0 unless(hex($tIP[$block]) >= hex($s) and hex($tIP[$block]) <= hex($e));
		}

	    return 1;
	}
	else {
		return 0;
	}
}


# convert ethernet address to format suitable for dhcpd.conf
sub dhcpether($) {
  my ($e) = @_;

  $e="\L$e";
  if ($e =~ /(..)(..)(..)(..)(..)(..)/) {
    return "$1:$2:$3:$4:$5:$6";
  }

  return "00:00:00:00:00:00";
}

sub dhcpduid($) {
  my ($e) = @_;

  $e="\L$e";
  if ($e =~ /[a-f0-9A-F]{24,40}/) {
    return join (":", unpack ("(A2)*", $e));
  }

  return "00:00:00:00:00:00:00:00:00:00:00:00";
}

# custom "system" command with timeout option
sub run_command_internal($$$$)
{
  my ($cmd,$args,$timeout,$quiet) = @_;
  my ($err,$pid);
  my $stat = 0;

  return -1 unless ($cmd && -x $cmd);
  return -2 unless ($timeout > 0);

  if ($quiet) {
    open(OLDOUT,">&STDOUT");
    open(OLDERR,">&STDERR");
    open(STDOUT,"> /dev/null");
    open(STDERR,">&STDOUT");
  }

  if ($pid = fork()) {
    # parent...
    local $SIG{ALRM} = sub { $stat=1; kill(15,$pid); };
    alarm($timeout);
    waitpid($pid,0);
    $err = $?;
    alarm(0);
  } else {
    # child...
    exec($cmd,@{$args});
  }

  if ($quiet) {
    close(STDOUT);
    close(STDERR);
    open(STDOUT,">&OLDOUT");
    open(STDERR,">&OLDERR");
    close(OLDOUT);
    close(OLDERR);
  }

  $err = 14 if ($stat);
  return $err;
}

sub run_command($$$)
{
  my ($cmd,$args,$timeout) = @_;
  return run_command_internal($cmd,$args,$timeout,0);
}

sub run_command_quiet($$$)
{
  my ($cmd,$args,$timeout) = @_;
  return run_command_internal($cmd,$args,$timeout,1);
}


sub print_csv($$)
{
  my($lst,$mode) = @_;
  my($i,$val,$line,$quote);

  for $i (0..$#{$lst}) {
    $val = $$lst[$i];
    $quote = 0;

    if ($mode==1) {
      $quote=1;
    } else {
      $quote = 1 unless ($val =~ /^[\+\-]{0,1}\d+(\.\d*)?$/);
    }

    if ($quote) {
      $val =~ s/\"/""/g;
      $val = "\"$val\"";
    }
    $line .= "," if ($line);
    $line .= $val;
  }

  return $line;
}


sub parse_csv($) {  # code based on the Perl cookbook example...
    my($str) = @_;
    my @new = ();

    push (@new,$+) while $str =~ m{
        "([^\"\\]*(?:\\.[^\"\\]*)*)",?
#       | ([^,]+(\\,[^,\\]*)*?),?
        | ([^,]+),?
        | ,
    }gx;
    push(@new,undef) if (substr($str,-1,1) eq ',');
    return @new;
}


sub join_strings {
  my($sep,@list) = @_;
  my($i,$s);

  $s = '';

  for $i (0..$#list) {
    next unless ($list[$i]);
    $s.=$sep if ($s);
    $s.=$list[$i];
  }

  return $s;
}


sub new_serial($) {
  my ($serial) = @_;
  my ($sec,$min,$hour,$day,$mon,$year,$s);

  if (! $serial) {
    error("no serial number passed to new_serial() !");
    return "0";
  }

  ($sec,$min,$hour,$day,$mon,$year) = localtime(time);

  $s=sprintf("%04d%02d%02d%02d",1900+$year,1+$mon,$day,$hour);
  $s=$serial + 1 if ($s <= $serial);

  fatal("new_serial($serial) failed! return value='$s'") if ($s <= $serial);

  return $s;
}

sub decode_daterange_str($) {
  my($str) = @_;

  my $start = -1;
  my $end = -1;

  if ($str =~ /^\s*((\d\d\d\d)(\d\d)(\d\d))?-((\d\d\d\d)(\d\d)(\d\d))?\s*$/) {
    my $y1=$2;
    my $m1=$3;
    my $d1=$4;
    my $y2=$6;
    my $m2=$7;
    my $d2=$8;

    $start=timelocal_nocheck(0,0,0,$d1,$m1-1,$y1)
      if ($y1 > 1900 && $m1 >= 1 && $m1 <= 12 && $d1 >= 1 && $d1 <= 31);
    $end=timelocal_nocheck(0,0,0,$d2,$m2-1,$y2)
      if ($y2 > 1900 && $m2 >= 1 && $m2 <= 12 && $d2 >= 1 && $d2 <= 31);
  }

  return [$start,$end];
}

# convert time_t type epoch timestamp to more readable ...
sub utimefmt($$) {
    my ($utime,$fmt) = @_;
    my %utime_df=('epoch' => sub { shift @_ },
		  'us-std'=> sub { scalar localtime(shift @_) },
		  'excel' => sub {
		      strftime("%m/%d/%Y %H:%M",localtime(shift @_))
		      },
		  'iso8601:2004' => sub {
		      strftime("%FT%T%z",localtime(shift @_))
		      },
		  'rfc822date'=> sub {
		      strftime("%a, %d %b %Y %H:%M:%S %z",localtime(shift @_))
		      }
		  );

    return (defined($utime_df{$fmt}) ? $utime_df{$fmt}($utime) : $utime);
}

sub is_iaid($) {
    my ($iaid) = @_;
    $iaid =~ s/[^0-9A-F]//g;

    if($iaid !~ /^\d+$/) {
        $iaid = hex($iaid) if ($iaid !~ /^\d+$/ and $iaid ne "");
    }

    return ((($iaid > 0) and ($iaid < (2**32))) ? $iaid : 0);
}

sub trim($) {

    my ($s) = @_;
    $s =~ s/^\s+//g;
    $s =~ s/\s+$//g;

    return $s;
}


#
# TSIG shared secret encryption helpers.
#
# Sauron stores TSIG shared secrets in the database encrypted with the
# Sauron master key using RC5.  The original code only handled a single
# 8-byte (64-bit) block, which is enough for legacy HMAC-MD5 but not for
# the modern HMAC-SHA* algorithms whose secrets are 20-64 bytes long.
#
# These helpers process the secret in 8-byte ECB blocks so secrets of any
# length are supported.  For an 8-byte secret the output is byte-for-byte
# identical to the old single-block code, so existing keys keep working.
# The padding added to fill the last block is plain zero bytes; the real
# secret length is tracked separately (the keysize column) and used to
# trim the padding on decryption, so no ambiguous padding scheme is needed.
#

# tsig_secret_encrypt($masterkey, $secret)
#   $masterkey - raw (binary) Sauron master key
#   $secret    - raw (decoded) secret bytes
# returns the raw (binary) ciphertext.
sub tsig_secret_encrypt($$) {
  my($masterkey,$secret) = @_;
  my $cipher = Crypt::Cipher::RC5->new($masterkey,16);
  # zero-pad to a full block boundary
  $secret .= "\0" x ((8 - length($secret) % 8) % 8);
  my $out = '';
  for (my $i=0; $i < length($secret); $i += 8) {
    $out .= $cipher->encrypt(substr($secret,$i,8));
  }
  return $out;
}

# tsig_secret_decrypt($masterkey, $crypted, $len)
#   $masterkey - raw (binary) Sauron master key
#   $crypted   - raw (binary) ciphertext
#   $len       - real secret length in bytes (0 = keep full padded block(s))
# returns the raw (binary) secret bytes.
sub tsig_secret_decrypt($$$) {
  my($masterkey,$crypted,$len) = @_;
  my $cipher = Crypt::Cipher::RC5->new($masterkey,16);
  my $out = '';
  for (my $i=0; $i < length($crypted); $i += 8) {
    $out .= $cipher->decrypt(substr($crypted,$i,8));
  }
  $out = substr($out,0,$len) if ($len > 0);
  return $out;
}



# random_hex($bytes)
#
# Returns $bytes random bytes from /dev/urandom as a lowercase hex string
# (2*$bytes characters), or undef if /dev/urandom cannot be read.
sub random_hex($) {
  my($bytes) = @_;
  my($fh,$buf);

  return undef unless ($bytes && $bytes > 0);
  return undef unless (open($fh,'<:raw','/dev/urandom'));
  my $n = read($fh,$buf,$bytes);
  close($fh);
  return undef unless (defined $n && $n == $bytes);
  return unpack('H*',$buf);
}

1;
# eof
