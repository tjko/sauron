# Sauron::CGIutil.pm  --  generic CGI stuff
#
# Copyright (c) Michal Kostenec <kostenec@civ.zcu.cz> 2013-2014.
# Copyright (c) Timo Kokkonen <tjko@iki.fi>  2001-2003,2005.
# $Id:$
#
package Sauron::CGIutil;
require Exporter;
use CGI qw/:standard/;
use Time::Local;
use Sauron::DB;
use Sauron::Util;
use Sauron::BackEnd;
use Sauron::DhcpDefs;
use Net::IP qw(:PROC);
use HTML::Entities;
use Encode qw(decode encode FB_CROAK);
# use Data::Dumper;

use strict;
use vars qw($VERSION @ISA @EXPORT);

$VERSION = '$Id:$ ';

@ISA = qw(Exporter); # Inherit from Exporter
@EXPORT = qw(
	     decode_cgi_params

	     cgi_util_set_zone
	     cgi_util_set_server
	     valid_safe_string

	     form_check_field
	     dhcp_field
	     form_get_defaults
	     form_check_form
	     form_magic

	     display_form
	     display_dialog
	     display_list

	     alert1
	     alert2
	     warning1
	     success1
	     html_error
	     html_error2
	    );


# Normalize all incoming CGI parameters to proper Perl wide-character strings,
# exactly once, at the request boundary.
#
# In this CGI.pm + module stack, request parameters arrive as the raw UTF-8
# octets reinterpreted as individual Latin-1 codepoints -- e.g. "ž" (U+017E,
# octets C5 BE) comes in as the two codepoints U+00C5 U+00BE ("Å¾") -- and the
# UTF8 flag may even be set on that mis-decoded string. Neither -utf8 /
# $CGI::PARAM_UTF8 nor a flag check fixes this; the old fix_param_utf8()
# heuristic was silently repairing it, but only inside form_check_form(), so
# any path that bypassed it (form-reloading "Add" buttons, sticky re-render)
# still corrupted the text and every round trip added another layer.
#
# We repair it centrally here so every downstream consumer -- sticky form
# re-render via param(), form_check_form(), and DB writes via db_encode_str() --
# sees consistent wide-char text, which is then encoded exactly once by the
# output binmode and by DBD::Pg on the DB write.
#
# Repair = map the codepoints back to octets (encode as ISO-8859-1) and decode
# them as UTF-8. FB_CROAK makes this self-guarding: it leaves untouched any
# value that is already proper wide text (a codepoint > 255 cannot be an
# ISO-8859-1 octet) or that is not valid UTF-8 when reinterpreted. Only relevant
# for UTF-8 deployments; legacy byte-oriented charsets are left alone.
#
# This is the single authority for input decoding. CGI.pm's own -utf8 /
# $CGI::PARAM_UTF8 mechanism is intentionally not relied upon anywhere (it is not
# imported), so the repair must be -- and is -- agnostic to whether a value
# arrives flagged or not.
sub decode_cgi_params(;$) {
  my ($charset) = @_;
  $charset = 'UTF-8' unless (defined $charset && $charset ne '');
  return unless ($charset =~ /utf-?8/i);

  my $have_multi = CGI->can('multi_param');
  foreach my $name (param()) {     # no-arg param() lists names (no warning)
    # multi_param() is the sanctioned way to read all values of a parameter
    # without triggering CGI.pm's list-context security warning.
    my @vals = $have_multi ? multi_param($name) : param($name);
    my $changed = 0;
    foreach my $v (@vals) {
      next unless (defined $v && $v ne '');
      # local $@ so the repair's control-flow eval never clobbers the caller's $@
      my $fixed = do {
        local $@;
        eval { decode('UTF-8', encode('ISO-8859-1', $v, FB_CROAK), FB_CROAK) };
      };
      if (defined $fixed && $fixed ne $v) { $v = $fixed; $changed = 1; }
    }
    param($name, @vals) if $changed;
  }
}

my($CGI_UTIL_zoneid,$CGI_UTIL_zone);
my($CGI_UTIL_serverid,$CGI_UTIL_server);

my %aml_type_hash = (0=>'CIDR',1=>'ACL',2=>'Key');
our $inetFamily4 = 0;
our $inetFamily6 = 0;
our $inetNet = undef;
our $formduid = undef;
our $zonename;

# Group names of a user for is_hidden_form_field(), keyed by uid. The CGI
# serves one request per process, so this caches the lookup for one page.
our %hidden_form_groups;
my $hidden_form_config_warned = 0;

# Returns arrayref of the user's group names. On a DB error (or a missing
# uid) logs it and returns no groups: fields are shown, the form still works.
sub hidden_form_user_groups($) {
  my ($uid) = @_;
  my @q;

  unless (defined $uid && $uid =~ /^\d+$/) {
    Sauron::Util::write2log("is_hidden_form_field: no valid uid in session, " .
			    "form fields are not hidden")
      unless (exists $hidden_form_groups{''});
    return $hidden_form_groups{''} = [];
  }
  return $hidden_form_groups{$uid} if (exists $hidden_form_groups{$uid});

  if (db_query("SELECT g.name FROM user_groups g, user_rights r " .
	       "WHERE g.id=r.rref AND r.rtype=0 AND r.type=2 AND r.ref=? " .
	       "ORDER BY g.id;", \@q, $uid) < 0) {
    Sauron::Util::write2log("is_hidden_form_field: cannot read groups of uid " .
			    "$uid, form fields are not hidden: " .
			    db_lasterrormsg());
    @q = ();
  }
  # errors are cached too: log once per page, not once per form field
  return $hidden_form_groups{$uid} = [ map { $$_[0] } @q ];
}

sub is_hidden_form_field($) {
  my $rec = shift @_;
  my $tag = $rec->{tag};
  return 0 if (!defined $tag || $tag eq ''); # field without tag
  return 0 if (($main::state{superuser} // '') eq 'yes');  # superuser is always permitted
  return 0 if (exists $rec->{empty} && $rec->{empty} == 0); # do not hide mandatory items
  if (exists $rec->{hide} && defined $rec->{hide}) {
    return $rec->{hide};
  }
  my $hide = $main::SAURON_HIDE_FORM_FIELDS;
  # nothing configured to hide: skip the group lookup
  return 0 unless (defined $hide);
  unless (ref($hide) eq 'HASH') {
    Sauron::Util::write2log("is_hidden_form_field: \$SAURON_HIDE_FORM_FIELDS " .
			    "is not a hash reference, ignored")
      unless ($hidden_form_config_warned++);
    return 0;
  }
  return 0 unless (%{$hide});
  my $module=(split /::/, (caller(1))[0])[-1];

  # user is not listed in any group (or the lookup failed)
  my $groups = hidden_form_user_groups($main::state{uid});
  return 0 unless (@{$groups});

  foreach my $group (@{$groups}) {
    # read the list of tags for each group, if this tag is missing, set false

    # which regexps match the group
    foreach my $matching_group (grep { $group =~ /^$_$/ } keys %{$hide}) {
      if (exists $hide->{$matching_group}->{$module}) {

        # Check if $tag is in the list of hidden tags and return 1 for hidden field
        return 1
          if (grep { $_ eq $tag } @{$hide->{$matching_group}->{$module}});
      }
    }
  }
  # return false (this tag is not hidden)
  return 0;
}

sub cgi_util_set_zone($$) {
  my ($id,$name) = @_;
  $CGI_UTIL_zoneid = $id;
  $CGI_UTIL_zone = $name;
}

sub cgi_util_set_server($$) {
  my ($id,$name) = @_;
  $CGI_UTIL_serverid = $id;
  $CGI_UTIL_server = $name;
}


sub valid_safe_string($$) {
    my($str,$maxlen) = @_;
    my($i,$c);

    return 0 if (($maxlen > 0) && (length($str) > $maxlen));

    for $i (1..length($str)) {
        $c = ord(substr($str,$i-1,1));
        return 0 if ($c < 32);
        return 0 if ($c >= 254);
    }

    return 1;
}

sub chr_check_field($$$) {
  my($field,$val,$groups) = @_;
  my($i,$g,$rec,@grp);

  return '' unless ($val);
  @grp = split(',',$$groups);
  return '' unless (defined($main::SAURON_CHR));
  if ($main::SAURON_CHR->{$CGI_UTIL_server}) {
    $rec = $main::SAURON_CHR->{$CGI_UTIL_server}->{$field};
    return '' unless ($rec);
    for $i (0..$#{$rec}) {
      foreach $g (@grp) {
	if ($g =~ /$$rec[$i][0]/) {
	  return ($$rec[$i][2] ? $$rec[$i][2] :
		  "Invalid value for this field ($$rec[$i][1])")
	    unless ($val =~ /$$rec[$i][1]/);
	}
      }
    }
  }
  return '';
}

# Length of host name as a FQDN must not exceed <limit> characters.
# Returns error message or empty string.
sub domainname_max_length($) { # TVu 2020-06-01
    my ($host) = @_;
    my $limit = 253;

    return 0 if (!$zonename);
    unless ($host =~ /\.$/) { $host .= ".$zonename"; }
    my $len = length($host);
    return $len <= $limit ? 0 : 'Domain name is too long by ' .
	($len - $limit) . ' character' . ($len - $limit > 1 ? 's' : '');
}

#####################################################################
# form_check_field($field,$value,$n)
#
# checks if given field (in a form) contains valid data
#
sub form_check_field($$$) {
  my($field,$value,$n) = @_;
  my($type,$empty,$t,$tmp1,$tmp2,$linelen);


  if ($n > 0) {
    $empty=${$field->{empty}}[$n-1];
    $type=${$field->{type}}[$n-1];
    $linelen=${$field->{linelen}}[$n-1];
  }
  else {
    $empty=$field->{empty};
    $type=$field->{type};
    $linelen=$field->{linelen};
  }

  if ($type ne 'duid') {
      unless ($empty == 1) {
        return 'Empty field not allowed!' if ($value =~ /^\s*$/);
      } else {
        return '' if ($value =~ /^\s*$/);
      }
  }

  if ($type eq 'fqdn' || $type eq 'domain') {
# Conditionally allow %{id} in domain name; this will be replaced later.
# Length of id can't be known - assume up to millions of hosts. TVu 2020-06-01
    my $tvalue = $value;
    if ($field->{defhost}) { $tvalue =~ s/%\{id\}/1234567/; }
# Check that domain name or fqdn is not too long. TVu 2020-06-01
    $tmp1 = domainname_max_length($tvalue);
    return $tmp1 if ($tmp1);
    if ($type eq 'domain') {
	return 'Valid domain name required!' unless (valid_domainname($tvalue));
    } else {
	return 'FQDN required!'
	    unless (valid_domainname($value) && $value=~/\.$/ ||
		    $field->{'dot'} && $value eq '.'); # Allow a single dot to superuser. TVu 2020-08-11
    }
  } elsif ($type eq 'zonename') {
    return 'valid zone name required!'
      unless (valid_domainname_check($value,1));
  } elsif ($type eq 'caa_flags') {
    return 'valid CAA flags required!'
      unless ($value =~ /^\d+$/ && $value >= 0 && $value <= 255);
  } elsif ($type eq 'caa_tag') {
    return 'valid CAA tag required!'
      unless ($value =~ /^[A-Za-z0-9]+$/);
  } elsif ($type eq 'srvname') {
    return 'valid SRV name required!'
      unless (valid_domainname_check($value,2));
  } elsif ($type eq 'path') {
    return 'valid pathname required!'
      unless ($value =~ /^(|\S+\/)$/);
  } elsif ($type eq 'filepath') {
    # File path (no trailing slash required); restricted to safe characters
    # so values cannot break out of the quoted "..." context in named.conf.
    return 'valid file path required (allowed: letters, digits, . _ - /)!'
      unless ($value =~ m{^[\w.\-/]*$});
  } elsif ($type eq 'tlsref') {
    # Reference to a TLS profile name (or built-in 'ephemeral'/'none');
    # emitted into named.conf, so restricted like the profile name itself.
    return 'valid TLS profile name required (or ephemeral/none)!'
      unless ($value =~ /^[a-zA-Z0-9_\-\.]+$/);
  } elsif ($type eq 'tlsprotocols') {
    return 'valid TLS protocols required (TLSv1.2 and/or TLSv1.3)!'
      unless (valid_tls_protocols($value));
  } elsif ($type eq 'tlsciphers') {
    return 'invalid OpenSSL cipher list (no matching TLSv1.2 cipher), ' .
           'check with: openssl ciphers -v \'<list>\''
      unless (valid_tls_ciphers($value));
  } elsif ($type eq 'urlpath') {
    return 'valid URL path required (e.g. /dns-query)!'
      unless ($value =~ m{^/[\w./\-]*$});
  } elsif ($type eq 'tlshostname') {
    return 'fully qualified host name required (e.g. ns1.example.com, ' .
           'without trailing dot)!'
      unless (valid_tls_hostname($value));
  } elsif ($type =~ /ip[46]?/) {
    my $ipversion = ip_get_version($value);
     return 'IPv4 address required!' if $type eq 'ip4' and $ipversion == 6;
     return 'IPv6 address required!' if $type eq 'ip6' and $ipversion == 4;

      if ($inetNet eq 'MANUAL' || !$inetNet ) {
        $inetFamily4 |= ($ipversion == 4 ? 1 : 0);
        $inetFamily6 |= ($ipversion == 6 ? 1 : 0);
      }

    return 'valid IP address required!' unless is_cidr($value);
  } elsif ($type eq 'cidr') {
    return 'valid CIDR (IP) required!' unless (is_cidr($value));
  } elsif ($type eq 'text') {
    return '';
  } elsif ($type eq 'email') {
    return 'valid email address required!'
      unless (($tmp1,$tmp2)=($value =~ /^(\S+)\@(\S+)$/));
    return 'invalid domain part in email address!'
      unless (valid_domainname($tmp2));
    return 'invalid email address!'
      unless ($tmp1 =~ /^[A-Za-z0-9_\.\+\-]+$/);
  } elsif ($type eq 'passwd') {
    return '';
  } elsif ($type eq 'enum') {
    return '';
  } elsif ($type eq 'mx') {
# Check that domain name is not too long. TVu 2020-06-01
    $tmp1 = domainname_max_length($value);
    return $tmp1 if ($tmp1);
    return 'valid domain or "$DOMAIN" required!'
      unless(($value eq '$DOMAIN') || valid_domainname($value));
  } elsif ($type eq 'int' || $type eq 'priority') {
    return 'integer required!' unless ($value =~ /^(-?\d+)$/);
    $t=$1;
    if ($type eq 'priority') {
      return 'priority (0..n) required!' unless ($t >= 0);
    }
    if (defined $field->{'limits'} && # TVu 2021-02-11
	($value < ${$field->{'limits'}}[0] || $value > ${$field->{'limits'}}[1])) {
	return 'Value outside limits ' .
	    "(${$field->{'limits'}}[0] .. ${$field->{'limits'}}[1])";
    }
  } elsif ($type eq 'port') {
    return 'port number required!' unless ($value > 0 && $value <= 65535);
  } elsif ($type eq 'bool') {
    return 'boolean value required!' unless ($value =~ /^(t|f)$/);
  } elsif ($type eq 'mac') {
    return 'MAC address required!' if ($value !~ /^([0-9A-Fa-f]{12})$/ and $inetFamily4);
  } elsif ($type eq 'duid') {
    $formduid = $value if $value !~ /^\s*$/;
    return 'Empty field not allowed (if IPv6 address is entered)!'
	if $value =~ /^\s*$/ and !$empty and ((!$inetFamily4 and !$inetFamily6) || $inetFamily6);
    return 'Empty DUID required! (IPv6 address not set)' if $value !~ /^\s*$/ and $inetFamily4 and !$inetFamily6;
    # also when DUID is optional: a value that is given must be valid
    return 'Valid DUID required!'
      if ($value !~ /^\s*$/ and $value !~ /^([0-9A-Fa-f]{24,40})$/ and $inetFamily6);
  } elsif ($type eq 'iaid') {
    return 'Empty IAID required! (IPv6 address not set)' if $value !~ /^\s*$/ and !$inetFamily6;
    return 'IAID can\'t be used without DUID' if $value !~ /^\s*$/ and $inetFamily6 and !$formduid;
    return 'Valid IAID required!' if !(($value > 0) and ($value < (2**32))) and $inetFamily6;
  } elsif ($type eq 'printer_class') {
    return 'Valid printer class name required!'
      unless ($value =~ /^\@[a-zA-Z]+$/);
  } elsif ($type eq 'hinfo') {
    return 'Valid HINFO required!'
      unless ($value =~ /^([A-Z0-9-\+\/]+)$/);
  } elsif ($type eq 'textarea') {
    return '';

  } elsif ($type eq 'area') { # Textarea (check length of each line) 2020-07-30 TVu
# Some sources say that line breaks in textarea depend on the client.
      $value =~ s/\r(?=\n)//gms; # cr/nl => nl (for Windows client)
      $value =~ s/\r/\n/gms; # cr => nl (for Mac client)
      my @cust = split("\n", $value);
      my $tx = '';
      for my $ind1 (0..$#cust) {
	  $tx .= length($cust[$ind1]) . " characters on line " . ($ind1 + 1) . ': "' .
	      substr($cust[$ind1], 0, 30) . " ...\" &mdash; limit is $linelen<br>"
	      if (length($cust[$ind1]) > $linelen);
      }
      return $tx;

  } elsif ($type eq 'cust_entr') { # Textarea (check length) 12 Apr 2017 TVu
      my @cust = @{$value};
      my $tx = '';
      for my $ind1 (0..$#cust) {
	  $tx .= "<br>More than $field->{linelen} characters on line " . ($ind1 + 1)
	      if (length($cust[$ind1]) > $field->{linelen});
      }
      return $tx;
  } elsif ($type eq 'texthandle') {
    return 'Valid handle string required!'
      unless ($value =~ /^[a-zA-Z0-9_\-\.]+$/);
    return '';
  } elsif ($type eq 'expiration') {
    return 'Invalid expiration date specification'
      unless ($value =~ /^(\d{1,2}[\-\.\/]\d{1,2}[\-\.\/]\d{4}|\+\d+[dmy])$/);
    # a date that does not exist (31-02-2027) would make timelocal() die
    # in form_check_form() (a date past the INT4 column is cut there)
    if ($value =~ /^(\d{1,2})[\-\.\/](\d{1,2})[\-\.\/](\d{4})$/) {
      my $t = eval { timelocal(0,0,0,$1,$2-1,$3-1900) };
      return 'Invalid expiration date' unless (defined $t && $t > 0);
    }
    return '';
  } elsif ($type eq 'daterange') {
    return 'Invalid date range specification'
      unless ($value =~ /^\s*(\d{8})?-(\d{8})?\s*$/);
    return 'Invalid (empty) date range' unless ($value =~ /\d+/);
    return '';
  } elsif ($type eq 'base64') {
    return 'Valid base64 required!'
      unless valid_base64($value);
    return '';
  } elsif ($type eq 'hex') {
    return 'Valid hexadecimal value required!'
      unless valid_hex($value);
    return '';
  } else {
    return "unknown typecheck for form_check_field: $type !";
  }

  return '';
}


####################################################################
# form_get_defaults($form)
#
# initializes unset form properties to default valuse
#
sub form_get_defaults($) {
  my($form) = @_;

  return unless ($form);
  # Per-instance background tinting (e.g. host-type colour coding in
  # Sauron::CGI::Hosts) goes through $form->{cssclass} now; the bgcolor
  # keys are kept defined-but-empty so existing callers do not warn.
  $form->{tbl_bgcolor} = '' unless (defined $form->{tbl_bgcolor});
  $form->{bgcolor}     = '' unless (defined $form->{bgcolor});
  $form->{heading_bg}  = '' unless (defined $form->{heading_bg});
  $form->{ro_color}    = '' unless (defined $form->{ro_color});
  $form->{border}      = 0  unless ($form->{border});
  $form->{width}       = '' unless (defined $form->{width});
  $form->{nwidth}      = '' unless (defined $form->{nwidth});
  $form->{cssclass}    = 's-form' unless (defined $form->{cssclass});
}

#####################################################################
# remove_whitespace($val, $whitesp)
#
# Strips/normalizes whitespace per flag string. See form_check_form() 
# comments for flag descriptions (W, A, L, E, C, T, N, P).
#
sub remove_whitespace($$) {
    my ($val, $whitesp) = @_;

# Return original value if whitespace removal is not enabled.
    if (!$main::SAURON_REMOVE_WHITESPACE) { return $val; }

# Multi-line strings are processed one line at a time.
# Seems that some things just don't work otherwise.
    if ($val =~ /\n/) {
	my @arr = split(/\n/, $val);
	for my $ind1 (0..$#arr) {
	    $arr[$ind1] = remove_whitespace($arr[$ind1], $whitesp);
	}
	return join("\n", @arr);
    }

    if (!$whitesp) {
	$val =~ s/\s+//g; # Remove all whitespace.
    } else {
	if ($whitesp !~ /W/) {
	    $val =~ s/\s/ /g; # Turn all non-space whitespace into spaces.
	}
	if ($whitesp !~ /A/) {
	    if ($whitesp =~ /[LP]/) {
		$val =~ s/^\s+//g; # Remove leading whitespace.
	    }
	    if ($whitesp =~ /E/) {
# **		$val =~ s/(\S)\s+(\S)/$1$2/g; # Remove embedded whitespace.
		$val =~ s/(\S)\s+(?=\S)/$1/g; # Remove embedded whitespace.
	    }
	    if ($whitesp =~ /[CNP]/) {
# **		$val =~ s/(\S)\s+(\S)/$1 $2/g; # Compress embedded whitespace.
		$val =~ s/(\S)\s+(?=\S)/$1 /g; # Compress embedded whitespace.
	    }
	    if ($whitesp =~ /[TNP]/) {
		$val =~ s/\s+$//g; # Remove trailing whitespace.
	    }
	}
    }
    return $val;
}

#####################################################################
# form_check_form($prefix,$data,$form)
#
# checks if form contains valid data and updates 'data' hash
#
sub form_check_form($$$) {
  my($prefix,$data,$form) = @_;
  my($formdata,$i,$j,$k,$type,$p,$p2,$tag,$list,$id,$ind,$f,$new,$tmp,$val,$e);
  my($rec);

# If nothing else has been defined (attribute 'whitesp'), all whitespace except newlines
# is removed. Other options: If attribute 'whitesp' (a string) contains (case sensitive,
# processed in this order, any combination is allowed but not all of them make sense):
# W: Non-space Whitespace charaters are not converted to spaces
# A: All whitespace is retained (skips the rest; does not imply W)
# L: Leading whitespace is removed
# E: Embedded whitespace is removed
# C: Embedded whitespace is Compressed into a single space
# T: Trailing whitespace is removed
# N: Normalization, same as CT
# P: Pack, same as LCT (this is by far the most common option)
# Example: CT changes all non-space whitespace into spaces (since there was no W),
# compresses embedded consequtive spaces into a single space and removes trailing
# spaces, but keeps leading spaces like this: "  foo\t  bar  " => "  foo bar"
# Example: AW = make no changes (same as W alone but marginally faster)

  $formdata=$form->{data};
  $zonename = $form->{'zonename'} || ''; # TVu 2020-06-01

# This is needed to allow wildcards when adding a CNAME alias. If %new_alias_form
# and field type is CNAME alias, make the same setting as if the data had come
# from the database (as it appears when editing a CNAME alias). TVu 2020-06-11
  if ($form->{'new_alias'} and		# %new_alias_form
      param($prefix . '_type') == 4) {	# CNAME alias.
      $data->{'cname_alias'} = 1;
  }

# Make note if this is a Static alias. 2020-12-17 TVu
    my @names = multi_param(); # Names of parameters.
    foreach my $var (@names) {
	if ($var eq $prefix . '_static_alias') {
	    $data->{'static_alias'} = 1;
	    last;
	}
    }

  for $i (0..$#{$formdata}) {

    $rec=$$formdata[$i];
    $type=$rec->{ftype};
    $tag=$rec->{tag};
    $p=$prefix."_".$tag;

    if ($rec->{restricted}) {
	next unless ($rec->{restricted} eq $form->{mode});
    }
    if ($rec->{iff}) {
      $val=param($prefix."_".${$rec->{iff}}[0]);
      $e=${$rec->{iff}}[1];
      next unless ($val =~ /^($e)$/);
    }
    if ($rec->{iff2}) {
      $val=param($prefix."_".${$rec->{iff2}}[0]);
      $e=${$rec->{iff2}}[1];
      next unless ($val =~ /^($e)$/);
    }

    $val=param($p);
    $val="\L$val" if ($rec->{conv} eq 'L');
    $val="\U$val" if ($rec->{conv} eq 'U');

# Remove unnecessary whitespace from individual input fields.
    if (!($type == 2 || $type==5 || $type==11 || $type==12 || $type == 13 ||
          $type == 14 || $type == 15 || ($type==8 && $rec->{arec}))) {
	$val = remove_whitespace($val, $rec->{whitesp});
	param($p, $val);
    }

    #print "<br>check $p,$type";

# Remove HTML entities, disable Stored XSS attack
    if ($rec->{type} eq 'text' or $rec->{type} eq 'textarea') {
      if (exists $rec->{htmlenc}) {
        # is non-empty?
        if ( length $rec->{htmlenc} ) {
          $val = encode_entities($val, $rec->{htmlenc});
        }
      }
      else {
        $val = encode_entities($val, '<>');
      }
    }

#   if ($type == 1) {
    if ($type == 1 || $tag eq 'cname_txt' && $data->{'static_alias'}) { # 2020-12-17 TVu

      if ($rec->{type} eq 'mac' or $rec->{type} eq 'duid' or $rec->{type} eq "iaid") {
	$val="\U$val";
	$val =~ s/[\s:\-\.]//g;

    #IAID in HEX will be converted to DEC
	$val = hex($val) if $rec->{type} eq "iaid" and ($val !~ /^\d+$/ and $val ne "");
      } elsif ($rec->{type} eq 'textarea') {
	#$val =~ s/\r//g;
	#$val =~ s/\n/\\n/g;
	#print "textarea:<BR><PRE>",$val,"</PRE><BR>END.";
      }
      if ($form->{defhost} && $rec->{type} eq 'domain') {
	  $rec->{defhost} = 1;
      }

# Allow *. at the beginning of domain name when adding or editing Static or CNAME alias.
# Remove *. for the duration of the format check. TVu 2020-06-11 2020-07-16
      my $wild = 0;
      if ($rec->{'tag'} eq 'domain' and $rec->{'type'} eq 'domain' and
	  ($data->{'cname_alias'} or $data->{'static_alias'}) and
	  $val =~ /^\*\./) {
	  $val =~ s/^\*\.//;
	  $wild = 1;
      }

      #print "<br>check $p ",param($p);
      return 1 if (form_check_field($rec,$val,0) ne '');

      $val = '*.' . $val if ($wild); # Restore value. TVu 2020-06-11

      if ($rec->{chr} == 1) {
       return 1 if (chr_check_field($rec->{tag},$val,$form->{chr_group})
                    ne '');
      }
#     print p,"$p changed! '",$data->{$tag},"' '",param($p),"'\n" if ($data->{$tag} ne param($p));
      if ($rec->{type} eq 'expiration') {
        if ($val =~ /^\+(\d+)d/) {
	  $val=time()+int($1 * 86400);
	} elsif ($val =~ /^\+(\d+)m/) {
	  $val=time()+int($1 * 86400*30);
	} elsif ($val =~ /^\+(\d+)y/) {
	  $val=time()+int($1 * 86400*365);
	} elsif ($val =~ /^(\d{1,2})[\-\.\/](\d{1,2})[\-\.\/](\d{4})/) {
	  $val=timelocal(0,0,0,$1,$2-1,$3-1900);
	} else {
	  $val=0;
	}
	# expiration columns are INT4: a later date is cut to January 2038
	# (an expiration limit of the user, elimit, may still lower it)
	$val=2147483647 if ($val > 2147483647);
      }
      $data->{$tag}=$val;
    }
    elsif ($type == 101) {
      $tmp=param($p);
      $tmp=param($p."_l") if ($tmp eq '');
      return 101 if (form_check_field($rec,$tmp,0) ne '');
      $data->{$tag}=$tmp;
    }
    elsif  ($type == 2 || $type==5 || $type==11 || $type==12
	    || ($type==8 && $rec->{arec})) {
      $f=$rec->{fields};
      $f=1 if ($type==8 || $type==11);
      $f=3 if ($type==5);
      $f=6 if ($type==12);
      $rec->{type}=['ip','text','text'] if ($type==5);
      $rec->{type}=['int','cidr','int','int','int','text'] if ($type==12);
      $rec->{empty}=[0,1,1] if ($type==5);
      $rec->{empty}=[0,1,0,0,0,1] if ($type==12);
      # an address typed into the empty row of an IP list is added as if
      # 'Add' had been pressed (it was dropped silently)
      if ($type==5 && !$rec->{restricted_mode}) {
	my $c=param($p."_count");
	$c=0 unless ($c > 0);
	my $n=$p."_".($c+1);
	if (param($n."_1") =~ /\S/ && !param($n."_id")) {
	  param($p."_count",$c+1);
	  param($n."_2",'on') unless (defined param($n."_2"));
	  param($n."_3",'on') unless (defined param($n."_3"));
	}
      }
      $a=param($p."_count");
      $a=0 unless ($a > 0);
      for $j (1..$a) {
	next if ($type==8 || $type==11); # AREC aliases and subgroups need no format check or whitespace removal.
	next if (param($p."_".$j."_del") eq 'on'); # skip if 'delete' checked
	for $k (1..$f) {
# Remove unnecessary whitespace from indexed input fields.
# **	  if ($rec->{rows}
	  param($p."_".$j."_".$k,
	        remove_whitespace(param($p."_".$j."_".$k),
				  $rec->{'whitesp'}[$k-1] || ''));
          $tmp=param($p."_".$j."_".$k);
          if ($rec->{type}[$k-1] eq 'enum') {
            $tmp=param($p."_".$j."_".$k."_enum") if ($tmp eq '');
          }
	  return 2
	    if (form_check_field($rec,$tmp,$k) ne '');
	}
	# whole row check (fields depending on each other), for new or
	# changed rows only: a stored row that fails it does not block saving
	if ($rec->{rowcheck}) {
	  my $v = form_row_values($rec,$p."_".$j);
	  my $id = param($p."_".$j."_id");
	  my ($old) = grep { defined $id && $id ne '' && $_->[0] eq $id }
	    @{$data->{$tag}}[1..$#{$data->{$tag}}];
	  my $changed = !$old ||
	    grep { (defined $old->[$_+1] ? $old->[$_+1] : '') ne $v->[$_] } 0..$#$v;
	  return 2 if ($changed && (form_row_check($rec,$v,$data))[0] ne '');
	}
      }

      # if we get this far, check what records we need to add/update/delete
      $list=$data->{$tag};
      for $j (1..$a) {
	$p2=$p."_".$j;
	$id=param($p2."_id");
	if ($id) {
	  $ind=-1;
	  for $k (0..$#{$list}) {
	    if ($$list[$k][0] eq $id) { $ind=$k; last; }
	  }
	} else { $ind=-1; }
	#print p,"foo $p2 id=$id ind=$ind";

	if (param($p2."_del") eq 'on') {
	  if ($ind >= 0) {
	    $$list[$ind][$f+1]=-1;
	    #print p,"$p2 delete record";
	  }
	} else {
	  unless ($ind > 0) {
	    #print p,"$p2 add new record";
	    $new=[];
	    $$new[$f+1]=2;
	    for $k (1..$f) {
	      $tmp=param($p2."_".$k);
              if ($rec->{type}[$k-1] eq 'enum') {
                $tmp=param($p2."_".$k."_enum") if ($tmp eq '');
              }
	      $tmp=($tmp eq 'on' ? 't':'f') if ($type==5 && $k>1);
	      $$new[$k]=$tmp;
	    }
	    push @{$list}, $new;
	  } else {
	    for $k (1..$f) {
	      $tmp=param($p2."_".$k);
	      if ($rec->{type}[$k-1] eq 'enum') {
		$tmp=param($p2."_".$k."_enum") if ($tmp eq '');
	      }
	      if ($tmp ne $$list[$ind][$k]) {
		$$list[$ind][$f+1]=1;
		$tmp=($tmp eq 'on' ? 't':'f') if ($type==5 && $k>1);
		$$list[$ind][$k]=$tmp;
		#print p,"$p2 modified record (field $k)";
	      }
	    }
	  }
	}
      }
    }
    elsif ($type == 3) {
      next if ($rec->{type} eq 'list');
      return 3 unless (${$rec->{enum}}{scalar(param($p))});
      $data->{$tag}=param($p);
      if ($rec->{tag} eq 'net') {
        $inetNet = param($p);
        if ($inetNet ne 'MANUAL') {
            $inetNet =~ s/\/(\d+){1,3}//g;
            $inetFamily4 = (ip_get_version($inetNet) == 4 ? 1 : 0);
            $inetFamily6 = (ip_get_version($inetNet) == 6 ? 1 : 0);
        }
      }
    }
    elsif ($type == 6 || $type == 7 || $type == 10) {
      my $val = param($p);
      # Allow empty value if field has empty=>1
      if ($val eq '' && $rec->{empty}) {
        $data->{$tag} = -1;  # Set to -1 for empty optional groups
      } elsif ($val =~ /^-?\d+$/) {
        $data->{$tag}=param($p);
      } else {
        return 6;
      }
    }
    elsif ($type == 13) { # Textarea (check input) 12 Apr 2017 TVu
# Some sources say that line breaks in textarea depend on the client.
	$val =~ s/\r(?=\n)//gms; # cr/nl => nl (for Windows client)
	$val =~ s/\r/\n/gms; # cr => nl (for Mac client)
	my @val_arr = split(/\n/, $val);
	my @val_arr2;
	for my $ind1 (0..$#val_arr) {
# Remove unnecessary whitespace from each line of textarea.
	    $val_arr[$ind1] = remove_whitespace($val_arr[$ind1], $rec->{whitesp});
	    @{$val_arr2[$ind1]} = (0, $val_arr[$ind1]);
	}
	@val_arr = split(/\n/, join("\n", @val_arr));
	unshift(@val_arr2, "-\n-");
	$data->{$tag} = \@val_arr2;
	$data->{$tag . '_id'} = param($p . '_id');
	param($p, join("\n", @val_arr));
	param($p . '_id', param($p . '_id'));
	return 13 if (form_check_field($rec, \@val_arr, 0));
    }
    elsif ($type == 14) { # Checkbox group (check input)
      # Collect selected catalog IDs
      my @selected = ();
      my $count = param($p."_count") || 0;
      for my $j (0..$count-1) {
        my $val = param($p."_".$j);
        if (defined $val && $val) {
          push @selected, $val;
        }
      }
      $data->{$tag} = \@selected;  # Store as array reference
    }
    elsif ($type == 15) { # Catalog group checkboxes (check input)
      # Collect selected groups per catalog zone
      my %member_groups;
      my $cat_count = param($p."_catcount") || 0;
      for my $ci (0..$cat_count-1) {
        my $cat_id = param($p."_cat_".$ci);
        next unless (defined $cat_id && $cat_id > 0);
        my $grp_count = param($p."_cat_".$ci."_grpcount") || 0;
        my @groups;
        for my $gi (0..$grp_count-1) {
          my $gval = param($p."_cat_".$ci."_grp_".$gi);
          push @groups, $gval if (defined $gval && $gval ne '');
        }
        $member_groups{$cat_id} = \@groups if @groups;
      }
      $data->{$tag} = \%member_groups;
    }
    elsif ($type == 16) { # Catalog composition editor (check input)
      # Collect selected source catalog zones and priorities
      my @selected = ();
      my %priorities;
      my $count = param($p."_count") || 0;
      for my $j (0..$count-1) {
        my $val = param($p."_".$j);
        if (defined $val && $val) {
          push @selected, int($val);
          my $prio = param($p."_prio_".$j);
          $prio = 100 unless (defined $prio && $prio > 0);
          $priorities{int($val)} = int($prio);
        }
      }
      $data->{$tag} = \@selected;
      $data->{composition_priorities} = \%priorities;
    }
  }
  return 0;
}

# dhcp_field($tag,$name,$family,%extra) - form field (ftype 2) for a list
# of DHCP entries (dhcp_entries rows [id, dhcp, comment, fmt]); $family 4,
# 6 or 0 (by the record's 'net' address, e.g. a net); %extra adds
# or overrides keys (iff, no_empty, extrainfo, label, ...)
sub dhcp_field($$$;%) {
  my ($tag,$name,$family,%extra) = @_;
  my $label = (delete $extra{label}) || 'DHCP';

  return { ftype => 2, tag => $tag, name => $name, fields => 3,
	   type => ['text','text','enum'], enum => [undef,undef,\%DHCP_FMT_NAMES],
	   enum_only => [0,0,1],
	   len => [50,20,2], maxlen => [1000,80,1], empty => [0,1,0],
	   whitesp => ['LT','P',''], elabels => [$label,'comment','format'],
	   family => $family, rowcheck => \&_dhcp_rowcheck,
	   extrainfo => 'format: ISC + KEA = ISC statement used for both ' .
	     '(where KEA has an equivalent), ISC only = ISC statement, ' .
	     'KEA only = KEA JSON object with one member, e.g. ' .
	     '{"renew-timer": 900}',
	   %extra };
}

sub _dhcp_rowcheck($$;$) {
  my ($rec,$v,$data) = @_;
  my $family = $rec->{family} ||
    ((ref($data) eq 'HASH' && defined $data->{net} && $data->{net} =~ /:/) ? 6 : 4);

  return ('','') if (!defined $v->[0] || $v->[0] eq '');
  return dhcp_entry_check($v->[0],$v->[2],$family);
}

# form_row_values($rec,$prefix) - values of the fields of one ftype 2 row
# from the form parameters ($prefix_1 .. $prefix_N, enum fallbacks)
sub form_row_values($$) {
  my ($rec,$prefix) = @_;
  my @v;

  for my $k (1..$rec->{fields}) {
    my $t = param($prefix."_".$k);
    $t = param($prefix."_".$k."_enum")
      if ($rec->{type}[$k-1] eq 'enum' && (!defined $t || $t eq ''));
    push @v, (defined $t ? $t : '');
  }
  return \@v;
}

# form_row_check($rec,\@values,$data) - ($error,$warning) of an ftype 2
# row from the field's rowcheck callback (empty strings when not set)
sub form_row_check($$;$) {
  my ($rec,$v,$data) = @_;

  return ('','') unless ($rec->{rowcheck});
  my ($e,$w) = $rec->{rowcheck}->($rec,$v,$data);
  return ((defined $e ? $e : ''),(defined $w ? $w : ''));
}

# print the row check result of an ftype 2 row as a table row
sub form_row_check_print($$;$) {
  my ($rec,$v,$data) = @_;
  my ($e,$w) = form_row_check($rec,$v,$data);

  return unless ($e ne '' || $w ne '');
  print '<TR><TD colspan="' . ($rec->{fields} + 1) . '">',
    ($e ne '' ? '<span class="s-form__error">' . encode_entities($e) . '</span>'
	      : '<span class="s-form__hint">' . encode_entities($w) . '</span>'),
    "</TD></TR>\n";
}

sub form_field_enum($$$$) {
  my ($rec, $n, $k, $update) = @_;
  my (@lst, %lsth);
  my $rec_enum = $rec->{enum}[$k-1];
  my $len=${$rec->{len}}[$k-1];
  my $maxlen=${$rec->{maxlen}}[$k-1];
  $maxlen=${$rec->{len}}[$k-1] unless ($maxlen > 0);

  for my $enum_key (sort keys %$rec_enum) {
    push @lst, $enum_key;
    $lsth{$enum_key} =
      ($enum_key eq $rec_enum->{$enum_key})
      ? $enum_key
      : "$enum_key $rec_enum->{$enum_key}";
    #$lsth{$enum_key} = "$enum_key $rec_enum->{$enum_key}";
  }
  if (defined $rec->{addempty}) {
    if ($rec->{addempty}[$k-1] > 0) {
      push @lst, '';
    } elsif  ($rec->{addempty}[$k-1] < 0) {
      unshift @lst, '';
    }
    $lsth{''} = '';
  }
  # fetch values safely in scalar context
  my $cur   = scalar(param($n));
  my $cur_e = scalar(param($n . "_enum"));
  if (defined $lsth{$cur} && ($cur ne '')) {
    param($n . "_enum", $cur);
    param($n,'');
  }
  print "<TD>",
    popup_menu(
      -name=>$n."_enum",
      -values=>\@lst,
      -value=> (defined $cur_e && $cur_e ne '') ? $cur_e : $lst[0],
      -labels=>\%lsth);
  # enum_only: selection from the list only, no free text value
  print " ", textfield(-name=>$n,-size=>$len,-maxlength=>$maxlen,-value=>$cur)
    unless ($rec->{enum_only} && $rec->{enum_only}[$k-1]);
  if ($update > 0) {
    my $tmp=param($n);
    $tmp=param($n."_enum") if ($tmp eq '');
    my $err=form_check_field($rec,$tmp,$k);
    print '<br><span class="s-form__error">'.$err.'</span>' if $err;
  }
  print "</TD>";
}


#####################################################################
# form_magic($prefix,$data,$form)
#
# generates HTML form
#
sub form_magic($$$) {
  my($prefix,$data,$form) = @_;
  my($i,$j,$k,$n,$key,$rec,$a,$formdata,$h_bg,$e_str,$p1,$p2,$val,$e,$enum);
  my($values,$ip,$t,@lst,%lsth,%tmpl_rec,$maxlen,$len,@q,$tmp,$def_info,$id);
  my($invalid_host,$unknown_host,$check_failed,%host,$tmpd,$tmpm,$tmpy,$no_aster);


  form_get_defaults($form);
  $formdata=$form->{data};
  $zonename = $form->{'zonename'} || ''; # TVu 2020-06-01
  $h_bg=$form->{heading_bg};

  # CGI_UTIL_ variables will go away eventually...temporary hack until then
  my $serverid = ($form->{serverid} > 0 ?
		  $form->{serverid} : $CGI_UTIL_serverid);
  my $zoneid = ($form->{zoneid} > 0 ?
		$form->{zoneid} : $CGI_UTIL_zoneid);


    param($prefix . '_cname_alias', 1) if ($data->{'cname_alias'}); # 2020-12-17 TVu
    param($prefix . '_static_alias', 1) if ($data->{'static_alias'}); # 2020-12-17 TVu
    param($prefix . '_cname_txt', $data->{'cname_txt'}) if ($data->{'cname_txt'});

  # initialize fields
  unless (param($prefix . "_re_edit") eq '1' || ! $data) {

    for $i (0..$#{$formdata}) {
      $rec=$$formdata[$i];
      $val=$data->{$rec->{tag}};
      $val="\L$val" if ($rec->{conv} eq 'L');
      $val="\U$val" if ($rec->{conv} eq 'U');
      $val=~ s/\s+$//;
      $p1=$prefix."_".$rec->{tag};
#      if ($val eq '' && $rec->{default}) {
#	$val=$rec->{default};
#      }

      if ($rec->{ftype} == 1 || $rec->{ftype} == 101) {

	$val =~ s/\/32$// if ($rec->{type} eq 'ip');
	$val =~ s/\/128$// if ($rec->{type} eq 'ip'); # For IPv6.
        if ($rec->{type} eq 'expiration') {
	  if ($val > 0) {
	    ($tmpd,$tmpm,$tmpy)=(localtime($val))[3,4,5];
	    $tmpm++; $tmpy+=1900;
	    $val="$tmpd-$tmpm-$tmpy";
	  } else {
	    $val='';
	  }
	}
	param($p1,$val);
      }
      elsif ($rec->{ftype} == 2 || $rec->{ftype} == 8 ||
	     $rec->{ftype} == 11 || $rec->{ftype} == 12) {
	$a=$data->{$rec->{tag}};
	$rec->{fields}=6 if ($rec->{ftype}==12);
	#param($p1."_serverid",$$a[0][1]) if ($rec->{ftype} == 12);

	for $j (1..$#{$a}) {
	  param($p1."_".$j."_id",$$a[$j][0]);
	  for $k (1..$rec->{fields}) {
	    $val=$$a[$j][$k];
	    $val =~ s/\/32$// if ($rec->{type}[$k-1] eq 'ip');
	    $val =~ s/\/128$// if ($rec->{type}[$k-1] eq 'ip');
	    param($p1."_".$j."_".$k,$val);
	  }
	}
	param($p1."_count",($#{$a} < 0 ? 0 : $#{$a}));
      }
      elsif ($rec->{ftype} == 0 || $rec->{ftype} == 9 || $rec->{ftype} == 16) {
	# do nothing... (ftype 16 reads its data directly when rendered)
      }
      elsif ($rec->{ftype} == 3) {
	param($p1,$val);
      }
      elsif ($rec->{ftype} == 4) {
	#$val=${$rec->{enum}}{$val}  if ($rec->{type} eq 'enum');
	param($p1,$val);
      }
      elsif ($rec->{ftype} == 5) {
	$rec->{fields}=3;
	$a=$data->{$rec->{tag}};
	for $j (1..$#{$a}) {
	  param($p1."_".$j."_id",$$a[$j][0]);
	  $ip=$$a[$j][1];
	  $ip =~ s/\/\d{1,3}$//g;
	  param($p1."_".$j."_1",$ip);
	  $t=''; $t='on' if ($$a[$j][2] eq 't' || $$a[$j][2] == 1);
	  param($p1."_".$j."_2",$t);
	  $t=''; $t='on' if ($$a[$j][3] eq 't' || $$a[$j][3] == 1);
	  param($p1."_".$j."_3",$t);
	  #param($p1."_".$j."_4",$$a[$j][4]);
	}
	param($p1."_count",$#{$a});
      }
      elsif ($rec->{ftype} == 6 || $rec->{ftype} == 7 || $rec->{ftype} == 10) {
	param($p1,$val);
      }
      elsif ($rec->{ftype} == 14) {
	# Checkbox group (ftype 14)
	my $selected_ids = $data->{$rec->{tag}} || [];
	my $available = $data->{available_catalogs} || [];

	# Set initial parameter values for selected items
	if (ref($selected_ids) eq 'ARRAY') {
	  for $j (0..$#{$selected_ids}) {
	    param($p1."_".$j, $$selected_ids[$j]);
	  }
	}

	# Count should be the total number of AVAILABLE items, not selected
	param($p1."_count", scalar(@{$available}));
      }
      elsif ($rec->{ftype} == 15) {
	# Catalog group checkboxes (ftype 15) - init params
	my $available = $data->{available_catalogs} || [];
	my $group_defs = $data->{catalog_group_defs} || {};
	my $member_groups = $data->{$rec->{tag}} || {};
	param($p1."_catcount", scalar(@{$available}));
	for my $ci (0..$#{$available}) {
	  my $cat_id = $$available[$ci][0];
	  param($p1."_cat_".$ci, $cat_id);
	  my $gdefs = $group_defs->{$cat_id} || [];
	  param($p1."_cat_".$ci."_grpcount", scalar(@{$gdefs}));
	  my %sel = map { $_ => 1 } @{$member_groups->{$cat_id} || []};
	  for my $gi (0..$#{$gdefs}) {
	    my $gname = $gdefs->[$gi][1];
	    param($p1."_cat_".$ci."_grp_".$gi, $sel{$gname} ? $gname : '');
	  }
	}
      }
      else {
	error("internal error (form_magic):". $rec->{ftype});
      }
    }
  }

  #generate form fields
  my $cls = $form->{cssclass} || 's-form';
  my $fm_section_open = 0;
  print hidden($prefix."_re_edit",1),"\n",
        '<div class="', $cls, '-sections">', "\n";

#  print Dumper(\%{$data});

  for $i (0..$#{$formdata}) {
    $rec=$$formdata[$i];
    $p1=$prefix."_".$rec->{tag};

    if ($rec->{hidden}) {
      print hidden($p1,scalar(param($p1)));
      next;
    }
    if ($rec->{restricted}) {
	next unless ($rec->{restricted} eq $form->{mode});
    }
    if ($rec->{iff}) {
      $val=param($prefix."_".${$rec->{iff}}[0]);
      $e=${$rec->{iff}}[1];
      unless ($val =~ /^($e)$/) {
	print hidden($p1,scalar(param($p1))) if ($rec->{iff}[2]);
	next;
      }
    }
    if ($rec->{iff2}) {
      $val=param($prefix."_".${$rec->{iff2}}[0]);
      $e=${$rec->{iff2}}[1];
      next unless ($val =~ /^($e)$/);
    }
    next if ($rec->{no_edit});

    next if is_hidden_form_field($rec);

    if ($rec->{ftype} == 0) {
      print "</TABLE>\n" if $fm_section_open;
      print "<TABLE class=\"$cls s-form--edit\">\n";
      $fm_section_open = 1;
      print "<TR class=\"s-form__section\">",
            "<TH class=\"s-form__heading\" COLSPAN=2>", $rec->{name}, "</TH>",
            "</TR>\n";
      next;
    }
    unless ($fm_section_open) {
      print "<TABLE class=\"$cls s-form--edit\">\n";
      $fm_section_open = 1;
    }

    my $rowcls = 's-form__row';
    print "<TR class=\"$rowcls\">";

    if ($rec->{ftype} == 1 ||
	     $rec->{tag} eq 'cname_txt' && $data->{'static_alias'}) { # 2020-12-17 TVu
      $maxlen=$rec->{len};
      $maxlen=$rec->{maxlen} if ($rec->{maxlen} > 0);
      my $label_html = '<label for="' . $p1 . '">' .
                       encode_entities($rec->{name}) . '</label>';
      if ($rec->{title}) { # Added if to handle titles. TVu 2020-11-03
	  print "<TD class=\"s-form__label\" TITLE='$rec->{title}'>$label_html</TD>",
	        "<TD class=\"s-form__value\">";
      } else {
	  print td({-class=>'s-form__label'}, $label_html),
	        "<TD class=\"s-form__value\">";
      }
      if ($rec->{type} eq 'passwd') {
	print password_field(-name=>$p1,-id=>$p1,-size=>$rec->{len},
			     -maxlength=>$maxlen,-value=>scalar(param($p1)));
      } elsif ($rec->{type} eq 'textarea') {
	print textarea(-name=>$p1,-id=>$p1,-rows=>$rec->{rows},
		       -columns=>$rec->{columns},-value=>scalar(param($p1)));
      } else {
	print textfield(-name=>$p1,-id=>$p1,-size=>$rec->{len},-maxlength=>$maxlen,
		    -value=>scalar(param($p1)));
	if ($data->{'static_alias'}) { # 2020-12-17 TVu
	    print hidden(-name=>$prefix.'_static_alias',-value=>1);
	}
      }
      if ($rec->{extrainfo}) {
	print '<br><span class="s-form__hint">' . encode_entities($rec->{extrainfo}) . '</span>';
      } elsif ($rec->{type} eq 'expiration') {
	print '<br><span class="s-form__hint">' .
	      'Enter expiration date as DD-MM-YYYY ' .
              'or +&lt;number&gt;d (Days), +&lt;number&gt;m (Months), ' .
              ' +&lt;number&gt;y (Years)</span>';
      }
      if ($rec->{definfo}) {
	$def_info=$rec->{definfo}[0];
	$def_info='empty' if ($def_info eq '');
	print '<span class="s-form__hint"> (' . encode_entities($def_info) . ' = default)</span>';
      }
# Can search hosts in any zone the user has access to.
      if ($rec->{anydomain}) {
	  print checkbox(-label=>'Any zone', -name=>$p1."_anydom",
			 -checked=>$$data{$p1."_anydom"}, -value=>'on');
      }
      if ($rec->{macnotify} && $data->{ip_policy} == 20) {
	  print '(In the pre-selected subnet<br>' .
	      'IPv6 address will be derived from MAC address, which you must give)';
      }
      if ($form->{defhost} && $rec->{type} eq 'domain') { # ****
	  $rec->{defhost} = 1;
      }

#     print "<FONT size=-1 color=\"red\"><BR> " .
#           form_check_field($rec,param($p1),0) . "</FONT>";

# Allow *. at the beginning of domain name when editing CNAME and Static aliases.
      $no_aster = param($p1); # 2020-09-01 TVu
      $no_aster =~ s/^\*\.// if ($rec->{'tag'} eq 'domain' and
				$rec->{'type'} eq 'domain' and
				($data->{'cname_alias'} or
				 $data->{'static_alias'}) and
				$no_aster =~ /^\*\./);
      { my $err=form_check_field($rec, $no_aster, 0);
        print '<br><span class="s-form__error"> '.$err.'</span>' if $err; }

      if ($rec->{chr} == 1) {
	my $err=chr_check_field($rec->{tag},param($p1),$form->{chr_group});
	print '<span class="s-form__error">'.$err.'</span>' if $err;
      }
      print "</TD>";
    } elsif ($rec->{ftype} == 2) {
      print td($rec->{name}),'<td><table class="s-form__multi"><tr>';
      $a=param($p1."_count");
      if (param($p1."_add") ne '') {
	$a=$a+1;
	param($p1."_count",$a);
      }
      $a=0 if (!$a || $a < 0);
      #if ($a > 50) { $a = 50; }
      print hidden(-name=>$p1."_count",-value=>$a);
      for $k (1..$rec->{fields}) {
	print "<TH>",encode_entities(${$rec->{elabels}}[$k-1]),"</TH>";
      }
      print "</TR>";
      for $j (1..$a) {
	$p2=$p1."_".$j;
	print "<TR>",hidden(-name=>$p2."_id",scalar(param($p2."_id")));
	for $k (1..$rec->{fields}) {
	  $n=$p2."_".$k;
          $len=${$rec->{len}}[$k-1];
	  $maxlen=${$rec->{maxlen}}[$k-1];
	  $maxlen=${$rec->{len}}[$k-1] unless ($maxlen > 0);

	  if (${$rec->{type}}[$k-1] eq 'area') { # 2020-07-30 TVu
	      print "<TD>",textarea(-name=>$n,
				    -rows => $rec->{rows},
				    -columns => ${$rec->{len}}[$k-1],
				    -value => scalar(param($n)));
	  } 
          elsif ($rec->{type}[$k-1] == 'enum' && exists $rec->{enum} && $rec->{enum}[$k-1]) {
              form_field_enum($rec, $n, $k, 1);
          }
          else {
	      print "<TD>",textfield(-name=>$n,-size=>${$rec->{len}}[$k-1],
				     -maxlength=>$maxlen,-value=>scalar(param($n)));
   	      { my $err=form_check_field($rec,param($n),$k);
                print '<br><span class="s-form__error">'.$err.'</span>' if $err; }
	      print "</TD>";
	  }
        }
        print td(checkbox(-label=>'Delete',
		     -name=>$p2."_del",-checked=>scalar(param($p2."_del")))),
	       "</TR>";
	form_row_check_print($rec,form_row_values($rec,$p2),$data)
	  if ($rec->{rowcheck} && param($p2."_del") ne 'on');
      }
      print "<TR>";
      $j=$a+1;
      for $k (1..$rec->{fields}) {
	$n=$prefix."_".$rec->{tag}."_".$j."_".$k;
	$maxlen=${$rec->{maxlen}}[$k-1];
	$maxlen=${$rec->{len}}[$k-1] unless ($maxlen > 0);
        $len=${$rec->{len}}[$k-1];

	if (${$rec->{type}}[$k-1] eq 'area') { # 2020-07-30 TVu
	    print td(textarea(-name=>$n,
			      -rows => $rec->{rows},
			      -columns => ${$rec->{len}}[$k-1],
			      -value => scalar(param($n))));
	} 
        elsif ($rec->{type}[$k-1] == 'enum' && exists $rec->{enum} && $rec->{enum}[$k-1]) {
            # enum field in added record
            form_field_enum($rec, $n, $k, 0);
        }
        else {
            # normal field in added record
	    print td(textfield(-name=>$n,-size=>${$rec->{len}}[$k-1],
			       -maxlength=>$maxlen,-value=>scalar(param($n))));
	}
      }
      print td(submit(-name=>$prefix."_".$rec->{tag}."_add",-value=>'Add'));

#     print "</TR></TABLE></TD>\n";

      print "</TR></TABLE>\n"; # 2020-07-21 TVu
      if ($rec->{extrainfo}) {
	print '<span class="s-form__hint">' . encode_entities($rec->{extrainfo}) . '</span>';
      }
      print "</TD>\n";

    } elsif ($rec->{ftype} == 3) {
      if ($rec->{type} eq 'enum') {
	  if ($rec->{ip_type_sensitive}) { # ****
	      $rec->{enum} = ip_policy_names($data->{net});
	  }
	$enum=$rec->{enum};
	if ($rec->{elist}) { $values=$rec->{elist}; }
	else { $values=[sort keys %{$enum}]; }
      } elsif ($rec->{type} eq 'list') {
	$enum=$data->{$rec->{list}};
	if ($rec->{listkeys}) {
	  $values=$data->{$rec->{listkeys}};
	} else {
	  $values=[sort keys %{$enum}];
	}
      }
      my $selection = param($p1);
      # Copy preselects the network of the copied host; otherwise keep the
      # user's choice (also <Manual IP> after a re-submit, e.g. SubGroups Add)
      if ($rec->{preselectnet} && $selection eq 'MANUAL' && $data->{preselectnet}) {
	  $selection = $data->{preselectnet};
      }
      print td({-class=>'s-form__label'},
	       '<label for="' . $p1 . '">' . encode_entities($rec->{name}) . '</label>'),
	    td({-class=>'s-form__value'},
	       popup_menu(-name=>$p1,-id=>$p1,-values=>$values,
			  -override=>1,
			  -default=>"$selection",
			  -labels=>$enum));
    } elsif ($rec->{ftype} == 4) {
      $val=param($p1);
      $val=${$rec->{enum}}{$val}  if ($rec->{type} eq 'enum');
      print "<td class='s-form__label' title='$rec->{title}'>$rec->{name}</td>",
            "<TD class='s-form__value is-readonly'>$val</TD>",
            hidden($p1,scalar(param($p1)));
    } elsif ($rec->{ftype} == 5) {
      $rec->{fields}=5;
      $rec->{type}=['ip','text','text','text'];
      print td($rec->{name}),'<td><table class="s-form__multi"><tr>';
      $a=param($p1."_count");
      if (param($p1."_add") ne '') {
	$a=$a+1;
	param($p1."_count",$a);
	# a new address gets the forward (A/AAAA) and reverse (PTR) record
	param($p1."_".$a."_2",'on');
	param($p1."_".$a."_3",'on');
      }
      $a=0 if (!$a || $a < 0);
      #if ($a > 50) { $a = 50; }
      print hidden(-name=>$p1."_count",-value=>$a);
      print td('IP'),td('Forward'),td('Reverse');
      print td("(",
	       checkbox(-label=>'allow duplicate IPs',name=>$p1."_allowdup",
			-checked=>'0'),")")
	unless ($rec->{restricted_mode} || $rec->{no_allowdup});
      print "</TR>";

      for $j (1..$a) {
	$p2=$p1."_".$j;
	print "<TR>",hidden(-name=>$p2."_id",-value=>scalar(param($p2."_id")));

	$n=$p2."_1";
	if (!param($n) && param('subnetlist') && param('subnetlist') ne 'null') { # ****
	    param($n, param('subnetlist'));
	}
	print "<TD>",textfield(-name=>$n,-size=>40,-value=>scalar(param($n)));
        if (param($p2."_del") ne 'on') {
          my $err=form_check_field($rec,param($n),1);
          print '<br><span class="s-form__error">'.$err.'</span>' if $err;
        }
        print '</TD>';
	if ($rec->{restricted_mode}) {
	  $n=$p2."_3";
	  print hidden(-name=>$n,-value=>scalar(param($n))),
	        td((param($n) eq 'on' ? 'on':'off'));
	  $n=$p2."_2";
	  print hidden(-name=>$n,-value=>scalar(param($n))),
	        td((param($n) eq 'on' ? 'on':'off'));
	}
	else {
	  if ($rec->{fixed_flags}) {
	    # forward/reverse shown, not editable (kept in hidden fields)
	    for $n ($p2."_3", $p2."_2") {
	      print hidden(-name=>$n,-value=>scalar(param($n))),
		    td((param($n) eq 'on' ? 'on':'off'));
	    }
	  } else {
	    my $ip1 = scalar(param($p2 . "_1"));
	    $n=$p2."_3";
	    if (ip_is_ipv4($ip1)) {
	      print td(checkbox(-label=>' A',-name=>$n,-checked=>scalar(param($n))));
	    } elsif (ip_is_ipv6($ip1)) {
	      print td(checkbox(-label=>' AAAA',-name=>$n,-checked=>scalar(param($n))));
	    } else {
	      # no valid address yet: keep the flag until it is corrected
	      print hidden(-name=>$n,-value=>scalar(param($n))),td('');
	    }
	    $n=$p2."_2";
	    print td(checkbox(-label=>' PTR',-name=>$n,-checked=>scalar(param($n))));
	  }

	  print td(checkbox(-label=>' Delete',
			    -name=>$p2."_del",-checked=>scalar(param($p2."_del")) )),
			      "</TR>";
	}
      }

      unless ($rec->{restricted_mode}) {
	$j=$a+1;
	$n=$prefix."_".$rec->{tag}."_".$j."_1";
	my $subnetlist = '';
	if ($rec->{subnetlist}) { # ****
	    $subnetlist = get_ip_sugg($data->{hostid}, $serverid, $data->{perms});
	}
	print "<TR>",td(textfield(-name=>$n,-size=>40,-value=>scalar(param($n)))),
	td(submit(-name=>$prefix."_".$rec->{tag}."_add",-value=>'Add')),
	"<td colspan=2>$subnetlist</td>",
	"</TR>";
      }

      print "</TABLE></TD>\n";
    } elsif ($rec->{ftype} == 6) {
      get_mx_template_list($CGI_UTIL_zoneid,\%lsth,\@lst,$form->{alevel});
      get_mx_template(param($p1),\%tmpl_rec);
      print td($rec->{name}),"<TD><table class=\"s-form__template\">\n<TR>",
	    td(popup_menu(-name=>$p1,-values=>\@lst,
	                  -default=>scalar(param($p1)),-labels=>\%lsth),
            submit(-name=>$prefix."_".$rec->{tag}."_update",
		      -value=>'Update')),"</TR>\n<TR>",
	    "<TD>";
      print_mx_template(\%tmpl_rec);
      print "</TD></TR></table></TD>";
    } elsif ($rec->{ftype} == 7) {
      get_wks_template_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel});
      get_wks_template(param($p1),\%tmpl_rec);
      print td($rec->{name}),"<TD><table class=\"s-form__template\">\n<TR>",
	    td(popup_menu(-name=>$p1,-values=>\@lst,
	                  -default=>scalar(param($p1)),-labels=>\%lsth),
            submit(-name=>$prefix."_".$rec->{tag}."_update",
		      -value=>'Update')),"</TR>\n<TR>",
	    "<TD>";
      print_wks_template(\%tmpl_rec);
      print "</TD></TR></table></TD>";
    } elsif ($rec->{ftype} == 8) {
      next unless ($rec->{arec});
      # do nothing...unless editing arec aliases

      print td($rec->{name}),'<td><table class="s-form__multi"><tr>';
      $a=param($p1."_count");
      if (param($p1."_add") ne '') {
	if (($id=domain_in_use($CGI_UTIL_zoneid,
			       param($p1."_".($a+1)."_2")))>0) {
	  get_host($id,\%host);
	  if ($host{type}==1) {
	    $a=$a+1;
	    param($p1."_count",$a);
	    param($p1."_".$a."_1",$id);
	    $unknown_host=0;
	  } else { $invalid_host=1; }
	}
	elsif ($id == -2) { $check_failed=1; } # database error
	else { $unknown_host=1; }
      }
      $a=0 unless ($a > 0);
      print hidden(-name=>$p1."_count",-value=>$a);

      for $j (1..$a) {
	$p2=$p1."_".$j;
	print "<TR>",hidden(-name=>$p2."_id",scalar(param($p2."_id")));
	$n=$p2."_1";
	print hidden($n,scalar(param($n)));
	$n=$p2."_2";
	print td(param($n)),scalar(hidden($n,param($n)));
        print td(checkbox(-label=>' Delete',
	             -name=>$p2."_del",-checked=>scalar(param($p2."_del")) )),"</TR>";
      }
      $j=$a+1;
      $n=$prefix."_".$rec->{tag}."_".$j."_2";
      print "<TR><TD>",textfield(-name=>$n,-size=>25,-value=>scalar(param($n)));
      print '<br><span class="s-form__error">Unknown host!</span>'
	if ($unknown_host);
      print '<br><span class="s-form__error">Invalid host!</span>'
	if ($invalid_host);
      print '<br><span class="s-form__error">Cannot look up the host!</span>'
	if ($check_failed);
      print "</TD>",
	td(submit(-name=>$prefix."_".$rec->{tag}."_add",-value=>'Add'));
      print "</TR></TABLE></TD>\n";
    }
    elsif ($rec->{ftype} == 9) {
      # do nothing...
    } elsif ($rec->{ftype} == 10) {
# This Czech-made limitation is incompatible with the way Sauron is used in
# University of Jyväskylä. It must be possible to attach a host to groups of both
# types 1 and 2 at the same time. Also, groups of all types 1-3 must appear in
# Host Search now that this search also finds hosts based on their subgroups.
# Any distinction between Group and Subgroups is purely historical. Properly,
# the current concept of Group should be discarded and Subgroups should be
# renamed Groups. 24 Jun 2015 TVu
#     get_group_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel},[1,2]);
#     get_group_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel},'');
# This limitation had to be partly re-introduced, because DHCP client classes
# only work as subgroups. ** 2021-11-29 TVu
# Group types: 1 = Normal, 2 = Dynamic Address Pool, 3 = DHCP class, 103 = Custom DHCP class
      get_group_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel},
		     $rec->{'no_dhcp'} ? [1,2] : '');
      get_group(param($p1),\%tmpl_rec);
      print td($rec->{name}),"<TD>",
	    popup_menu(-name=>$p1,-values=>\@lst,
	                  -default=>scalar(param($p1)),-labels=>\%lsth),
            "</TD>";
    }
    elsif ($rec->{ftype} == 11) {
# This Czech-made limitation is incompatible with the way
# Sauron is used in University of Jyväskylä. 24 Jun 2015 TVu
#     get_group_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel},[3]);
      get_group_list($CGI_UTIL_serverid,\%lsth,\@lst,$form->{alevel},'');
      $a=(param($p1."_count") > 0 ? param($p1."_count") : 0);

      if (param($p1."_add")) {
	my $newid = param($p1."_".($a+1)."_1");
	my $addok = ($newid > 0 ? 1 : 0);

	for $j (1..$a) { $addok=0 if (param($p1."_".$j."_1") == $newid); }
	if ($addok) {
	  $a++;
	  param($p1."_count",$a);
	  param($p1."_".$a."_2",$lsth{param($p1."_".$a."_1")});
	}
      }

      print td($rec->{name}),"<TD>";
      print hidden(-name=>$p1."_count",-value=>$a);
      for $j (1..$a) {
	$p2=$p1."_".$j;
	print hidden($p2."_id",scalar(param($p2."_id"))),
	      hidden($p2."_1",scalar(param($p2."_1"))),
	      hidden($p2."_2",scalar(param($p2."_2"))),
	      "[".param($p2."_2")," ",
	      checkbox(-label=>' (delete)',-name=>$p2."_del",
		       -checked=>scalar(param($p2."_del"))),"] ";
	print "<br>" if ($j % 4 == 0);
      }
      $n=$p1."_".($a+1)."_1";
      param($n,"-1") unless (param($n));
      print "<br>",
	    popup_menu(-name=>$n,-values=>\@lst,-default=>scalar(param($n)),
		       -labels=>\%lsth), " ",
	    submit(-name=>$p1."_add",-value=>'Add');
      print "</TD>";
    }
    elsif ($rec->{ftype} == 12) {
	my(@aml_key_l,%aml_key_h,@aml_acl_l,%aml_acl_h);
	get_acl_list($serverid,\%aml_acl_h,\@aml_acl_l,
		     ($rec->{acl_mode} == 1 ? param($prefix."_id") : 0));
	get_key_list($serverid,\%aml_key_h,\@aml_key_l,-1);
	print td($rec->{name}),'<td><table class="s-form__multi"><tr>',
	      th(["Type","Op","Rule","Comments"]);
	$a=param($p1."_count");
	if (param($p1."_add") ne '') {
	    my $addmode=param($p1."_add");
	    my $b=$a+1;
	    if ($addmode eq 'Add CIDR') {
		param($p1."_".$b."_1",0);
		param($p1."_".$b."_3",-1);
		param($p1."_".$b."_4",-1);
		$a=$a+1 if (param($p1."_".$b."_2") ne '');
	    }
	    elsif ($addmode eq 'Add ACL') {
		param($p1."_".$b."_1",1);
		param($p1."_".$b."_2",'');
		param($p1."_".$b."_4",-1);
		$a=$a+1 if (param($p1."_".$b."_3") > 0);
	    }
	    else {
		param($p1."_".$b."_1",2);
		param($p1."_".$b."_2",'');
		param($p1."_".$b."_3",-1);
		$a=$a+1 if (param($p1."_".$b."_4") > 0);
	    }
	    param($p1."_count",$a);
	}
	$a=0 unless ($a > 0);
	print hidden(-name=>$p1."_count",-value=>$a),"</TR>";
	for $j (1..$a) {
	    $p2=$p1."_".$j;
	    my $aml_id = param($p2."_id");
	    my $aml_mode = param($p2."_1");
	    my $aml_cidr = param($p2."_2");
	    my $aml_acl = param($p2."_3");
	    my $aml_key = param($p2."_4");
	    my $aml_op = param($p2."_5");
	    my $aml_comment = param($p2."_6");
	    print "<TR>",hidden(-name=>$p2."_id",$aml_id),
	          hidden(-name=>$p2."_1",$aml_mode),
	          td($aml_type_hash{$aml_mode}.'&nbsp;'),
	          td(popup_menu(-name=>$p2."_5",-default=>$aml_op,
				-values=>[0,1],-labels=>{0=>' ',1=>'NOT'})),
	          "<TD>";
	    if ($aml_mode == 0) {
		print textfield(-name=>$p2."_2",-size=>43,-maxlength=>43,
				-value=>$aml_cidr),
		      hidden(-name=>$p2."_3",$aml_acl),
  		      hidden(-name=>$p2."_4",$aml_key);
	    }
	    elsif ($aml_mode == 1) {
		print popup_menu(-name=>$p2."_3",-default=>$aml_acl,
				 -values=>\@aml_acl_l,-labels=>\%aml_acl_h),
		      " ACL ",
		      hidden(-name=>$p2."_2",$aml_cidr),
  		      hidden(-name=>$p2."_4",$aml_key);
	    }
	    else {
		print popup_menu(-name=>$p2."_4",-default=>$aml_key,
				 -values=>\@aml_key_l,-labels=>\%aml_key_h),
		      " Key ",
		      hidden(-name=>$p2."_2",$aml_cidr),
  		      hidden(-name=>$p2."_3",$aml_acl);
	    }
	    print "</TD>",
	          td(textfield(-name=>$p2."_6",-size=>25,-maxlength=>80,
			       -value=>$aml_comment)),
	          td(checkbox(-label=>'Delete',
	             -name=>$p2."_del",-checked=>scalar(param($p2."_del")))),
	          "</TR>";
	}
	# add line...
	$j=$a+1;
	$p2=$p1."_".$j;
	# Each row is visually complete. Op and Comments are functional only in
	# the CIDR row; rows ACL and KEY carry nameless disabled placeholders so
	# the form layout is uniform. Disabled/nameless inputs do not submit.
	print '<tr>',
	      '<td class="s-acl__ph"></td>',
	      '<td class="s-acl__input">',
	      popup_menu(-name=>$p2."_5",-default=>'0',
			    -values=>[0,1],-labels=>{0=>' ',1=>'NOT'}),'</td>',
	      '<td>', textfield(-name=>$p2."_2",-size=>43,-maxlength=>43,
			   -value=>''),'</td>',
	      '<td class="s-acl__input">',
	      textfield(-name=>$p2."_6",-size=>25,-maxlength=>80,
			       -value=>''),'</td>',
	      td(submit(-name=>$p1."_add",-value=>"Add CIDR")),
	      '</tr><tr>',
	      '<td class="s-acl__ph"></td>',
	      '<td class="s-acl__ph"></td>',
	      '<td class="s-acl__input">',
	      popup_menu(-name=>$p2."_3",-default=>-1,
			 -values=>\@aml_acl_l,-labels=>\%aml_acl_h),'</td>',
	      '<td class="s-acl__ph"></td>',
	      td(submit(-name=>$p1."_add",-value=>'Add ACL')),
	      '</tr><tr>',
	      '<td class="s-acl__ph"></td>',
	      '<td class="s-acl__ph"></td>',
	      '<td class="s-acl__input">',
	      popup_menu(-name=>$p2."_4",-default=>-1,
			 -values=>\@aml_key_l,-labels=>\%aml_key_h),'</td>',
	      '<td class="s-acl__ph"></td>',
	      td(submit(-name=>$p1."_add",-value=>'Add KEY')),
	      '</tr>';

	print "</TABLE></TD>";
    }
    elsif ($rec->{ftype} == 13) { # Textarea (edit) 12 Apr 2017 TVu
      print td($rec->{name});
      my (@id, @tx);
      for $j (1..$#{$data->{$rec->{tag}}}) {
	  push (@id, ${$data->{$rec->{tag}}}[$j][0]);
	  push (@tx, '; ' . ${$data->{$rec->{tag}}}[$j][2])
	      if (${$data->{$rec->{tag}}}[$j][2]); # Prserve comments.
	  push (@tx, ${$data->{$rec->{tag}}}[$j][1]);
      }
      @tx = split(/\n/, join("\n", @tx));
      if (param($p1 . '_id')) { @id = split(/,/, param($p1 . '_id')); }
      print '<td class="s-form__value s-form__value--area">' .
	  hidden(-name=>$p1 . '_id', -value=>join(',', @id)) .
	  "<TEXTAREA NAME='$p1' ROWS=$rec->{rows} COLS=$rec->{cols}>" .
	  join("\n", @tx) . '</TEXTAREA>';
	  { my $err=form_check_field($rec, \@tx, 0);
            print '<span class="s-form__error">'.$err.'</span>' if $err; }
          print '</TD>';
      param($p1 . '_id', join(",", @id));
      param($p1, join("\n", @tx));
    }
    elsif ($rec->{ftype} == 14) { # Checkbox group (edit)
      print td($rec->{name}), '<td><table class="s-form__multi">';
      my $available = $data->{'available_catalogs'} || [];
      my $selected = $data->{$rec->{tag}} || [];
      my %sel_hash = map { $_ => 1 } @{$selected};
      my $total_count = scalar(@{$available});

      # Load current params if form is being re-edited
      my $count = param($p1."_count");
      if (defined $count && $count > 0) {
	%sel_hash = ();
	for $j (0..$count-1) {
	  my $cat_id = param($p1."_".$j);
	  $sel_hash{$cat_id} = 1 if $cat_id;
	}
      }

      # Add hidden field for checkbox count
      print hidden(-name=>$p1."_count",-value=>$total_count);
      print "<TR>";

      # Render checkboxes in a grid
      my $cols = 1;
      my $col_count = 0;
      for $j (0..$#{$available}) {
	my $cat_id = $$available[$j][0];
	my $cat_name = $$available[$j][1];
        my $cat_comment = $$available[$j][2];
	my $is_checked = $sel_hash{$cat_id} ? 'on' : '';

	if ($col_count == 0 && $j > 0) {
	  print "</TR><TR>";
	}
	print "<TD>", checkbox(-label=>"$cat_name | $cat_comment", -name=>$p1."_".$j, 
			       -value=>$cat_id, -checked=>$is_checked), "</TD>";
	$col_count++;
	if ($col_count >= $cols) {
	  print "</TR>";
	  $col_count = 0;
	}
      }
      print "</TR>" if ($col_count > 0);
      print "</TABLE></TD>";
    }
    elsif ($rec->{ftype} == 15) { # Catalog group checkboxes (edit)
      print td($rec->{name}), '<td><table class="s-form__multi">';
      my $available = $data->{'available_catalogs'} || [];
      my $group_defs = $data->{'catalog_group_defs'} || {};
      my $member_groups = $data->{$rec->{tag}} || {};
      my $selected_cats = $data->{'catalog_zones_selected'} || [];
      my %sel_cats = map { $_ => 1 } @{$selected_cats};

      # Reload from params if re-editing
      my $cat_count_p = param($p1."_catcount");
      my %param_groups;
      if (defined $cat_count_p && $cat_count_p > 0) {
	%sel_cats = ();
	# Re-read selected catalogs from ftype 14 params
	my $f14_count = param($rec->{tag}."_count") || param("catalog_zones_selected_count") || 0;
	# We just show groups for catalogs that have group defs defined
      }

      print hidden(-name=>$p1."_catcount",-value=>scalar(@{$available}));

      for my $ci (0..$#{$available}) {
	my $cat_id = $$available[$ci][0];
	my $cat_name = $$available[$ci][1];
	my $gdefs = $group_defs->{$cat_id} || [];
	next unless (@{$gdefs} > 0);  # Skip catalogs without group defs

	print "<TR><TD colspan=2><B>$cat_name:</B></TD></TR>";
	print hidden(-name=>$p1."_cat_".$ci,-value=>$cat_id);
	print hidden(-name=>$p1."_cat_".$ci."_grpcount",-value=>scalar(@{$gdefs}));

	# Get currently selected groups for this catalog
	my %grp_sel;
	# First try from re-edit params
	my $grp_count_p = param($p1."_cat_".$ci."_grpcount");
	if (defined $grp_count_p && $grp_count_p > 0) {
	  for my $gi (0..$grp_count_p-1) {
	    my $gval = param($p1."_cat_".$ci."_grp_".$gi);
	    $grp_sel{$gval} = 1 if (defined $gval && $gval ne '');
	  }
	} else {
	  # Use data from backend
	  if (ref($member_groups) eq 'HASH' && $member_groups->{$cat_id}) {
	    %grp_sel = map { $_ => 1 } @{$member_groups->{$cat_id}};
	  }
	}

	print "<TR>";
	for my $gi (0..$#{$gdefs}) {
	  my $gname = $gdefs->[$gi][1];
	  my $gcomment = $gdefs->[$gi][2] || '';
	  my $label = $gcomment ? "$gname ($gcomment)" : $gname;
	  my $is_checked = $grp_sel{$gname} ? 'on' : '';
	  print "<TD>", checkbox(-label=>$label,
				 -name=>$p1."_cat_".$ci."_grp_".$gi,
				 -value=>$gname, -checked=>$is_checked), "</TD>";
	}
	print "</TR>";
      }
      print "</TABLE></TD>";
    }
    elsif ($rec->{ftype} == 16) { # Catalog composition editor (edit)
      print td($rec->{name}), '<td><table class="s-form__multi">';
      my $available = $data->{'available_source_catalogs'} || [];
      my $selected = $data->{$rec->{tag}} || [];
      my %sel_hash = map { $_ => 1 } @{$selected};
      my $priorities = $data->{'composition_priorities'} || {};
      my $total_count = scalar(@{$available});

      # Load current params if form is being re-edited
      my $count = param($p1."_count");
      if (defined $count && $count > 0) {
        %sel_hash = ();
        %{$priorities} = ();
        for $j (0..$count-1) {
          my $cat_id = param($p1."_".$j);
          if ($cat_id) {
            $sel_hash{$cat_id} = 1;
            my $prio = param($p1."_prio_".$j);
            $priorities->{$cat_id} = $prio if (defined $prio);
          }
        }
      }

      print hidden(-name=>$p1."_count",-value=>$total_count);
      print '<tr class="s-list__head">',
            '<td>Select</td><td>Catalog Zone</td>',
            '<td>Priority</td><td>Comment</td></tr>';

      for $j (0..$#{$available}) {
        my $cat_id = $$available[$j][0];
        my $cat_name = $$available[$j][1];
        my $cat_comment = $$available[$j][2] || '';
        my $is_checked = $sel_hash{$cat_id} ? 'on' : '';
        my $prio_val = $priorities->{$cat_id} || 100;

        print "<TR><TD>",
              checkbox(-label=>'', -name=>$p1."_".$j,
                       -value=>$cat_id, -checked=>$is_checked),
              "</TD><TD>$cat_name</TD><TD>",
              textfield(-name=>$p1."_prio_".$j, -size=>5,
                        -maxlength=>5, -value=>$prio_val,
                        -override=>1),
              "</TD><TD>$cat_comment</TD></TR>";
      }
      print '<tr><td colspan=4><span class="s-form__hint">',
            "Priority is used to determine the order of catalogs in the composition. Lower values have higher priority.",
            '</span></td></tr>',
            "</TABLE></TD>";
    }
    elsif ($rec->{ftype} == 101) {
      undef @q; undef @lst; undef %lsth;
      $maxlen=$rec->{len};
      $maxlen=$rec->{maxlen} if ($rec->{maxlen} > 0);
      db_query($rec->{sql},\@q);
      for $i (0..$#q) {
	push @lst,$q[$i][0];
	$lsth{$q[$i][0]}=$q[$i][0];
      }
      if ($rec->{addempty} > 0) {
	push @lst,'';
	$lsth{''}='<none>';
      }
      elsif ($rec->{addempty} < 0) {
	unshift @lst,'';
	$lsth{''}='<none>';
      }
      param($p1."_l",$lst[0])
	if (param($p1) eq '' && ($lst[0] ne '') && (not param($p1."_l")));

      if ($lsth{param($p1)} && (param($p1) ne '')) {
          # inner param must run in scalar context to avoid CGI warning
          my $val = scalar(param($p1));
          param($p1."_l", $val);
          param($p1,'');
      }

      print td($rec->{name}),"<TD>",
	    popup_menu(-name=>$p1."_l",-values=>\@lst,-default=>$lst[0],
		       -labels=>\%lsth),
	    " ",textfield(-name=>$p1,-size=>$rec->{len},-maxlength=>$maxlen,
			  -value=>scalar(param($p1)));

      $tmp=param($p1);
      $tmp=param($p1."_l") if ($tmp eq '');
      { my $err=form_check_field($rec,$tmp,0);
        print '<br><span class="s-form__error"> '.$err.'</span>' if $err; }
      print '</TD>';
    }
    print "</TR>\n";
  }
  print "</TABLE>\n" if $fm_section_open;
  print "</div>\n";
}

#####################################################################
# display_form($data,$form)
#
# generates HTML code that displays the form
#
sub display_form($$) {
  my($data,$form) = @_;
  my($i,$j,$k,$a,$rec,$formdata,$h_bg,$val,$e);
  my($ip,$ipinfo,$com,$url);
  my $section_open = 0;


  form_get_defaults($form);
  $formdata=$form->{data};

  my $cls = $form->{cssclass} || 's-form';
  print "\n<div class=\"${cls}-outer\"";
  print " style=\"width:" . $form->{width} . "\"" if ($form->{width});
  print ">\n";

  for $i (0..$#{$formdata}) {
    $rec=$$formdata[$i];

    if ($form->{heading_bg}) { $h_bg=$form->{heading_bg}; }
    else { $h_bg=''; }

    next if ($rec->{hidden});
    if ($rec->{restricted}) {
	next unless ($rec->{restricted} eq $form->{mode});
    }
    if ($rec->{iff}) {
      $val=$data->{${$rec->{iff}}[0]};
      $e=${$rec->{iff}}[1];
      next unless ($val =~ /^($e)$/);
    }
    if ($rec->{iff2}) {
      $val=$data->{${$rec->{iff2}}[0]};
      $e=${$rec->{iff2}}[1];
      next unless ($val =~ /^($e)$/);
    }
    if ($rec->{'no_false'}) {
      $val=$data->{$rec->{tag}};
      next if ($val =~ /^(f|F|false|0)$/);
    }

    $val=$data->{$rec->{tag}};
    $val="\L$val" if ($rec->{conv} eq 'L');
    $val="\U$val" if ($rec->{conv} eq 'U');
    $val=${$rec->{enum}}{$val}  if ($rec->{type} eq 'enum');
    $val=localtime($val) if ($rec->{type} eq 'localtime');
    $val=gmtime($val) if ($rec->{type} eq 'gmtime');
    if ($rec->{tag} eq 'type' && $data->{type} == 4) {
	$val = ($data->{static_alias} || $data->{alias} == -1 ? 'Static ' : 'CNAME ') . $val;
    }

    if ($rec->{ftype} == 0) {
      print "</TABLE>\n" if $section_open;
      print "<TABLE class=\"$cls\">\n";
      $section_open = 1;
      print "<TR class=\"s-form__section\">",
            "<TH class=\"s-form__heading\" COLSPAN=2>", $rec->{name}, "</TH>",
            "</TR>\n";
      next;
    }
    unless ($section_open) {
      print "<TABLE class=\"$cls\">\n";
      $section_open = 1;
    }

    my $rowcls = $rec->{no_edit} ? 's-form__row is-readonly' : 's-form__row';
    print "<TR class=\"$rowcls\">\n";

    if ($rec->{ftype} == 1 || $rec->{ftype} == 101) {
      next if ($rec->{no_empty} && $val eq '');

      $val =~ s/\/32$// if ($rec->{type} eq 'ip');
      $val =~ s/\/128$// if ($rec->{type} eq 'ip');
      $val = $val . sprintf(" (0x%0" . $rec->{extrahex} . "x)", $val) if ($rec->{extrahex} and $val ne "");
      if ($rec->{type} eq 'expiration') {
	unless ($val > 0) {
	  $val = '<span class="s-form__hint">NO expiration date set</span>';
	} else {
	  $val = (time() > $val ? localtime($val) .
		  ' <span class="s-form__badge--danger">EXPIRED</span>' : localtime($val));
	}
      }

      #print Tr,td([$rec->{name},$data->{$rec->{tag}}]);
      if ($rec->{definfo}) {
	if ($val eq $rec->{definfo}[0]) {
	  $val='<span class="s-form__hint">' . encode_entities($rec->{definfo}[1]) . '</span>';
	}
      }
# If there is an URL, show it as a link, when requested. TVu
      if ($rec->{anchor}) { $val = url2link($val); }
      $val='&nbsp;' if ($val eq '');
      print "<TD class=\"s-form__label\"",
            ($form->{nwidth} ? " WIDTH=\"$form->{nwidth}\"" : ''),
            ">", $rec->{name}, "</TD>",
            "<TD class=\"s-form__value\">$val</TD>";
    } elsif ($rec->{ftype} == 2) {
      $a=$data->{$rec->{tag}};
      next if ($rec->{no_empty} && @{$a}<2);
      print td($rec->{name}),
            '<td><table class="s-form__multi">',
            '<tr class="s-list__head">';
      for $k (1..$rec->{fields}) {
	print "<TH>",encode_entities($$a[0][$k-1]),"</TH>";
      }
      print "</TR>";
      for $j (1..$#{$a}) {
	print "<TR>";
	for $k (1..$rec->{fields}) {
          my $len = defined $rec->{len} ? $rec->{len}[$k-1] : 0;
	  $val=$$a[$j][$k];
	  $val =~ s/\/32$// if ($rec->{type}[$k-1] eq 'ip');
	  $val =~ s/\/128$// if ($rec->{type}[$k-1] eq 'ip');
# Leading spaces on each line are processed before replacing newline characters.
	  $val =~ s/^( +)/'&nbsp;' x (length($1) * 2)/gem # 2020-07-30 TVu
	      if ($rec->{type}[$k-1] eq 'area');
	  $val =~ s/\n/<br>/g if ($rec->{type}[$k-1] eq 'area'); # 2020-07-30 TVu


          if ($len && $rec->{type}[$k-1] == 'enum' && exists $rec->{enum} && $rec->{enum}[$k-1]) {
            # tune width for enum field
            my $rec_enum = $rec->{enum}[$k-1];
            my $value_len = 0;
            for my $enum_key (%$rec_enum) {
              $value_len = length($rec_enum->{$enum_key}) if (length($rec_enum->{$enum_key}) > $value_len);
            }
            if (defined $rec_enum->{$val}) {
              $val = ($val eq $rec_enum->{$val}) ? $val : "$val $rec_enum->{$val}";
              $len = $len + 1 + $value_len;
            }
          }
	  
          $val='&nbsp;' if ($val eq '');
          if ($len) {
            # specified width
	    print "<TD style=\"max-width: ${len}ch; width: ${len}ch; overflow-wrap: anywhere; word-break: break-all;\">$val</TD>\n";
          }
          else {
            print td($val);
          }
	}
	print "</TR>";
      }
      if (@{$a} < 2) { print "<TR><TD>&nbsp;</TD></TR>"; }
      print "</TABLE></TD>";
    } elsif ($rec->{ftype} == 3) {
	  if ($rec->{ip_type_sensitive}) { # ****
	      $rec->{enum} = ip_policy_names($data->{net});
	      $val = $rec->{enum}->{$data->{ip_policy}};
	  }
      print "<TD WIDTH=\"",$form->{nwidth},"\">",$rec->{name},"</TD><TD>",
            "$val</TD>";
    } elsif ($rec->{ftype} == 4) {
      $val='&nbsp;' if ($val eq '');
      print "<TD class=\"s-form__label\" WIDTH=\"",$form->{nwidth},"\" TITLE=\"",$rec->{title},"\">",$rec->{name},"</TD>",
            "<TD class=\"s-form__value\">$val</TD>";
    } elsif ($rec->{ftype} == 5) {
      print td($rec->{name}),'<td><table class="s-form__multi">';
      $a=$data->{$rec->{tag}};
      for $j (1..$#{$a}) {
	#$com=$$a[$j][4];
	$ip=$$a[$j][1];
	$ip=~ s/\/\d{1,3}$//g;
	$ipinfo='';
	$ipinfo.=' (no reverse)' if ($$a[$j][2] ne 't' && $$a[$j][2] != 1);
	$ipinfo.=' (no A record)' if ($$a[$j][3] ne 't' && $$a[$j][3] != 1 and ip_is_ipv4($ip));
	$ipinfo.=' (no AAAA record)' if ($$a[$j][3] ne 't' && $$a[$j][3] != 1 and ip_is_ipv6($ip));
	print Tr(td($ip),td($ipinfo));
      }
      print "</TABLE></TD>";
    } elsif (($rec->{ftype} == 6) || ($rec->{ftype} ==7) ||
	     ($rec->{ftype} == 10)) {
      print td($rec->{name});
      if ($val > 0) {
	print "<TD>";
	print_mx_template($data->{mx_rec}) if ($rec->{ftype}==6);
	print_wks_template($data->{wks_rec}) if ($rec->{ftype}==7);
	print $data->{grp_rec}->{name} if ($rec->{ftype}==10);
	print "</TD>";
      } else { print td("&lt;Not selected&gt;"); }
    } elsif ($rec->{ftype} == 8) {
      $a=$data->{$rec->{tag}};
      $url=$form->{$rec->{tag}."_url"};
      next unless (defined $a);
      next unless (@{$a}>1);
      print td($rec->{name}),'<td><table class="s-form__multi"><tr>';
      #for $k (1..$rec->{fields}) { print "<TH>",$$a[0][$k-1],"</TH>";  }
      for $j (1..$#{$a}) {
	$k=' ';
	$k='&nbsp;(CNAME)' if ($$a[$j][3] eq '4' && $$a[$j][4] == 1);
	$k='&nbsp;(Static)' if ($$a[$j][3] eq '4' && $$a[$j][4] == -1);
	$k='&nbsp;(AREC)' if ($$a[$j][3] eq '7');
	print "<TR>",td("<a href=\"$url$$a[$j][1]\">".$$a[$j][2]."</a> "),
	          td($k),"</TR>";
      }
      print "</TABLE></TD>";
    } elsif ($rec->{ftype} == 9) {

#     $url=$form->{$rec->{tag}."_url"}.$data->{$rec->{idtag}};
#     print td($rec->{name}),td("<a href=\"$url\">$val</a>");

# Create link only if it points to something internal. 2020-09-02 TVu
      print td($rec->{name});
      if ($data->{$rec->{idtag}} =~ /^\d+$/) {
	  $url=$form->{$rec->{tag}."_url"}.$data->{$rec->{idtag}};
	  print td("<a href=\"$url\">$val</a>");
      } else {
	  print td($val);
      }

    } elsif ($rec->{ftype} == 11) {
      $a=$data->{$rec->{tag}};
      print td($rec->{name}),"<TD>";
      if (@{$a} > 1) {
	for $j (1..$#{$a}) {
	  print "$$a[$j][2] ";
	}
      } else {
	print "&lt;None&gt;";
      }
      print "</TD>";
    } elsif ($rec->{ftype} == 12) {
	print td($rec->{name}),
	      '<td><table class="s-form__multi">',
	      '<tr class="s-list__head">',
	      th(["<small>Type</small>", "<small>Op</small>",
		   "<small>Rule</small>", "<small>Comments</small>"]), '</tr>';
	$a=$data->{$rec->{tag}};
	for $j (1..$#{$a}) {
	    if ($$a[$j][1] == 0) { $val=$$a[$j][2]; }
	    elsif ($$a[$j][1] == 1) { $val=$$a[$j][8]; }
	    else { $val=$$a[$j][9]; }
	    print "<TR>",
	          td($aml_type_hash{$$a[$j][1]}.'&nbsp;'),
	          td($$a[$j][5]==1?'!':''),
	          td($val),td($$a[$j][6]),"</TR>";
	}

	if (@{$a} < 2) { print "<TR><TD>&nbsp;</TD></TR>"; }
	print "</TABLE></TD>";
    } elsif ($rec->{ftype} == 13) { # Textarea (show) 12 Apr 2017 TVu
      $a = $data->{$rec->{tag}};
      print td($rec->{name});
      my @tx;
      for $j (1..$#{$a}) {
	  push (@tx, '; ' . $$a[$j][2]) if ($$a[$j][2]); # Prserve comments.
	  push (@tx, $$a[$j][1]);
      }
      $a = join("\n", @tx);
      $a =~ s/\n/<br>\n/g;
      $a =~ s/^(\s+)/'&nbsp;' x (length($1) * 2)/emg; # Prserve indentation.
      print '<td class="s-form__value s-form__value--area">', $a, '</td>';
    } elsif ($rec->{ftype} == 14) { # Checkbox group (show)
      print td($rec->{name});

      # Check if there's a pre-formatted links version of this field
      my $links_tag = $rec->{tag} . '_links';
      if (exists $data->{$links_tag} && $data->{$links_tag}) {
        print "<TD>" . $data->{$links_tag} . "</TD>";
      } else {
        # Fall back to original display logic
        my $selected_ids = $data->{$rec->{tag}} || [];
        my $available = $data->{'available_catalogs'} || [];

        if (ref($selected_ids) eq 'ARRAY' && @{$selected_ids}) {
          my %sel_hash = map { $_ => 1 } @{$selected_ids};
          my @names;
          for my $cat (@{$available}) {
            if ($sel_hash{$cat->[0]}) {
              push @names, $cat->[1];
            }
          }
          if (@names) {
            print "<TD>" . join(", ", sort @names) . "</TD>";
          } else {
            print '<TD><span class="s-form__hint">None selected</span></TD>';
          }
        } else {
          print '<TD><span class="s-form__hint">None selected</span></TD>';
        }
      }
    } elsif ($rec->{ftype} == 15) { # Catalog group checkboxes (show)
      print td($rec->{name});
      my $member_groups = $data->{$rec->{tag}} || {};
      my $available = $data->{'available_catalogs'} || [];
      my $group_defs = $data->{'catalog_group_defs'} || {};

      if (ref($member_groups) eq 'HASH' && %{$member_groups}) {
        my @parts;
        # Build id-to-name mapping
        my %cat_names;
        for my $cat (@{$available}) {
          $cat_names{$cat->[0]} = $cat->[1];
        }
        for my $cat_id (sort { ($cat_names{$a} || '') cmp ($cat_names{$b} || '') }
                        keys %{$member_groups}) {
          my $cat_name = $cat_names{$cat_id} || "catalog#$cat_id";
          my @grps = @{$member_groups->{$cat_id}};
          push @parts, "<B>$cat_name:</B> " . join(', ', sort @grps) if @grps;
        }
        if (@parts) {
          print "<TD>" . join('<BR>', @parts) . "</TD>";
        } else {
          print '<TD><span class="s-form__hint">No groups assigned</span></TD>';
        }
      } else {
        print '<TD><span class="s-form__hint">No groups assigned</span></TD>';
      }
    } else {
      error("internal error (display_form)");
    }
    print "</TR>\n";
  }

  print "</TABLE>\n" if $section_open;
  print "</div>\n";
}

sub print_mx_template($) {
  my($rec)=@_;
  my($i,$l);

  return unless ($rec);
  print '<table class="s-list s-form__template">',
        '<tr class="s-list__head"><td colspan="2">', $rec->{name}, '</td></tr>';
  $l=$rec->{mx_l};
  for $i (1..$#{$l}) {
    print '<tr class="s-list__row">', td($$l[$i][1]), td($$l[$i][2]), '</tr>';
  }
  print "</table>";
}

sub print_wks_template($) {
  my($rec)=@_;
  my($i,$l);

  return unless ($rec);
  print '<table class="s-list s-form__template">',
        '<tr class="s-list__head"><td colspan="2">', $rec->{name}, '</td></tr>';
  $l=$rec->{wks_l};
  for $i (1..$#{$l}) {
    print '<tr class="s-list__row">', td($$l[$i][1]), td($$l[$i][2]), '</tr>';
  }
  print "</table>";
}


########################################################################
# display_dialog($msg,$dataq,$form,$hidden,$selfurl)
#
# displays standard OK/Cancel dialog using given form
#
sub display_dialog($$$$$) {
  my($msg,$data,$form,$hidden,$self_url) = @_;
  my(@f,$i);

  if (param('dialog_cancel')) {
    return -1;
  }
  elsif (param('dialog_ok')) {
    unless (form_check_form('DIALOG',$data,$form)) {
      return 1;
    }
    alert2("Invalid data in form!");
  }

  print '<div class="s-dialog">';
  print h2({-class=>'s-dialog__title'},$msg);
  print start_form(-method=>'POST',-action=>$self_url,-class=>'s-dialog__form');
  @f=split(',',$hidden);
  for $i (0..$#f) { print hidden($f[$i]); }
  form_magic('DIALOG',$data,$form);
  print '<div class="s-dialog__actions">',
        submit(-name=>'dialog_ok',    -value=>'OK',    -class=>'s-btn s-btn--primary'),
        submit(-name=>'dialog_cancel',-value=>'Cancel',-class=>'s-btn s-btn--secondary'),
        '</div>',
	end_form();
  print '</div>';
  return 0;
}

sub display_list($$$)
{
  my($header,$list,$offset) = @_;
  my($i,$j,$cols,$val);

  $offset = 0 unless ($offset > 0);
  $cols = $#{$header};
  # Zebra striping is done in CSS so data rows no longer carry an
  # alternating bgcolor= attribute.
  # data-sortable opts into the progressive-enhancement layer in
  # icons/sauron.js, which adds aria-sort + click handlers on the header
  # cells and bails out cleanly if the table is too large.
  print "<TABLE class=\"s-list\" data-sortable>\n",
        "<TR class=\"s-list__head\">";
  for $i (0..$cols) {
    print th(($$header[$i] ? ($$header[$i] =~ /</ ? $$header[$i] : encode_entities($$header[$i])) : ''));
  }
  print "</TR>\n";
  for $i (0..$#{$list}) {
    print "<TR class=\"s-list__row\">";
    for $j (0..$cols) {
      $val = $$list[$i][$offset+$j];
      if ($$header[$j] =~ /Date/) {
        $val = localtime($val)." " if ($val > 0);
      }
      if (defined $val && $val ne '' && $val !~ /<a\s/i) {
        $val = encode_entities($val);
      }
      print td(($val ne '' ? $val : '&nbsp;'));
    }
    print "</TR>\n";
  }
  print "</TABLE>\n";
}

########################################################################

sub alert1($) {
  my ($msg) = @_;
  print '<div class="s-alert s-alert--error" role="alert">',
        encode_entities($msg),
        "</div>\n";
}

sub alert2($) {
  my ($msg) = @_;
  print '<div class="s-alert s-alert--error s-alert--inline" role="alert">',
        encode_entities($msg),
        "</div>\n";
}

sub warning1($) {
  my ($msg) = @_;
  print '<div class="s-alert s-alert--warning" role="alert">',
        encode_entities($msg),
        "</div>\n";
}

sub success1($) {
  my ($msg) = @_;
  print '<div class="s-alert s-alert--success" role="alert">',
        encode_entities($msg),
        "</div>\n";
}

sub html_error($) {
  my ($msg) = @_;
  print header(), start_html("CGI: error"),
        '<div class="s-alert s-alert--error" role="alert">',
        'Error: ', encode_entities($msg),
        "</div>\n",
        end_html();
  exit;
}

sub html_error2($) {
  my ($msg) = @_;
  print '<div class="s-alert s-alert--error" role="alert">',
        'Error: ', encode_entities($msg),
        "</div>\n",
        end_html();
  exit;
}


1;
# eof
