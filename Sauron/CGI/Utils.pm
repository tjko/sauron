# Sauron::CGI::Utils.pm
#
# Copyright (c) Michal Kostenec <kostenec@civ.zcu.cz> 2013-2014.
# Copyright (c) Timo Kokkonen <tjko@iki.fi>  2003.
# $Id:$
#
package Sauron::CGI::Utils;
require Exporter;
use CGI qw/:standard *table/;
use Sauron::DB;
use Sauron::CGIutil;
use Sauron::BackEnd;
use Sauron::Util;
use Sauron::Sauron;
use Sauron::SetupIO;
use HTML::Entities;
use Digest::SHA ();
use strict;
use vars qw($VERSION @ISA @EXPORT);
use Sys::Syslog qw(:DEFAULT setlogsock);
eval { local $SIG{__WARN__} = sub {}; Sys::Syslog::setlogsock('unix') };
use open ':locale';

$VERSION = '$Id:$ ';

@ISA = qw(Exporter); # Inherit from Exporter
@EXPORT = qw(
	     chk_perms
	     check_perms
	     make_cookie
	     session_cookie
	     login_forward_params
	     csrf_set_session
	     csrf_token
	     csrf_link
	     csrf_check
	     navigation_request
	     csrf_drop_form_params
	     add_default_zones
	     run_ping_sweep
	     add_magic
	     delete_magic
	     edit_magic

	     %check_names_enum
	     %yes_no_enum
	     %boolean_enum
	     %host_types
	    );


our %check_names_enum;
our %yes_no_enum;
our %boolean_enum;
our %host_types;

%check_names_enum = (D=>'Default',W=>'Warn',F=>'Fail',I=>'Ignore');
%yes_no_enum = (D=>'Default',Y=>'Yes', N=>'No');
%boolean_enum = (f=>'No',t=>'Yes');
%host_types=(0=>'Any type',1=>'Host',2=>'Delegation',3=>'Plain MX',
	     4=>'Alias',5=>'Printer',6=>'Glue',7=>'AREC Alias',
       8=>'SRV',9=>'DHCP',10=>'Zone',11=>'SSHFP',
       12=>'TLSA',13=>'TXT',14=>'NAPTR',15=>'CAA',
	     101=>'Host reservation');


sub write2log{
  my $msg       = shift;
  my $filename  = File::Basename::basename($0);

  Sys::Syslog::openlog($filename, "cons,pid", "debug");
  Sys::Syslog::syslog("info", encode_str("$msg"));
  Sys::Syslog::closelog();
} # End of write2log



sub chk_perms($$$$) {
  my($state,$type,$rule,$quiet) = @_;
  my($i,$re,@n,$s,$e,$ip,$zid);

  my %perms = %main::perms;
  $state = \%main::state unless ($state);

  my $serverid = $state->{serverid};
  my $zoneid = $state->{zoneid};

  return 0 if ($state->{superuser} eq 'yes');

use Data::Dumper;
#alert2("-----$zoneid-----<br><pre>" . Dumper(%perms) . '</pre>');

  if ($type eq 'superuser') {
    return 1 if ($quiet);
    alert1("Access denied: administrator priviliges required.");
    return 1;
  }
  elsif ($type eq 'level') {
    return 0 if ($perms{alevel} >= $rule);
    alert1("Higher authorization level required") unless($quiet);
    return 1;
  }
  elsif ($type eq 'server') {
    return 0 if ($perms{server}->{$serverid} =~ /$rule/);
  }
  elsif ($type eq 'zone') {
    return 0 if ($main::SAURON_PRIVILEGE_MODE==0 &&
		 $perms{server}->{$serverid} =~ /$rule/);
    return 0 if ($perms{zone}->{$zoneid} =~ /$rule/);
  }
  elsif ($type eq 'host' || $type eq 'delhost') {
    return 0  if ($perms{server}->{$serverid} =~ /RW/);
    if ($perms{zone}->{$zoneid} =~ /RW/) {
      return 0 if (@{$perms{hostname}} == 0);

      for $i (0..$#{$perms{hostname}}) {
	$zid=$perms{hostname}[$i][0];
	next if ($zid != -1 && $zid != $zoneid);
	$re=$perms{hostname}[$i][1];
#	alert2("$zid $rule $re");
	return 0 if ($rule =~ /$re/);
      }

      if ($type eq 'delhost') {
       for $i (0..$#{$perms{delmask}}) {
	   $zid=$perms{delmask}[$i][0];
	   next if ($zid != -1 && $zid != $zoneid);
	   $re=$perms{delmask}[$i][1];
	   return 0 if ($rule =~ /$re/);
       }
      }
    }

    alert1("You are not authorized to modify this host record")
      unless ($quiet);
    return 1;
  }
  elsif ($type eq 'ip') {

    @n=keys %{$perms{net}};
    return 0  if (@n < 1 && @{$perms{ipmask}} < 1);
    $ip = new Net::IP($rule)->intip(); #print "<br>ip=$rule ($ip)";

    for $i (0..$#n) {
      $s= new Net::IP($perms{net}->{$n[$i]}[0])->intip();
      $e= new Net::IP($perms{net}->{$n[$i]}[1])->intip();
      if (($s > 0) && ($e > 0)) {
	#print "<br>$i $n[$i] $s,$e : $ip";
	return 0 if (($s <= $ip) && ($ip <= $e));
      }
    }

    for $i (0..$#{$perms{ipmask}}) {
	$re=$perms{ipmask}[$i];

	#print p,"regexp='$re' '$rule'";
	return 0 if (check_ipmask($re,$rule));
    }

    alert1("Invalid IP (IP is outsize allowed net(s))") unless ($quiet);
    return 1;
  }
  elsif ($type eq 'tmplmask') {
    for $i (0..$#{$perms{tmplmask}}) {
      $re=$perms{tmplmask}[$i];
      return 0 if ($rule =~ /$re/);
    }
    alert1("You are not authorized to modify this template") unless ($quiet);
    return 1;
  }
  elsif ($type eq 'grpmask') {
    for $i (0..$#{$perms{grpmask}}) {
      $re=$perms{grpmask}[$i];
      return 0 if ($rule =~ /$re/);
    }
    alert1("You are not authorized to modify this group") unless ($quiet);
    return 1;
  }
  elsif ($type eq 'hostflag') {
    # Record type privilege flags extend RW users, RWX on the zone
    # allows all record types.
    return 0 unless (chk_perms($state,'zone','RWX',1));
    return chk_perms($state,'zone','RW',$quiet) ||
           chk_perms($state,'flags',$rule,$quiet);
  }
  elsif ($type eq 'flags') {
    return 0 if ($perms{flags}->{$rule});
    alert1("You are not authorized to add/modify: $rule") unless ($quiet);
    return 1;
  }
  elsif ($type eq 'equal') {
    return 0 if ("$$rule[0]" eq "$$rule[1]");
    alert1("Your equal condition is not equal.") unless ($quiet);
    return 1;
  }
  alert1("Access to $type denied") unless ($quiet);
  return 1;
}

sub check_perms {
  my($type,$rule,$quiet) = @_;
  return chk_perms(\%main::state,$type,$rule,$quiet);
}

# login_forward_params()
#
# Returns hidden() fields for the request parameters that the login form
# (and the "Continue" button shown after a successful login) may pass on,
# so a link to a page in Sauron still leads there after logging in.
# Only navigation parameters are forwarded: menu, sub, type, sort,
# selected_zone, numeric record ids (id, *_id, session_sid, server_list),
# user_id (a username, see the Users plugin), lang (lab plugin), the zone
# list filter, the "Go to" buttons (foobar, list) and the read-only search and
# paging parameters of the browse and history pages. selected_zone and
# server_list switch the selected zone/server, as a link in the web UI does;
# they do not change data. Anything else in the request (form fields,
# *_confirm buttons...) is dropped, so a crafted login link cannot fill in
# and submit a form with the session of the user who logs in. The few sub=
# values that change data or run a command on a plain GET (AddDefaults,
# save, clear, Disable, Ping Sweep) are dropped too. (A search,
# bh_submit, is kept: it only saves the search in the session.)
# The same list decides which requests need the form token (csrf_check()):
# a request with anything else is a form submission.
my %login_no_forward_sub = map { $_ => 1 }
  ('AddDefaults', 'save', 'clear', 'Disable', 'Ping Sweep');

# _navigation_param($arg,$val) -> 1 if the parameter is a navigation
# parameter (see above), 0 if not
sub _navigation_param($$) {
  my($arg,$val) = @_;

  return 0 unless (defined $val);
  if ($arg =~ /\A(menu|sub|type|sort)\z/) {
    return 0 unless ($val =~ /\A[A-Za-z0-9_ ]{1,40}\z/);
    return 0 if ($arg eq 'sub' && $login_no_forward_sub{$val});
  }
  elsif ($arg =~ /\A(bh_[a-z_]+|lastsearch|history_[a-z]+)\z/) {
    return 0 if ($arg =~ /_(confirm|cancel)\z/);
    return 0 unless ($val =~ /\A[^\x00-\x1f\x7f]{0,255}\z/);
  }
  elsif ($arg eq 'selected_zone') {
    # '/' for RFC 2317 classless reverse zones (0/25.1.168.192.in-addr.arpa)
    return 0 unless ($val =~ /\A[A-Za-z0-9_.\/\-]{1,255}\z/);
  }
  elsif ($arg =~ /\A(select_filter|filter|foobar|list)\z/) {
    # zone list filter (Zones), "Go to"/"Show" buttons of GET forms whose
    # other fields are navigation (foobar), net list selection (list)
    return 0 unless ($val =~ /\A[^\x00-\x1f\x7f]{0,255}\z/);
  }
  elsif ($arg eq 'lang') {
    # language of the lab plugin page
    return 0 unless ($val =~ /\A[a-z]{2}\z/);
  }
  elsif ($arg eq 'user_id') {
    # a username (Login: show_user_info), as adduser allows them; the
    # login form refuses names over 255 characters
    return 0 unless ($val =~ /\A[A-Za-z0-9\-.\@]{1,255}\z/);
  }
  elsif ($arg =~ /\A(([a-z]+_)*id|session_sid|server_list)\z/) {
    return 0 unless ($val =~ /\A\d{1,10}\z/);
  }
  else {
    return 0;
  }
  return 1;
}

sub login_forward_params() {
  my($arg,$val,$out);

  $out='';
  foreach $arg (multi_param()) {
    $val = scalar(param($arg));
    next unless (_navigation_param($arg,$val));
    $out .= hidden(-name=>$arg,-value=>$val,-override=>1);
  }
  return $out;
}

# CSRF protection (svamberg/sauron#40)
#
# A request that carries anything but navigation parameters (a submitted
# form, a *_confirm button, a sub= value that acts at once) must carry
# the form token of the session: csrf_token, a hash of the session id. A
# page of another site can neither read the session cookie (HttpOnly) nor
# the token, so it cannot make the browser submit a Sauron form.
# Not covered: /logout and /login (path, no parameters) and switching the
# selected server/zone (selected_zone, server_list) are navigation and
# can be triggered by a link of another site; a GET form puts the token
# in the URL (the page sets Referrer-Policy: same-origin).
# Every form gets the token as a hidden field: end_form() of CGI.pm asks
# the CGI object for its extra hidden fields (get_fields()), which is
# extended here once.
my $csrf_token;
my $csrf_installed;

# csrf_set_session($session_id) -> token
# Sets the token of the session (undef: no token) for csrf_check() and
# for the forms printed from now on.
sub csrf_set_session($) {
  my($sid) = @_;

  $csrf_token = ($sid ? Digest::SHA::sha256_hex("sauron-csrf:$sid") : undef);
  unless ($csrf_installed++) {
    my $get_fields = \&CGI::get_fields;
    no warnings 'redefine';
    *CGI::get_fields = sub {
      my $self = shift;
      my @fields = $get_fields->($self, @_);
      push @fields, $self->CGI::hidden(-name=>'csrf_token',
				       -default=>$csrf_token, -override=>1)
	if (defined $csrf_token);
      return @fields;
    };
  }
  return $csrf_token;
}

# csrf_token() -> token of the current session, undef if there is none
sub csrf_token() {
  return $csrf_token;
}

# csrf_link($query) -> $query, with the form token added when it has more
# than navigation parameters (a link to sub=save and the like)
sub csrf_link($) {
  my($query) = @_;

  foreach my $pair (split(/&/, $query // '')) {
    next unless (length($pair));
    my($k,$v) = map { CGI::unescape($_) } split(/=/, $pair, 2);
    unless (_navigation_param($k, $v // '')) {
      return $query . (defined $csrf_token ? "&csrf_token=$csrf_token" : '');
    }
  }
  return $query;
}

# navigation_request() -> 1 if the request has only navigation
# parameters (and the token), 0 if not
sub navigation_request() {
  foreach my $arg (multi_param()) {
    next if ($arg eq 'csrf_token');
    my @vals = multi_param($arg);
    return 0 if (@vals != 1);
    return 0 unless (_navigation_param($arg,$vals[0]));
  }
  return 1;
}

# csrf_drop_form_params()
# Removes every parameter but the navigation ones from the request, so a
# refused request is served as the page it navigates to.
sub csrf_drop_form_params() {
  foreach my $arg (multi_param()) {
    my @vals = multi_param($arg);
    Delete($arg) unless (@vals == 1 && _navigation_param($arg,$vals[0]));
  }
}

# csrf_check() -> 1 if the request may be served as it is: it has only
# navigation parameters or the right token; 0 if not
sub csrf_check() {
  return 1 if (navigation_request());
  my $t = param('csrf_token');
  return 0 unless (defined $csrf_token && defined $t && !ref($t));
  # a token is 64 hex digits; anything else (also wide characters from
  # decoded UTF-8 input, which sha256_hex() dies on) is refused here
  return 0 unless ($t =~ /\A[0-9a-f]{64}\z/);
  # compare hashes: the time taken does not tell how much of $t is right
  return (Digest::SHA::sha256_hex($t) eq Digest::SHA::sha256_hex($csrf_token)
	  ? 1 : 0);
}

# session_cookie($path,$value,$expires)
#
# Builds the session cookie with the attributes every session cookie needs:
# HttpOnly (no access from JavaScript), SameSite=Lax (not sent with
# cross-site POST requests) and Secure when SAURON_SECURE_COOKIES is set.
sub session_cookie($$$) {
  my($path,$value,$expires) = @_;

  return cookie(-name=>"sauron-$main::SERVER_ID",-expires=>$expires,
		-value=>$value,-path=>$path,
		-httponly=>1,-samesite=>'Lax',
		-secure=>($main::SAURON_SECURE_COOKIES ? 1 :0));
}

sub make_cookie($$) {
  my($path,$ref) = @_;

  my($val,%state);
  my $remote_addr = $ENV{'REMOTE_ADDR'};

  # session id: 128 random bits from the kernel CSPRNG (utmp.cookie is
  # CHAR(32)); the client has no say in any part of it
  $val = random_hex(16);
  unless ($val) {
    logmsg("err","cannot read /dev/urandom for a session id");
    html_error("Cannot create session");
  }

  undef %state;
  $state{auth}='no';
  #$state{'host'}=remote_host();
  $state{addr}=($remote_addr ? $remote_addr : '0.0.0.0');
  save_state($val,\%state);
  $$ref=$val;
  return session_cookie($path,$val,'+7d');
}




sub add_default_zones($$) {
  my($serverid,$verbose) = @_;

  my($id,%zone,%host);

  %zone=(name=>'localhost',type=>'M',comment=>'Default zone', reverse=>'f',server=>$serverid,
     ns=>[[0,'localhost.','']],ip=>[[0,'::1','t','t',''],[0,'127.0.0.1','t','t','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'127.in-addr.arpa',type=>'M',comment=>'Default zone', reverse=>'t',server=>$serverid,
    ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'0.in-addr.arpa',type=>'M',comment=>'Default zone', reverse=>'t',server=>$serverid,
    ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'255.in-addr.arpa',type=>'M',comment=>'Default zone', reverse=>'t',server=>$serverid,
    ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa',type=>'M', comment=>'Default zone', reverse=>'t',server=>$serverid,
    ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'d.f.ip6.arpa',type=>'M',comment=>'Default zone',reverse=>'t',server=>$serverid,ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'8.e.f.ip6.arpa',type=>'M',comment=>'Default zone',reverse=>'t',server=>$serverid,ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'9.e.f.ip6.arpa',type=>'M',comment=>'Default zone',reverse=>'t',server=>$serverid,ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'a.e.f.ip6.arpa',type=>'M',comment=>'Default zone',reverse=>'t',server=>$serverid,ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

  %zone=(name=>'b.e.f.ip6.arpa',type=>'M',comment=>'Default zone',reverse=>'t',server=>$serverid,ns=>[[0,'localhost.','']]);
  print "Adding zone: $zone{name}...";
  if (($id=add_zone(\%zone)) < 0) {
    print "failed (zone already exists? $id)\n";
  } else {
    print "OK (id=$id)\n";
  }

}




sub run_ping_sweep($$$)
{
  my($iplist,$resulthash,$user) = @_;
  my($i,$r,$ip);
  my($nmap_file,$nmap_log);

  undef %{$resulthash};

  unless (-d $main::SAURON_NMAP_TMPDIR && -w $main::SAURON_NMAP_TMPDIR) {
    logmsg("notice","SAURON_NMAP_TMPDIR misconfigured");
    return -1;
  }
  $nmap_file = "$main::SAURON_NMAP_TMPDIR/nmap-$$.input";
  $nmap_log = "$main::SAURON_NMAP_TMPDIR/nmap-$$.log";

  # print h3("Please wait...Running Ping sweep.");
  logmsg("notice","running nmap (ping sweep): $user");

  unless (open(FILE,">$nmap_file")) {
    logmsg("notice","cannot write tmp file for nmap: $nmap_file");
    return -2;
  }
  for $i (0..$#{$iplist}) {
    $ip=$$iplist[$i];
    next unless (is_cidr($ip));
    print FILE "$ip\n";
  }
  close(FILE);

  $main::SAURON_NMAP_ARGS = '-n -sP' unless ($main::SAURON_NMAP_ARGS);
  $r = run_command_quiet($main::SAURON_NMAP_PROG,
			 [split(/\s+/,$main::SAURON_NMAP_ARGS),
			 '-oG',$nmap_log,'-iL',$nmap_file],
			 $main::SAURON_NMAP_TIMEOUT);
  unlink($nmap_file);
  unless ($r == 0) {
    return 1 if (($r & 255) == 14);
    return -3;
  }

  unless (open(FILE,"$nmap_log")) {
    logmsg("notice","failed to read nmap output file: $nmap_log");
    return -4;
  }

  while (<FILE>) {
    next if (/^\#/);
    next unless (/^\s*Host:\s+(\d+\.\d+\.\d+\.\d+)\s.*(Status:\s+(\S+))/);
    $resulthash->{$1}=$3;
  }
  close(FILE);
  unlink($nmap_log);

  return 0;
}



sub edit_magic($$$$$$$) {
  my($prefix,$name,$menu,$form,$get_func,$update_func,$id) = @_;
  my(%h,$res);
  my $selfurl = script_name() . path_info();

  if (($id eq '') || ($id < 1)) {
    alert1("$name id not specified.");
    return -1;
  }

  if (param($prefix . '_cancel') ne '') {
    warning1("No changes made to $name record.");
    return 2;
  }

  if (param($prefix . '_submit') ne '') {
    if(&$get_func($id,\%h) < 0) {
      alert1("Cannot find $name record anymore! ($id).");
      return -2;
    }
    unless (($res=form_check_form($prefix,\%h,$form))) {
      $res=&$update_func(\%h);
      if ($res < 0) {
        my $dbmsg = db_lasterrormsg();
        my $detail = ($dbmsg && $dbmsg ne '') ? $dbmsg : "result code=$res";
        alert1("$name record update failed: $detail");
      } else {
	success1("$name record successfully updated");
	#&$get_func($id,\%h);
	#display_form(\%h,$form);
	return 1;
      }
    } else {
      alert1("Invalid data in form!");
    }
  }

  unless (param($prefix . '_re_edit') eq '1') {
    if (&$get_func($id,\%h)) {
      alert1("Cannot get $name record (id=$id).");
      return -3;
    }
  }

  print h2("Edit $name:"),p,
          start_form(-method=>'POST',-action=>$selfurl),
          hidden('menu',$menu),hidden('sub','Edit');
  form_magic($prefix,\%h,$form);
  print submit(-name=>$prefix . '_submit',-value=>'Apply'), "  ",
        submit(-name=>$prefix . '_cancel',-value=>'Cancel'),
        end_form;

  return 0;
}

sub add_magic($$$$$$) {
  my($prefix,$name,$menu,$form,$add_func,$data) = @_;
  my(%h,$res);
  my $selfurl = script_name() . path_info();

  if (param($prefix . '_cancel')) {
    alert1("$name record not created.");
    return -1;
  }

  if (param($prefix . '_submit') ne '') {
    unless (($res=form_check_form($prefix,$data,$form))) {
      $res=&$add_func($data);
      if ($res < 0) {
        my $dbmsg = db_lasterrormsg();
        my $detail = ($dbmsg && $dbmsg ne '') ? $dbmsg : "result code=$res";
        alert1("Adding $name record failed: $detail");
      } else {
	success1("$name record successfully added");
	return $res;
      }
    } else {
      alert1("Invalid data in form!");
    }
  }

  print h2("New $name:"),p,
          start_form(-method=>'POST',-action=>$selfurl),
          hidden('menu',$menu),hidden('sub',$prefix);
  form_magic($prefix,$data,$form);
  print submit(-name=>$prefix . '_submit',-value=>"Create $name")," ",
        submit(-name=>$prefix . '_cancel',-value=>"Cancel"),end_form;
  return 0;
}

sub delete_magic($$$$$$$;$) {
  my($prefix,$name,$menu,$form,$get_func,$del_func,$id,$error_func) = @_;
  my(%h,$res);
  my $selfurl = script_name() . path_info();

  if (($id eq '') || ($id < 1)) {
    alert1("$name id not specified.");
    return -1;
  }

  if (param($prefix . '_cancel') ne '') {
    alert1("$name record not deleted.");
    return 2;
  }

  if (param($prefix . '_confirm') ne '') {
    if(&$get_func($id,\%h) < 0) {
      alert1("Cannot find $name record anymore! ($id).");
      return -2;
    }

    $res=&$del_func($id);
    if ($res < 0) {
      my $detail;
      if ($error_func) {
        my $msg = &$error_func($res);
        $detail = $msg if (defined $msg && $msg ne '');
      }
      unless (defined $detail) {
        my $dbmsg = db_lasterrormsg();
        $detail = ($dbmsg && $dbmsg ne '') ? $dbmsg : "result code=$res";
      }
      alert1("$name record delete failed: $detail");
      return -10;
    } else {
      success1("$name record successfully deleted");
      return 1;
    }
  }


  if (&$get_func($id,\%h)) {
    alert1("Cannot get $name record (id=$id).");
    return -3;
  }

  print h2("Delete $name:");
  display_form(\%h,$form);
  print start_form(-method=>'POST',-action=>$selfurl),
          hidden('menu',$menu),hidden('sub','Delete'),
          hidden('select_ip', scalar(param('select_ip'))),
          hidden($prefix . "_id",$id);
  print submit(-name=>$prefix . '_confirm',-value=>'Delete'),"  ",
        submit(-name=>$prefix . '_cancel',-value=>'Cancel'),end_form;
  return 0;
}




1;
# eof
