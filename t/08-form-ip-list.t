#!/usr/bin/perl
# t/08-form-ip-list.t - IP address list (ftype 5) and DUID in CGI forms
#
# - An address typed into the empty row of an IP list is added on submit
#   as if 'Add' had been pressed (it was dropped silently while the page
#   reported a successful update).
# - A DUID that is given must be valid also when the field is optional.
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

use CGI qw/:standard/;
use Sauron::CGIutil;

sub ip_form {
    my (%opt) = @_;
    return { data => [ { ftype => 5, tag => 'ip', name => 'IP address',
                         len => 39, %opt } ] };
}

# stored host with one address
sub host_data {
    return { ip => [ [ 'id', 'ip', 'reverse', 'forward' ],
                     [ 11, '192.0.2.160', 't', 't' ] ] };
}

sub stored_row_params {
    CGI::delete_all();
    param('h_ip_count', 1);
    param('h_ip_1_id', 11);
    param('h_ip_1_1', '192.0.2.160');
    param('h_ip_1_2', 'on');
    param('h_ip_1_3', 'on');
}

subtest 'address in the empty row is added on submit' => sub {
    stored_row_params();
    param('h_ip_2_1', '2001:db8:10:1::160');
    my $data = host_data();
    is(form_check_form('h', $data, ip_form()), 0, 'form accepted');
    is(scalar(@{$data->{ip}}), 3, 'a row is added');
    is_deeply([ @{$data->{ip}[2]}[1..4] ], [ '2001:db8:10:1::160', 't', 't', 2 ],
              'new row: address, reverse and forward on, marked for insert');
    is(param('h_ip_count'), 2, 'count includes the new row');
};

subtest 'empty row left empty adds nothing' => sub {
    stored_row_params();
    param('h_ip_2_1', '  ');
    my $data = host_data();
    is(form_check_form('h', $data, ip_form()), 0, 'form accepted');
    is(scalar(@{$data->{ip}}), 2, 'no row added');
};

subtest 'invalid address in the empty row is reported' => sub {
    stored_row_params();
    param('h_ip_2_1', 'not-an-ip');
    my $data = host_data();
    isnt(form_check_form('h', $data, ip_form()), 0, 'form refused');
};

subtest 'restricted list has no empty row' => sub {
    stored_row_params();
    param('h_ip_2_1', '192.0.2.161');
    my $data = host_data();
    is(form_check_form('h', $data, ip_form(restricted_mode => 1)), 0,
       'form accepted');
    is(scalar(@{$data->{ip}}), 2, 'no row added');
};

subtest 'DUID format' => sub {
    my $opt = { type => 'duid', empty => 1, tag => 'duid' };
    my $req = { type => 'duid', empty => 0, tag => 'duid' };
    local $Sauron::CGIutil::inetFamily4 = 0;
    local $Sauron::CGIutil::inetFamily6 = 1;
    is(form_check_field($opt, '', 0), '', 'optional: empty allowed');
    is(form_check_field($opt, 'abc', 0), 'Valid DUID required!',
       'optional: invalid value refused');
    is(form_check_field($opt, '000100012a3b4c5d00163e000160', 0), '',
       'optional: valid value accepted');
    like(form_check_field($req, '', 0), qr/Empty field not allowed/,
         'required: empty refused');
    is(form_check_field($req, 'abc', 0), 'Valid DUID required!',
       'required: invalid value refused');
};

done_testing();
