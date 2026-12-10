# t/lib/SauronCGIRun.pm - run cgi/sauron.cgi as a CGI subprocess in tests
#
#   my $out = cgi_request(cookie => 'sauron-X=abc...', method => 'POST',
#                         param => { login => 'yes', ... }, path => '/login',
#                         token => 1);
#
# token => 1 adds the form token (csrf_token) of the session in the cookie,
# as every form of the web UI does. addr => '192.0.2.1' sets REMOTE_ADDR
# (default 127.0.0.1). Returns the raw output (headers and
# page). cookie_of($out) gives the "sauron-<id>=<hex>" of a Set-Cookie.
#
package SauronCGIRun;
use strict;
use warnings;
use FindBin;
use File::Temp ();
use Digest::SHA ();
use Exporter 'import';
our @EXPORT = qw(cgi_request cookie_of csrf_token_of);

my $root = "$FindBin::Bin/..";
my $cgi  = "$root/cgi/sauron.cgi";

sub _enc {
    my ($s) = @_;
    $s =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

# token of the session in a "sauron-<id>=<hex>" cookie
sub csrf_token_of {
    my ($cookie) = @_;
    my ($hex) = ($cookie // '') =~ /=([0-9A-Fa-f]+)$/ or return '';
    return Digest::SHA::sha256_hex("sauron-csrf:$hex");
}

sub cookie_of {
    my ($out) = @_;
    my ($c) = ($out // '') =~ /^Set-Cookie:\s*(sauron-[^=;\s]+=[0-9A-Fa-f]+)/mi;
    return $c;
}

sub cgi_request {
    my (%a) = @_;
    my %param  = %{ $a{param} || {} };
    my $method = uc($a{method} || 'GET');
    $param{csrf_token} = csrf_token_of($a{cookie}) if ($a{token});
    my $data = join('&', map { _enc($_) . '=' . _enc($param{$_}) }
                         sort keys %param);

    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    local $ENV{REQUEST_METHOD}    = $method;
    local $ENV{QUERY_STRING}      = ($method eq 'GET' ? $data : '');
    local $ENV{CONTENT_TYPE}      = 'application/x-www-form-urlencoded';
    local $ENV{CONTENT_LENGTH}    = ($method eq 'POST' ? length($data) : 0);
    local $ENV{PATH_INFO}         = $a{path} // '';
    local $ENV{HTTP_COOKIE}       = $a{cookie} // '';
    local $ENV{REMOTE_ADDR}       = $a{addr} // '127.0.0.1';
    local $ENV{SCRIPT_NAME}       = '/cgi-bin/sauron.cgi';
    local $ENV{SERVER_NAME}       = 'localhost';
    local $ENV{SERVER_PORT}       = '80';

    # the POST body comes on standard input of the CGI
    my $body = File::Temp->new;
    print $body ($method eq 'POST' ? $data : '');
    close($body);
    open(my $saved_in, '<&', \*STDIN) or die "Cannot dup STDIN: $!";
    open(STDIN, '<', $body->filename) or die "Cannot open POST body: $!";

    # Load the script with 'do': run directly, its shebang (-I/opt/sauron)
    # would put an installed tree before the one under test in @INC.
    my $pid = open(my $fh, '-|', $^X, '-e',
                   'unshift @INC, shift; $0 = shift; do $0; die $@ if $@;',
                   $root, $cgi);
    open(STDIN, '<&', $saved_in) or die "Cannot restore STDIN: $!";
    die "Cannot run $cgi: $!" unless ($pid);
    local $/;
    my $out = <$fh>;
    close($fh);
    return $out // '';
}

1;
