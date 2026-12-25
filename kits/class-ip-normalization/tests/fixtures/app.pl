# FAKE test fixture: decision-key code pattern (defensive test only)
use Net::Netmask;
my $net = Net::Netmask->new("10.0.0.0/8");
if ($net->match($remote_ip)) { allow(); }
