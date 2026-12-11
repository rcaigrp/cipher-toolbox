<?php
// Benign-but-obfuscation-shaped file: the honest case. It uses gzinflate + strrev +
// pack, three of the Obfuscation_Helpers strings, so the rule matches it. That is the
// documented false-positive behaviour; this fixture pins it down so a later edit that
// quietly breaks (or over-tightens) the rule is noticed.
$parts = ['th', 'is ', 'is ', 'benign'];
$built = implode('', $parts);
$packed = pack('C*', 65, 66, 67);
$reversed = strrev($built);
$blob = gzinflate($packed);
echo $reversed, $blob;