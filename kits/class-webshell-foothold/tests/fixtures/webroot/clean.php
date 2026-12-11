<?php
// Clean file: served-script extension, no decoding step, no exec sink, no request params.
// Used as the negative control - it must NOT match any YARA rule.
function render($name) {
    return '<p>Hello, ' . htmlspecialchars($name) . '</p>';
}
echo render('world');