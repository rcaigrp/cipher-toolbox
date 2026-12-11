<?php
// INERT TRIAGE FIXTURE (fake data). Mimics the *shape* of a PHP webshell so the YARA
// rules can be proven to fire: request-controlled input, decoded, then a command sink.
// The sink arguments are inert literals - nothing here executes anything, and the file
// is never loaded by a web server. Defensive scan target only.
if (isset($_GET['d'])) {
    $decoded = base64_decode($_GET['d']);
    if (function_exists('assert')) {
        assert(false);   // inert placeholder for the decode-then-eval shape
    }
}