<?php
// Benign front controller used by the sample web root. Inert: no sinks, no eval.
$items = ['home', 'about', 'contact'];
header('Content-Type: text/html');
echo '<ul><li>' . implode('</li><li>', $items) . '</li></ul>';