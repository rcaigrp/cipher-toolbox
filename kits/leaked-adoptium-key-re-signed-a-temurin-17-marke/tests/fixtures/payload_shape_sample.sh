#!/bin/sh
# TEST FIXTURE - NOT EXECUTABLE AS AN ATTACK - READ FIRST
#
# Purpose: exercise the shell-script shape that the YARA rule
# Adoptium_Jenkins_Payload_Shell_Script looks for (shebang at offset 0 plus
# base64 plus curl/wget plus a Jenkins/GPG reference), which the comment-only
# fixtures cannot provide.
#
# This file is a static indicator list written as a heredoc. It has no shebang
# of its own being interpreted as an attack, performs no network call, does no
# decoding, and contains no credentials. Every line is a comment or plain text.
#
# If you run it, it only prints the text below.
#
# Strings are quoted from the public write-ups on the 24 Dec 2026 Adoptium
# incident: payloads pushed to ci-jenkins-pipelines aimed at the Jenkins
# credentials API and the GPG signing machine, base64 stages, host 78.47.239.97
# reached with "Host: ci.adoptium.net".
#
#   base64   curl
#   JENKINS  GNUPGHOME  ADOPTIUM SECRETS

cat <<'FIXTURE'
target text: JENKINS creds API via /credentials/ and /scriptText
signing host env: GNUPGHOME
secret namespace: ADOPTIUM SECRETS
staging tool names quoted: base64, curl
FIXTURE
