rule ssh_bot_go_client {
  meta: description="Go-based SSH client (typical SSH guessing bot)"
  strings:
    $s = "SSH-2.0-Go"
  condition: $s
}
