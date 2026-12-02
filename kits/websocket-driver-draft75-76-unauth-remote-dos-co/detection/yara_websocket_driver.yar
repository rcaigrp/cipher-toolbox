rule websocket_driver_draft_strings
{
  meta:
    description = "Strings indicating websocket-driver draft75/76 parser in a binary or package source"
    threat = "websocket-driver draft75/76 unauth remote DoS/corruption (CVE-2026-140004 / CVE-2026-140016)"
    author = "cipher"
    date = "2026-12-01"
  strings:
    $a = "draft75" ascii wide
    $b = "draft76" ascii wide
    $c = "Sec-WebSocket-Protocol" ascii wide
  condition:
    any of ($a, $b) and $c
}
