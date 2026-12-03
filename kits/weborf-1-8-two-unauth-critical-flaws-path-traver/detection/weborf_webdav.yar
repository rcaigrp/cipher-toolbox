rule Weborf_Encoded_CRLF_Artifacts
{
  meta:
    description = "see README"
  strings:
    $a = "%0D%0A"
    $b = "%0d%0a"
  condition: any of them
}
rule Weborf_WebDAV_Traversal_Artifacts
{
  meta:
    description = "see README"
  strings:
    $a = "Destination:"
    $b = "../"
  condition: $a and $b
}
