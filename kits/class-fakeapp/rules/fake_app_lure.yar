rule fake_app_download_page_lure
{
  meta:
    description = "Heuristic: domain resembling an official-store download page lure"
    author = "cipher"
    date = "2026-12-05"
  strings:
    $b1 = /(google|play|apple|microsoft|adobe|chrome|spotify|roblox|discord)/i
    $d1 = /(download|update|install|setup|free[- ]?app)/i
    $hyphen = "-"
  condition:
    $b1 and $d1 and $hyphen
}
