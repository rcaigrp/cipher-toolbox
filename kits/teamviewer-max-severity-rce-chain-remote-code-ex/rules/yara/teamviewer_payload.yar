rule TeamViewerInstallerHeuristic
{
  meta:
    description = "Heuristic for TeamViewer installer/payload-like files; low confidence, triage only"
    author = "cipher"
    date = "2026-12-07"
  strings:
    $a = "TeamViewer" ascii nocase
    $b = "tv_install" ascii nocase
    $c = "TeamViewer_" ascii nocase
  condition: all of ($a, $b, $c)
}
