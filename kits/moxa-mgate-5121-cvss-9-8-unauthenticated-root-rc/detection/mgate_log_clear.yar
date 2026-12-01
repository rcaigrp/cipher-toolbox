rule MGate5121_LogClear_Diff_Action
{
    meta:
        description = "Detects payloads targeting the Moxa MGate 5121 local-log clear diff action"
        author = "cipher"
        date = "2026-12-01"
    strings:
        $a = "log/clear" ascii nocase
        $b = "diff" ascii nocase
    condition:
        $a and $b
}
