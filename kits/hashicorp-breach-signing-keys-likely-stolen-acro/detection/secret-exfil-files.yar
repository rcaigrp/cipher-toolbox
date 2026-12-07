rule SecretExfilWorkflowScripts
{
  meta:
    description = "Detects workflow and script files that reference secret-like env vars and outbound network calls"
    author = "cipher"
    date = "2026-12-07"
  strings:
    $secrets = /secret|token|api_key|password|credential/i
    $net = /curl|wget|requests.post|fetch|http/i
    $exfil = /webhook.site|lhr.life|pastebin|requestbin|ngrok|burpcollaborator/i
  condition:
    $secrets and $net and ($exfil or 2 of ($net))
}

rule TerraformProviderAutoUpgrade
{
  meta:
    description = "Detects files that run terraform init with upgrade flag"
    author = "cipher"
    date = "2026-12-07"
  strings:
    $p = /terraform init/i
    $u = /-upgrade|auto.upgrade|latest/i
  condition:
    $p and $u
}
