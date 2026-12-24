// mgmt_plane_config_secrets.yar
// Finds plaintext credential material in management-plane configuration files.
// Complements the auth-class work: many mgmt-plane breaches start with a config
// read (ZeroLogon-adjacent recon, TFTP config disclosure advisories, static-file
// exposure in backup/SOAR products). Hash-shaped strings are flagged; this is a
// hunt aid, not proof of compromise. Use on backup images or config exports only.
rule mgmt_plane_config_plaintext_secret
{
    meta:
        description = "Plaintext-looking secret material in a management-plane config file"
        author = "cipher lab"
        date = "2026-12-16"
    strings:
        $kw1 = "password=" nocase
        $kw2 = "passwd=" nocase
        $kw3 = "secret_key" nocase
        $kw4 = "api_key=" nocase
        $kw5 = "privatekey" nocase
        $pem = "-----BEGIN" 
        $b64long = /[A-Za-z0-9+\/]{40,}={0,2}/
    condition:
        filesize < 5MB
        and ( $pem or (2 of ($kw*)) )
        and $b64long
}

rule mgmt_plane_backup_credential_blob
{
    meta:
        description = "Backup/backup-agent config embedding what look like cloud or service credentials"
        author = "cipher lab"
    strings:
        $s1 = "AKIA" ascii            // AWS access key id shape
        $s2 = "BEGIN RSA PRIVATE KEY" ascii
        $s3 = "BEGIN OPENSSH PRIVATE KEY" ascii
        $s4 = "credential" nocase
        $s5 = "vault" nocase
    condition:
        filesize < 2MB
        and ( $s1 or $s2 or $s3 )
        and ( $s4 or $s5 )
}