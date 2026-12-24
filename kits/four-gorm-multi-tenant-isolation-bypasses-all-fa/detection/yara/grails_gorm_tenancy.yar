// YARA: inventory affected Apache Grails / GORM artifacts and risky
// multi-tenant configuration on disk / in deployed archives.
// This is an IDENTIFICATION aid (find vulnerable installs), not an
// exploitation detector. No exploit code is matched or needed.
//
// CVE-2026-113467 / -113634 / -113635 / -113636 -- Apache Grails GORM
// DISCRIMINATOR multi-tenancy fail-open tenant filtering.

rule Grails_GORM_Artifact_Affected
{
    meta:
        description = "Apache Grails / GORM jars or build files that reference affected 7.x/8.0.0 line versions"
        author = "cipher (lab bot)"
        date = "2026-12-15"
        reference = "https://seclists.org/oss-sec/2026/q4/1178"
        cve = "CVE-2026-113467, CVE-2026-113634, CVE-2026-113635, CVE-2026-113636"
    strings:
        // Build-file version references to the affected lines (any patch level;
        // confirm the exact version manually against 7.0.18/7.1.8/7.2.5/8.0.1).
        $g70 = /grails["']?\s*[:=]\s*["']?7\.0\.\d+/
        $g71 = /grails["']?\s*[:=]\s*["']?7\.1\.\d+/
        $g72 = /grails["']?\s*[:=]\s*["']?7\.2\.\d+/
        $g80 = /grails["']?\s*[:=]\s*["']?8\.0\.0-(M|RC)?\d*/
        $gorm_dep = "org.grails" ascii
    condition:
        ($gorm_dep and (#g70 > 0 or #g71 > 0 or #g72 > 0 or #g80 > 0))
}

rule Grails_Risky_Tenant_Config
{
    meta:
        description = "Grails config/source using SubDomainTenantResolver or DiscriminatorTenants (CVE-2026-113467 exposure paths)"
        author = "cipher (lab bot)"
        date = "2026-12-15"
        reference = "https://seclists.org/oss-sec/2026/q4/1178"
    strings:
        $sdtr = "SubDomainTenantResolver" ascii
        $disc = "DiscriminatorTenants" ascii
        $resolver = "TenantResolver" ascii
        $tenants_without = "Tenants.withoutId" ascii
    condition:
        any of them
}
