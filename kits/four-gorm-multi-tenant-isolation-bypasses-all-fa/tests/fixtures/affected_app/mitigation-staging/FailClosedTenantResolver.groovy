// Deny-by-default tenant resolution for Grails (mitigation staging file).
// CVE-2026-113467 / -113635: tenant ids "DEFAULT"/"default" and null resolver
// results were treated as "no tenant" -> filter disabled (fail-open).
// Wrap or replace your TenantResolver so any unresolved/ambiguous tenant FAILS.
// Review before use; this is a template, not a drop-in guarantee.

import grails.plugins.tenant.TenantResolver

class FailClosedTenantResolver implements TenantResolver {

    // Tenant id values that GORM (affected versions) treated as "no tenant".
    private static final Set<String> SENTINELS = ["DEFAULT", "default", "null", "all"] as Set

    String resolveTenantId(HttpServletRequest request) {
        // 1. Only accept a tenant from an explicit, validated source
        //    (your session/user object, a signed header, or the resolver you use).
        def raw = null // TODO: replace with your real resolution, e.g.
                       // request.getSession()?.getAttribute("tenantId")
        if (raw == null) {
            // 2. Fail CLOSED: reject the request instead of running unfiltered.
            response.sendError(403, "No tenant resolved for this request")
            return null   // combined with the 403 above; do not rely on null alone
        }
        String tenant = raw.toString()
        // 3. Reject sentinel values that collide with connection-source names.
        if (SENTINELS.contains(tenant)) {
            response.sendError(400, "Invalid tenant id")
            return null
        }
        // 4. Whitelist: only continue for known tenant ids.
        if (!knownTenant(tenant)) {
            response.sendError(400, "Unknown tenant")
            return null
        }
        return tenant
    }

    private boolean knownTenant(String t) {
        // TODO: check against your tenant table / cache. Must be explicit.
        return false
    }
}
