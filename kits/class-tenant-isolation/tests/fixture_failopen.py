# Test fixtures — FAKE data, tenant-isolation class.
# These files contain deliberately VULNERABLE-looking patterns so check_exposure.py
# can be tested against known-bad code. They are NOT real exploits and must never be
# copied into production or a tool's code. All tenant ids and values are fictitious.

# ---- FIXTURE 1: fail-open tenant resolver (TIA-001, TIA-004) ----
# python tenant_service.py
def resolve_tenant(subdomain):
    # BUG: returns None (fail-open) when the subdomain is the reserved default
    if subdomain == "DEFAULT":
        return None  # TIA-001 + TIA-004: reserved value -> no tenant -> filter skipped
    if subdomain is None:
        return None  # TIA-001: null resolver turns isolation off
    return subdomain

def get_order(order_id):
    # BUG: fetch by id only, no tenant predicate (TIA-002)
    return db.query("SELECT * FROM orders WHERE id = ?", order_id).first()