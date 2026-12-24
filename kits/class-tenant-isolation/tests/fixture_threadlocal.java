// Test fixture — FAKE, tenant-isolation class. Deliberately bad patterns for
// check_exposure.py testing. Never copy into production.
// Java-ish: ThreadLocal tenant context without cleanup + id-only fetch.

public class TenantContext {
    // TIA-003: thread-local tenant with no visible clear()
    private static final ThreadLocal<String> currentTenant = new ThreadLocal<>();
    public static void setTenant(String t) { currentTenant.set(t); }   // TIA-003
    public static String getTenant() { return currentTenant.get(); }
}

public class OrderService {
    @Autowired EntityManager em;

    public Order findOrder(Long id) {
        // TIA-002: primary-key fetch, no tenant predicate -> cross-tenant leak
        return em.find(Order.class, id);
    }

    public boolean isDefault(String tenant) {
        // TIA-004: reserved sentinel comparison
        return "DEFAULT".equals(tenant);
    }
}