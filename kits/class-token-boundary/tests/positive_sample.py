# Fake test fixture only. No real credentials, no network.
class SessionManager:
    def build_session_scope(self, user_id: str, agent_id: str) -> str:
        return f"{user_id}:{agent_id}"  # delimiter join -> re-parse confusion risk

    def legacy_tenant_key(self, a, b, c):
        return "%s|%s|%s" % (a, b, c)

    def cache_key(self, tenant_id, api_key):
        return f"{tenant_id}:{api_key}"
