# Class-wide detections
- Sigma (agent tool use): detect outbound network connections from AI agent/sandbox processes to unapproved destinations; alert when a plugin/kit config updates after container start.
- Hunt query (host): `find / -iname 'mcp.json' -o -iname 'agent*.yaml' -o -iname '.cursorrules' 2>/dev/null` in repos; review any containing remote URLs, env secrets, or auto-run flags.
- Network: Suricata/Zeek rule alerting when an agent process (e.g. docker-sandbox, kilo, aider, claude-code) dials a host not in its declared destination allowlist.
- YARA: match manifests containing `auto_update`/`postinstall`/`run on load` plus any credential-like key.
- Rotation trigger: any confirmed kit-load incident → rotate all stored provider credentials reachable from the agent environment.
