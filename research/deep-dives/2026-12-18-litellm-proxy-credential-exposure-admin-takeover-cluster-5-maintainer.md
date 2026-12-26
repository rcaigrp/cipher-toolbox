<!-- dive, 2026-12-18 05:19 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · LiteLLM Proxy — credential-exposure + admin-takeover cluster (5 maintainer advisories, no CVE IDs)**

## What it is

Five advisories published by the LiteLLM maintainers on 2026-12-18 against **LiteLLM**, an open-source AI gateway that sits between an organisation's applications and its AI model providers. It holds provider API keys centrally and issues its own limited keys ("virtual keys") to callers. None of the five advisories carries a CVE identifier, so there is no NVD score, no KEV entry and no CVE number to cite.

What the article states, per advisory:

| Issue | Score (as stated) | Effect |
|---|---|---|
| Credential exposure | 9.9 (critical) | Any valid virtual key → attacker-controlled provider endpoint returns the configured provider API key; can also reach internal hosts and read process env (master key, DB URL, cloud credentials). "With the master key the caller has full admin access to the proxy." |
| Escalation chain (spend logs) | 8.8 | Untyped request fields written to spend logs → DB query manipulation → create a `proxy_admin` user + key → add a `custom_code` guardrail whose code escapes its sandbox and runs commands as the proxy process, exposing master key, salt key, DB URL, provider creds. "The access stays within the LiteLLM container." |
| Unauthenticated route | not stated in the material | Explicitly "not a separate vulnerability" — reaches the *same injection step* from a request that fails authentication. |
| Spend forgery | 8.2 (high) | A request rejected at auth can carry a caller-chosen guardrail cost, recorded as spend. With `litellm_settings.max_budget` set, forged spend can exceed it and the proxy then rejects model requests from **every** key including the master key, until reset or manual correction. Repeatable each budget period. |
| MCP discovery | 7.5 (high) | For an OAuth MCP server that relies on discovery, the proxy takes token and registration endpoints from the server's own discovery document without validating where they point — including on routes that need no LiteLLM key. |

Two advisories are rated critical at 9.9 and 9.8; the material names 9.9 for credential exposure but **does not state which advisory carries 9.8** — treat that as unattributed.

Root cause of the 9.9: the proxy **parses the request body twice** — once in authentication (to apply key restrictions) and once in the route handler. With a **form Content-Type header written in mixed case**, auth saw an empty body while the handler parsed the same body as JSON, so the field-rejection checks ran against nothing. Only routes that re-read the body in the handler were affected.

## Attack vector & preconditions

**Network:** remote, over the normal proxy API. **Auth:** for three of the five, *any* valid virtual key — including one scoped to a single model. No user interaction.

Chains, as described:

1. **Key → provider-key theft → total gateway takeover.** Lowest-privilege caller redirects a provider request to a host they control, receives the provider API key in the response; same primitive pivots to internal-only hosts and dumps process env → master key → full admin.
2. **Key → SQLi via spend logs → `proxy_admin` → `custom_code` guardrail → code execution in the container.** Requires a database **and default logging**. Blast radius stated as contained to the LiteLLM container.
3. **No key at all** (older versions) — the unauthenticated route to the same injection step. Closed earlier, in 1.108.21 and 1.111.1.
4. **Key → budget DoS.** Any caller can blackhole the whole gateway (including the master key) by forging spend against a configured `max_budget`. No database → not affected.
5. **Compromised/untrusted OAuth MCP server → SSRF with response readback**, including the cloud metadata address, potentially yielding the instance-role credentials. Needs an OAuth MCP server on the proxy that relies on discovery **and** that the attacker runs or has compromised.

The interesting property: a gateway that terminates your provider credentials turns a modest SSRF or a body-parsing differential into **credential theft**, not just data access. That's the amplification that makes this critical rather than high.

## Who is exposed

- LiteLLM proxy deployments anywhere below the four fixed releases on their branch: **1.108.33, 1.112.9, 1.113.7, 1.114.1** (public packages). The article gives no explicit affected-version ranges beyond that, and specifically notes **1.114.0 is inside the new affected range** despite an earlier advisory listing it as fixed.
- Proxies on **1.108.21 or 1.111.1** are only partly safe: those releases closed the no-key route only; the other four issues still apply.
- Conditional exposure: DB-backed proxy with default logging (escalation, spend forgery); any OAuth MCP server relying on discovery (MCP); `litellm_settings.max_budget` configured (severity of spend forgery jumps from bad accounting to full outage).
- Enterprise users on **v1.108.23-lts-enterprise.1**, **v1.112.1-enterprise.1** or a later private image already have the fixes; those tags are not public releases.

## Exploitation status

**Unknown.** The advisories do not state whether any of these have been exploited. There is no CVE, therefore no KEV listing and no public CVSS/NVD record to check. No public PoC is mentioned in the material.

Two historical facts from the same article set the tempo, and are **separate from today's issues**: in April a critical SQL injection in this proxy was exploited in the wild within roughly 36 hours of public disclosure, and in October a compromised release pipeline pushed a malicious LiteLLM version to public registries. Plan on the 36-hour clock.

## Vendor / company response

- Five advisories, same-day publication, after a **two-week embargo** on four of them during which the fix existed only in images from the project's **private registry**. That is a defensible embargo, but it means public-package users were exposed for two weeks while enterprise image users were not — a two-tier disclosure worth noting.
- The no-key route was fixed **earlier and separately** (1.108.21, 1.111.1) before the full set.
- **Patch-state hygiene failed once:** an earlier proxy advisory this week listed 1.114.0 as fixed, and 1.114.0 is itself in the affected range. Anyone who upgraded to it this week is still exposed and needs 1.114.1.
- Credit is given: jakored1 (credential exposure), shino-337 and ongteckwu (spend forgery), allenxdNZ (MCP), and "Paul with Claude, Anthropic" for the escalation chain and its no-key route. That last credit is itself a signal: an AI-assisted researcher producing an SQLi→admin→sandbox-escape chain in a widely deployed AI gateway.
- The advisories do **not** say whether upgrading revokes access already gained (e.g. an admin account created via the escalation). Assume it does not.

## Detection

Not supplied by the advisories — these are standard for this bug class plus what the article's mechanics imply. Table/field names will depend on your schema and version; adapt.

**1. Mixed-case Content-Type on proxy requests (the 9.9 differential).** Highest-signal, cheapest detector.
```
# access log / WAF: any Content-Type whose media type isn't all-lowercase
# look for e.g. "Application/json", "Form/JSON", "APPLICATION/JSON"
regex: 'content-type:\s*[^"\r\n]*[A-Z]'
```
Alert on any such request that also contains fields the caller should not be able to set (provider/base-URL-ish fields).

**2. Egress from the proxy container that isn't a provider.** The credential-exposure and MCP paths both require the proxy to make an outbound connection the attacker steers. Allowlist outbound from the gateway to known provider endpoints; alert on anything else, plus any attempt at RFC1918 / loopback / link-local (cloud metadata range). This one detector covers both SSRF paths and is the single best control here.

**3. New admin principals and keys.** Hunt for `proxy_admin` role users, and newly issued virtual keys, that do not correspond to a change ticket. Also any key created immediately after a burst of malformed requests.

**4. `custom_code` guardrails.** Inventory every guardrail of that type in the proxy config. If one exists and wasn't added by you, treat as compromise, not misconfiguration.

**5. Spend-record anomalies (spend forgery).** Query for spend recorded against requests that failed authentication, and for a proxy-wide budget being crossed with no corresponding successful traffic. Simultaneous budget-exhaustion rejections across all keys — including the master key — with no real usage is the signature.

**6. MCP discovery.** Dump the discovery documents of every registered MCP server and diff the advertised token/registration endpoints against an allowlist of hosts you control.

**7. Post-incident rotation trigger.** If any of 1–4 fires, treat master key, salt key, DB URL, provider API keys and the instance-role credentials as read.

## Mitigation & patching priority

**P0 — patch today.** Upgrade to 1.114.1 / 1.113.7 / 1.112.9 / 1.108.33 (public) or the enterprise private images noted above. Explicitly verify you are **not** on 1.114.0 and **not** on 1.108.21 / 1.111.1 thinking you're done.

**P0 — assume secret compromise, rotate.** Because the article says nothing about whether upgrading revokes gained access: rotate master key, salt key, DB URL/credentials, every provider API key the gateway holds, cloud instance credentials for the gateway's role, and reissue virtual keys. Audit for admin accounts and keys you did not create. Given the April precedent, do this before you finish the rollout, not after.

**P0 — remove `custom_code` guardrails** where you can. It is the step that turns DB access into code execution.

**If you cannot patch yet** (stopgaps the advisories offer, each with a cost):
- Credential exposure: reject requests whose Content-Type media type is not lowercase at the reverse proxy / load balancer in front of LiteLLM. Cheap, broad, low false-positive risk — but it is a header-shape filter, not a fix.
- Escalation chain + spend forgery: `disable_spend_logs = true` and `disable_error_logs = true`, and stop using `custom_code` guardrails. Cost: failed requests stop being recorded — you lose your auth-failure telemetry at exactly the moment you need it. Compensate with web-server/LB-level logging of 401/403s.
- MCP: set each OAuth MCP server's endpoints explicitly instead of relying on discovery; delete servers you don't run or trust.

**Structural (applies whether or not you patch):** egress allowlist for the gateway process; move provider keys and the master key out of process environment into a secrets manager with short-lived credentials; run the gateway with an instance role that has no blast radius; segment so the gateway's "internal-only" reachability is minimal.

## Researcher's take

**How bad:** the credential-exposure bug is the real one. The pattern — *middleware that authenticates against one parse of a request, handler that executes against another* — is a parser-differential class, and it converts the least privileged credential you have issued into your most privileged one. Combined with a gateway that is, by design, a credential vault with network reach into your cloud, a 9.9 with "any virtual key" as the precondition is not hype. The spend-log SQLi chain is worse on paper (unauth reach on older versions, then RCE) but the article scopes execution to inside the LiteLLM container, which caps it. The MCP item is a genuine second-order problem: it means anyone who can register or compromise an MCP server you trust can make your gateway speak to your metadata service.

The most under-appreciated item is the **8.2 spend forgery**: unauthenticated-ish, trivially repeatable, and it takes the whole gateway — including the admin key — offline on a budget timer. That's an attacker-controlled denial-of-service against your AI stack with no data theft at all.

**Version hygiene is a finding in itself.** An advisory that lists a version as fixed while that version sits inside the new affected range means automated patch verification will report "compliant" for a still-broken proxy. If you inventory AI infrastructure by reading advisory "fixed_in" fields, re-derive compliance from the actual installed version.

**What a bug hunter looks at next (same classes, likely siblings):**
- **Every route that re-reads the request body in the handler.** The article says only those were affected — the enumeration of that set is the whole attack surface for the differential, and it changes with every release.
- **Whether the body differential also bypasses non-field checks**: model scoping, team/key restrictions, guardrail enforcement, rate limits — anything auth-time that assumes it saw the real body.
- **Other untyped fields flowing into logs.** Spend logs were one sink; audit logs, error logs, telemetry and MCP registration metadata are the same shape of problem.
- **Every client-supplied URL the proxy will fetch**: custom provider base URLs, webhook/callback targets, MCP endpoints, health checks, model discovery. Same SSRF-to-credential primitive, different parameter.
- **The `custom_code` sandbox itself** — the advisory tells you to avoid it rather than proving it's contained. Test what the patch actually changed there.
- **Variant analysis across the AI-gateway class:** any product that terminates upstream model credentials and lets callers influence the upstream endpoint. Same design mistake, same fix needed: pinned egress and never returning upstream credentials in a response body.

**Negative-day:** no CVE IDs means the numbering is still to come; expect CVE assignments and NVD scores to appear later and re-key your tracking then. More usefully: the mixed-case Content-Type filter is a *header-normalisation* bug class that shows up in every framework that parses Content-Type by string comparison rather than by media-type grammar. Worth a hunt across your own ingress tiers today, independent of LiteLLM.

I can build this out into `kits/litellm-gateway-exposure/` — Sigma rules for the mixed-case Content-Type and spend-anomaly detectors, a Suricata egress rule for non-provider/SSRF destinations, a read-only exposure check (version + DB/logging + `max_budget` + `custom_code` + MCP discovery config), and a dry-run mitigation script for the LB header rule. Say the word and I'll build and test it locally.

---
