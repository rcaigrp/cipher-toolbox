<!-- dive, 2026-11-30 05:36 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GHSA-cfvg-5q96-8mhm — RabbitMQ management-plugin OAuth2 token-minting flaw**

**What it is**
A critical flaw in the RabbitMQ message broker, tracked as GHSA-cfvg-5q96-8mhm (CVE assignment pending), rated Critical (9.1 CVSS) by the project. Anonymous callers who can reach the management port can mint privileged access tokens without credentials on deployments using the management plugin's OAuth2 login. The flaw sits in a proxy added to the 4.3 line (arrived in 4.3.3, July) that forwards token requests from the login flow to the identity provider. In affected versions the proxy answers callers who never authenticated, adds the broker's stored client secret to requests lacking one, and passes the requested scope through unchanged — so the broker acts as its own OAuth2 client and requests a signed token with whatever scopes the provider grants. Demonstrated (by researcher shanz0ng) on the official RabbitMQ 4.4.0 management Docker image: mint a token with no credentials, confirm it carries administrator rights, create a persistent administrator account, log in over AMQP with the same token. An AMQP-accepted token reaches the broker's queues and messages across all virtual hosts, not just the management interface.

**Attack vector & preconditions**
- Network: unauthenticated, remote, against the management plugin's port. No credentials, no user interaction.
- Preconditions: management and OAuth2 plugins both enabled and a client secret configured (documented OAuth2 setup).
- Scope: 4.3.3+ (proxy introduced in 4.3.3, July); 4.2 and 4.3 ranges begin with July releases; 4.4.0 affected. Fixed in 4.4.1 and 4.3.8 (since Nov 16).
- Impact gated by identity provider: full administrator access requires a provider that grants the broker's client administrator scopes. Regardless of provider, unauthenticated token minting is possible.
- Chainable: token accepted on AMQP → queue and message access across all vhosts; admin account created via the flaw persists past patching.

**Who is exposed**
Deployments running the documented OAuth2 management setup with both plugins enabled and a client secret configured: RabbitMQ 4.3.3+ (4.3 line), 4.2.x (July start), and 4.4.0. Fixed in 4.4.1 and 4.3.8 (since Nov 16). RabbitMQ 4.2 community support ended July 31; 4.2.13 is available only through Broadcom (commercial support), with no community fix.

**Exploitation status**
No attacks reported as of publication. No CVE yet; no KEV entry or ransomware association mentioned in the material. No public PoC details beyond the researcher's demonstration on the official 4.4.0 image (mint token → admin rights → persistent account → AMQP login).

**Vendor / company response**
Maintainers disclosed the flaw late last week; fix merged Oct 22 in a fix PR and shipped Nov 16 (11 days before public advisory). The fix restricts the proxy to the authorization_code and refresh_token grant types the management login uses. One of seven RabbitMQ server advisories published the same day (including a high-severity management API CSRF, two mediums, three lows; upgrading to the Nov 16 release covers all). Two earlier July OAuth flaws (including one letting unauthenticated callers read the client secret and exchange it for an admin token) show the class recurs. Advisory is silent on how operators can determine whether tokens were already minted against their broker.

**Detection**
The material provides no detection guidance. The advisory does not explain how to determine whether tokens were minted. Nothing in the article supports specific log queries, audit indicators, or hunt steps; any detection approach would be an inference beyond the evidence and is not stated here. The only reliably observable facts: reachability of the management port, the presence of the OAuth2 proxy behavior, and admin accounts created through the flaw — while the advisory does not document how to find such accounts, an auditor cannot confirm from the advisory alone whether abuse occurred.

**Mitigation & patching priority**
High priority for any reachable management port. Upgrade to 4.4.1 / 4.3.8. Interim options from the advisory: remove the management.oauth_client_secret setting (breaks identity-provider flows that require it for login or token refresh, per the broker docs) or place authentication in front of the management port. Patching does not undo earlier abuse: an administrator account created through the flaw is not removed by the update, and the advisory does not explain how operators can verify whether tokens were minted — treat post-patch state as unverified until investigation is done. 4.2: no community fix; Broadcom-only remediation or interim compensations.

**Researcher's take**
Real, chainable, credential-less path to full broker control with cross-vhost AMQP access — second OAuth flaw in this class this year. The recurring pattern is a broker-acting-as-its-own-OAuth2-client proxy. Bug hunters should examine proxy grant handling, scope pass-through, and secret injection across versions and across other OAuth-integrated management/admin interfaces in this product line.


_(Not fact-checked: today's frontier checks are used up, and a local check flagged: Researcher's take claims this is the 'second OAuth flaw in this class this year', but the article states two earlier OAuth flaws were disclosed in July (this is the third).)_
