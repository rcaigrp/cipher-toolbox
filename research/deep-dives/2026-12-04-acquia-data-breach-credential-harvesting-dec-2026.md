<!-- dive, 2026-12-04 04:01 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Acquia data breach — credential harvesting (Dec 2026)**

What it is: Acquia (Drupal cloud platform; co-founded by Drupal creator Dries Buytaert) reports hackers likely stole configuration data from customer environments, including environment variables. Breach discovered Nov 21, 2026; malicious activity likely began Nov 19. Targeted files/areas: secrets.settings.php, the nobackup directory, configurations and databases. SAML private keys and certificates may also be affected.

Attack vector & preconditions: The material does not state the initial access vector — it says activity was traced to multiple IP addresses and focused on credential harvesting from files, configs, and databases. No CVE is associated; this is an incident, not a tracked vulnerability. Presumably attacker had access to Acquia-hosted environments or to the platform itself; exact path unknown. Chainable with: cloud IDEs/CD environments, Code Studio pipelines, connected third-party SaaS (revocation of provider access needed), and SAML/SSO federation.

Who is exposed: Acquia customers — environments, Code Studio pipelines, cloud IDEs, Cloud CD, Cloud UI, Acquia AI, Acquia Source, Content Hub, Web Governance, DAM module (Drupal). Typical deployments: enterprises running Drupal on Acquia.

Exploitation status: Not a CVE; no KEV/PoC info. It is a confirmed-incident credential exposure — treat as high impact despite "unattributed" status. Attribution not given in the material.

Vendor response: Acquia initiated incident response immediately; Nov 22 began temporarily taking services offline (live customer websites stayed up); services gradually restored from Nov 23; Nov 27 renewed suspicious activity → restoration suspended for containment; remediation resumed Nov 28; by Nov 30 major services restored with partners updating integrations; some functions still unavailable as of Dec 2. Acquia revoked user-owned secret keys and API keys in Code Studio, updated credentials across services, and urges users to revoke/reissue credentials, reactivate pipelines, recreate cloud IDEs/CD environments, upgrade the Acquia DAM Drupal Module to 1.1.21.

Detection: No IOCs beyond "multiple IP addresses" (not enumerated in material). SOC actions: review provider access logs from Nov 19, network traffic logs from Nov 16; block listed IPs; hunt for reads of secrets.settings.php, nobackup/, config and database objects; newly created/used SAML keys/certs and unexpected API key activity; unusual SaaS-provider access after Nov 19.

Mitigation & priority: Treat as urgent. Rotate all credentials stored in Acquia environments/pipelines; reissue SAML private keys and certs (new key + cert, register with CA, verify sign-in, delete old key/cert and remove from CA); revoke/reissue third-party linked services at the provider; recreate cloud IDEs/CD environments; upgrade DAM module to 1.1.21; apply least-access; review logs and report suspicious activity. Priority: high — credential exposure in production environment.

Researcher's take: This is a supply-chain/platform credential-harvesting incident, not a public zero-day. The class risk is not unique to Acquia: any SaaS-hosted Drupal/config-heavy platform with secrets in environment variables or files is exposed to the same failure mode. Bug hunters: look for config-file/secret reads and admin-plane access paths in Acquia and similar platform code, plus DAM module path 1.1.21 changes. Do not wait for attribution — assume the environment-variable secret inventory is compromised.
