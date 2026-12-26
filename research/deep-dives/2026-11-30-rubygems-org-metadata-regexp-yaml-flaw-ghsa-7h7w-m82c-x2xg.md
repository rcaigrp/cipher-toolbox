<!-- dive, 2026-11-30 03:02 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · RubyGems.org metadata regexp YAML flaw (GHSA-7h7w-m82c-x2xg)**

**What it is:** The hosted RubyGems.org registry validated gemspec YAML metadata without accounting for the `!ruby/regexp` YAML tag, so an attacker-controlled regular expression passed schema checks and was then compiled by Ruby's Psych YAML library. Maintainers chained this with a memory corruption bug in Ruby's regexp compiler (Ruby 4.0.9, affected by seven runtime flaws patched Nov 18) and reached RCE in local testing. Tracked as GHSA-7h7w-m82c-x2xg, CVSS 9.0, no CVE assigned.

**Attack vector & preconditions:** Remote, unauthenticated-ish — requires any account holding a push-capable API key (no gem ownership needed; the validator runs before the ownership check). No user interaction. Chainable with a Ruby regexp-engine memory corruption bug → RCE with gem-upload worker privileges (local test only; advisory does not confirm reach of published gems or publishing credentials). Even without the corruption bug, compiling attacker patterns can crash or exhaust upload-worker resources.

**Who is exposed:** The hosted rubygems.org service and self-hosters of the RubyGems.org software. Separately, Ruby applications on unpatched regexp/case-conversion flaws (fixed in Ruby 4.0.10, 3.4.13, 3.3.14). Gem consumers do not need to act.

**Exploitation status:** No direct evidence of exploitation in production: review of telemetry over 29,100 gems published Oct 5–Nov 4 found none. Gaps — logs not retained long enough, upload payloads not recorded, so earlier attempts cannot be ruled out. No CVE, no KEV listing, no public PoC/ransomware info in the material.

**Vendor / company response:** Fix entered the registry's public code repo Nov 4 (UTC), three weeks before disclosure. Hosted service now rejects regexp-tagged gemspec fields with HTTP 422; gem metadata read via restricted loader (no YAML aliases, only handful of gemspec classes); OIDC access-policy patterns capped at 255 chars. Ruby project patched seven flaws Nov 18.

**Detection:** No detection guidance in the material. Standard class-of-bug indicators: gem-upload attempts whose metadata contains `!ruby/regexp` tags or unusual YAML tags; anomalous compile-time CPU/memory in upload workers; traffic to the registry with 422 rejections. Note these are inferred, not from the advisory.

**Mitigation & patching priority:** Self-hosted registry operators — update to a commit containing the fix (Nov 4+). Ruby applications — upgrade to Ruby 4.0.10 / 3.4.13 / 3.3.14. Gem users — nothing. High priority for operators; low for end users.

**Researcher's take:** Serious but contained; the "any push-capable account → upload-worker RCE" is real in the maintainers' own local test, but exploitation in the wild is unevidenced and upload-time/local-chain specifics remain unknown. Next to look at in this class: any other YAML/gemspec-like ingestion that uses Psych with permissive loading, other Ruby-YAML parsers/loaders across the ecosystem, and whether other registries/services compiled attacker-supplied regexes before authorization. Negative-day: assume a CVE/KEV will land; watch the advisory and the Ruby security announcement, not just the fix.
