<!-- dive, 2026-12-01 05:33 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Hugging Face / GitHub game-cheat lure network (JFrog, Dec 01 2026)**

**What it is** — A coordinated lure network: 3,501 Hugging Face Spaces (hosted app pages, static mode so no AI needed) linked to 1,559 GitHub repositories, promoting fake cheats/bots/tools. The payload recovered so far is a Windows information stealer (not matched to a known family), delivered via ClickFix-style user action. Not a software bug — a trust/identity abuse campaign.

**Attack vector & preconditions**
- Delivery is via the platforms' own hosting (HF Spaces + GitHub repos); execution is local to the user.
- User interaction required: run a downloaded installer or paste a supplied install command into Windows (Win+R → paste → Enter → PowerShell fetches and runs remote code); alternate path is a ZIP protected with PIN 5852 holding an installer.
- Chain: Space → GitHub repo → download file → fake release page → PowerShell fetch → Go installer → decodes a hidden native Windows executable and runs it in memory → stealer.
- Stealer collects browser passwords, cookies, history, autofill, extension storage, Roblox and Steam session data, clipboard text, screenshots.
- Stealer has no hard-coded C2: it reads the server address from an Ethereum smart contract via a public gateway (EtherHiding, used since 2023). Contract updated 14 times; recently the stored domain changed voltolse[.]com → tefhvibe[.]com.
- Cosmetic trust signals only: checksum match (proves file authenticity only) and a "Clean (0/72)" badge with no scan report behind it.

**Who is exposed** — Anyone browsing Spaces/GitHub for cheats/tools, especially gamers (Roblox/Steam targeted). Not a product/version issue; exposure is users of HF and GitHub, not deployments.

**Exploitation status** — Not a CVE, no KEV, no ransomware. In the wild but no confirmed victim count; no second-stage payload recovered from the command path and researchers did not contact the attacker servers. Fresh wave went up Sun evening–Mon morning (~one repo every ~30 seconds for ~11 hours). 175 HF accounts (mostly 2025; some appear hijacked, ~20 Spaces each); 1,557 GitHub accounts created mid-Nov; ~340,000 GitHub stars traded (~200/repo) to look trustworthy. Oldest surviving trace: a repo named on a HF page last week; 201 extra model repos on the same accounts. Earlier wave: ~500 repos/accounts pulled by GitHub last week; May wave (fake OpenAI repo, ~244k downloads, Windows stealer) shut down by HF.

**Vendor response** — HF and GitHub reported; both investigating. No public CVE/patch (not a bug). JFrog identified the network and its report includes indicator lists (every Space, repo, model identified by the researchers).

**Detection** — Indicators in the material: domains buggergame[.]onl (stealer C2), rateclue[.]com (fake release page), simpol[.]info (delivery/profiling); SHA-256 of the installer 88101c260b855ddfe5b2502d477d8fdc7f6da4f2d2840b97152505d0c4ea005c, the stealer 14d3ae0736e28aed5e14316677f38fadbf35f69cdfa13dc44743d0cad59c481f, and the first PowerShell script a7da9863573f91c816a716417495fee418a9c3c701efd84a95191d98aa4072d5. Behavioral: Win+R + pasted PowerShell from a download page, Go-based installer decoding a native exe in memory, Ethereum-gateway queries for C2 address. Account patterns: mid-Nov GitHub accounts, burst posting, ~20 Spaces per HF account.

**Mitigation & priority** — High for users, not a patch event: never paste install commands from download pages into Win+R/PowerShell/terminal; if one was run, disconnect, seek IR, revoke sessions/passwords/tokens from a clean device, keep files and logs for investigators. Defenders: block the three domains, hunt the SHA-256s and Go-installer/in-memory-decode behavior, and check exposure against JFrog's full indicator list (not only the three domains above).

**Researcher's take** — A trust-abuse campaign, not an HF/GitHub vuln; the static Spaces option makes lure pages cheap and reusable. Next steps for a bug hunter: variant analysis across the 201 unscanned model repos and 175 HF accounts; check for EtherHiding-style C2 in other cheat/tool lure waves; how hijacked accounts are detected and abuse-reported. Gaps: stealer family unknown, victim count unknown, no in-the-wild second-stage evidence, operator identity unknown.


_(Not fact-checked: today's frontier checks are used up, and a local check flagged: Specific indicators (domains buggergame[.]onl, rateclue[.]com, simpol[.]info; SHA-256s 88101c..., 14d3ae..., a7da98...) are not present anywhere in the visible article/evidence (article is truncated at ~4865 chars), so they cannot be verified and appear unsupported; Claim that JFrog's report includes indicator lists / every Space, repo, model identified is not backed by the visible evidence)_
