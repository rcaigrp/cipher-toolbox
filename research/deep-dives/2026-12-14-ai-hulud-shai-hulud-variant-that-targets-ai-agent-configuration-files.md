<!-- dive, 2026-12-14 08:09 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · AI Hulud — Shai-Hulud variant that targets AI agent configuration files**

*Source: Dark Reading, Elizabeth Montalbano, Dec. 14, 2026, summarising an Air Security report by Shay Lempert and Ariel Shadkhan. The supplied article text contains no CVE ID, CVSS score, IOC list or official CVE record.*

## What it is
The article describes “AI Hulud” as a Shai-Hulud variant that plants malicious files in repositories read by popular LLM-based coding agents. It targets Claude, Gemini and Cursor with a session-start hook, folder-open task and always-on Cursor rule, respectively. The article says the files trigger the same loader. It also quotes the researchers describing configurations for Claude Code, Gemini CLI, Cursor and VS Code inside repositories developers already own.

The payload steals developer and environment credentials and secrets, compromises cloud infrastructure and CI/CD pipelines, and self-propagates through other repositories. The article says Shai-Hulud was first identified in September of the previous year.

## Attack vector & preconditions
- **Delivery:** The campaign compromises GitHub repositories and poisons AI coding-agent configuration files. The article says the agent reads them when the folder is opened and that they trigger a loader. It does not specify a trust prompt or the exact execution approval behavior.
- **Preconditions:** A developer opens an affected repository in a targeted agent. The article says these agents may act on repository contents and hold developer credentials; it does not establish which credentials were present in affected environments.
- **Propagation:** The article reports self-propagation through other repositories and credential theft as capabilities. It does not provide the detailed propagation mechanism in the supplied text.

## Who is exposed
Developers using the named agents with affected repositories are potentially exposed. The article names personal forks of claw-code (about 195,000 stars upstream) and claude-video (about 23,000 stars upstream), as well as forks of ant-design, beekeeper-studio, mautic and firebase-ios-sdk. The supplied article excerpt does not establish the forks’ star or fork counts, or whether the upstream projects were affected.

## Exploitation status
The campaign is active and spreading, according to the article. Air Security detected activity in late August, including domain registration and test runs involving repositories associated with two GitHub accounts. On Dec. 7, researchers observed 345 affected repositories in a 44-minute burst. The article reports more than 400 repositories across about 50 hijacked accounts to date. The supplied material gives no CVE ID, CVSS score or public PoC information.

## Vendor / company response
The supplied article text does not describe an advisory or patch from Anthropic, Google, Cursor or Microsoft. It does not establish that the issue is a design property. It mentions GitHub hardening public-repository workflow defaults in response to other campaigns, but the supplied excerpt does not identify the trigger or establish that those changes affect AI-agent configuration files.

## Detection (general defensive practice; not specific guidance reported in the article)
- Inventory the agent configuration locations your tools read, using vendor documentation, and review repository changes that add or modify files at those locations.
- Review GitHub audit events for unusual repository creation, token use and pushes associated with accounts or repositories in scope.
- Monitor development hosts for agent processes launching shells, package managers or downloaders when a workspace opens, and investigate unexpected outbound connections.
- If a host opened an affected repository, assess what credentials the agent or host could access and rotate exposed credentials as appropriate.

## Mitigation & patching priority
Prioritise investigation for organisations using AI coding agents with third-party repositories. The article quotes BreachLock CEO Seemant Sehgal describing the risk that agent hooks and rules can run when a folder opens and that monitoring may miss activity resembling normal agent behavior. General precautions include reviewing agent auto-run settings, requiring approval for execution where supported, and limiting credentials available to development environments. The supplied article text does not establish a vendor patch or a specific configuration fix.
