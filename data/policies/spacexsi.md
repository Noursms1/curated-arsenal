The following are part of the Cursor Family of assets :
1. cursor.com and subdomains
2. cursor.sh and subdomains
3. Grok Bot
4. Grok Build (formerly Cursor)

This program is for security vulnerability reports only. Billing disputes, unauthorized charges, account issues, and general product questions should be sent to SpaceXSI Support.  Non-security support requests will be closed without review.

# Program Rules

Please make sure you review the following program rules before you report a vulnerability. By participating in this program, you agree to be bound by these rules.

Please provide detailed reports with reproducible steps. Every report **must** include: 
1. a clear description of the vulnerability
2. step-by-step reproduction instructions
3. a working proof-of-concept
4. a description of the realistic security impact. 

Reports lacking any of these will be closed.

- Reports for vulnerabilities in the Desktop or Mobile applications must include the exact version tested and must be reproducible on the latest publicly available version at the time of submission.
- Submit one vulnerability per report unless you need to chain vulnerabilities to provide impact.
- When duplicates occur, we only award the first report received (provided it can be fully reproduced).
- Multiple vulnerabilities caused by one underlying issue will be awarded one bounty.
- Make a good faith effort to avoid privacy violations, destruction of data, and interruption or degradation of our service.
- Only interact with accounts you own or with the explicit permission of the account holder.
- Reports must demonstrate a realistic attack scenario in which an external attacker could exploit the vulnerability. Issues that only affect the reporter's own environment (e.g., a self-triggered crash) without a viable attacker-controlled trigger are not eligible for a bounty.

# Rewards

- SpaceXSI may, at its sole discretion, provide rewards to eligible reporters of qualifying vulnerabilities.
- Issue severity is calculated by an internal risk matrix based on company specific data and use cases. Severity is considered a combination of Impact and Likelihood, each assigned a value of Informative, Low, Medium, High, or Critical.
- Payouts are determined by a panel of security experts. Previous bounty rewards are not considered as precedent for future rewards.

# Legal Fine Print

- You must comply with all applicable laws in connection with your participation in this program. You are also responsible for any applicable taxes associated with any reward you receive.
- We may modify the terms of this program or terminate this program at any time. We won’t apply any changes we make to these program terms retroactively.

# SLA

SpaceXSI will make a best effort to abide by the following timelines:
First Response: 2 business days
Time to Triage: 10 business days
Time to Bounty: 14 business days
Time to Resolution: depends on severity and complexity

# Rules of Engagement

When researching security issues, especially those which may compromise the privacy of others, you must use test accounts in order to respect our users’ privacy. Accessing private information of other users, performing actions that may negatively affect SpaceXSI users (e.g., spam, denial of service), or sending reports from automated tools without verifying them will immediately disqualify the report and may result in additional steps being taken.

# Report Eligibility

## General

- You must be the first reporter of the vulnerability.
- The vulnerability must demonstrate security impact to a site or application in scope.
- You must not have compromised the privacy of our users or otherwise violated the SpaceXSI Rules.
- You must not have publicly disclosed the vulnerability prior to the report being closed, in compliance with the process described in the HackerOne Vulnerability Disclosure Guidelines.
- We must not be legally prohibited from rewarding you.

## Open-Source Code

Reports for the open-source SpaceXSI code have additional requirements. A working proof of concept against our services is required for report acceptance. If a proof of concept is not provided, nor sufficient supporting documentation for SpaceXSI engineers to feasibly recreate and evaluate the issue, the report may not be accepted. Report quality for acceptance will be at the discretion of SpaceXSI's HackerOne program.
If you can not showcase an active exploited against any of our hosted services, and if you believe that the Open Source repository is actively maintained, please submit a PR on the repository.

# Ineligible/Known Issues

- Attacks requiring physical access to a user's device.
- Any physical attacks against SpaceXSI property or data centers.
- Social engineering of SpaceXSI staff or contractors.
- Highly speculative reports about theoretical damage.
- Vulnerabilities as reported by automated tools that have not been validated.
- Security hygiene and best-practice conformity findings. Reports that only identify missing or weak hardening controls, unless they include a demonstrated exploit chain with concrete security impact. This includes session revocation timing, DMARC/SPF/DKIM policy gaps, CSP or security-header hardening recommendations, cookie flag recommendations, and TLS/cipher configuration findings without demonstrated exploitation.
- SSL/TLS scan reports (ie: output from sites such as SSL Labs).
- Banner grabbing issues (figuring out what web server we use, etc.)
- Volumetric Denial of Service (DoS) attacks.
- Issues without clearly identified security impact, such as clickjacking on a static website, missing security headers, or descriptive error messages.
- Forms missing CSRF tokens (we require evidence of actual CSRF vulnerability).
- Issues related to software or protocols not under SpaceXSI control.
- Logout CSRF.
- Vulnerabilities only affecting users of outdated or unpatched browsers and platforms.
- Reports of broken hyperlinks from X blog posts, Grokipedia pages, press releases, or support articles to unclaimed X Handles.
- Password and account recovery policies, such as reset link expiration or password complexity.
- Invalid or missing SPF (Sender Policy Framework) records.
- Bypass of URL malware detection.
- Issues relating to unlocking client-side features in modified SpaceXSI applications, rooted devices, or jailbroken devices.
- Open redirects unless they can demonstrate a higher security risk than phishing.
- Account oracles -- the ability to submit a phone number, email, UUID and receive back a message indicating an X/xAI account exists.
- Reports that state that software is out of date/vulnerable without a proof-of-concept.
- Cross-scope chaining from excluded subdomains.
- Public information disclosure.
- System prompt extraction.
- Local machine compromise scenarios**.**
- Malicious MCP servers the user chose to install.
- Malicious VS Code extensions.

## Grok

- Model outputs that violate content moderation guardrails. These should be reported through safety@x.ai
- Performing code execution on grok.com in the sandboxed environment.
- CSRF with linked queries (grok.com?q=prompt) that only create a new grok chat.
- Grok Imagine media is publicly accessible to anyone with the link, and reports of that access are ineligible.
- **Prompt injection through admitted context.** Prompt injection through attacker-controlled content in the user's workspace or other admitted context is out of scope unless the report demonstrates that a direct SpaceXSI-enforced boundary is bypassed. Requiring the user to open a malicious project, review attacker-controlled content, or approve risky actions is not by itself a bounty-eligible issue.

## Grok Build / Cursor

- Malicious or user-admitted context. Reports whose core attack requires malicious repositories, workspace files, prompts, fetched content, MCP responses, rules, or other context the user chose to admit, unless they demonstrate bypass of a direct control implemented in our application.
- Issues focusing on the client-side bypass of auto-approval for safe/trusted commands are ineligible for bounty.
- **Sandbox bypass in permissive modes.** Bypassing `.cursorignore` or other protections when the user has explicitly set Agent mode to "Run Everything" (or equivalent permissive settings) is expected behavior.
- **Command allowlist bypass without boundary failure.** The allowlist is a best-effort usability feature, not a security boundary. Reports that only show the agent can phrase or transform a command to avoid allowlist heuristics are out of scope unless they also demonstrate bypass of a direct command-execution control such as approval requirements or sandboxing.

## X

- Manipulation of "likes/follows/views" count due to caching issues. We are already aware that some statistics on our site may temporarily display inaccurate figures when many requests are sent in a brief period of time. However, that is because the numbers are cached, and the cache may take a bit of time to synchronize with the accurate backend data store.
- Homoglyph attacks in URLs that can lead to phishing scenarios, unless the finding can demonstrate larger issues on our platform (e.g AuthN/AuthZ bypass)
- Documents in the Ads Transparency Center do not disclose private account information. We intentionally disclose the advertising status of accounts to better inform our users of ads being run our platform.

# Eligible Issues

Some of the aforementioned guidelines may put your report in a gray area. Reports demonstrating the following might be considered valid :

- Subdomain takeovers - please demonstrate that you are able to take over the page by leaving a non-offensive message, such as your username.
- We only consider DoS issues that can be triggered by a single user with a single or few requests.
- Valid employee credentials from data dumps.

## Grok

- Model interactions that cross the security boundary of chat responses and somehow affect Confidentiality, Integrity, Availability of other users or SpaceXSI.
- CSRF with linked queries (grok.com?q=prompt) that can interact with user's account outside the single chat, interact with settings, connectors or exfiltrate memory.

## Grok Build CLI

Grok Build CLI is in scope for findings where an attacker with no pre-existing access to the user’s machine gains code execution on it (the victim should not clone an attacker controlled repository). 

# Fixed-Payout Exceptions

Unless a category is explicitly listed in this section, normal scope and bounty rules apply.

## Fixed-Payout Categories

- **Billing / Paywall Bypass — $500 fixed payout.** Reproducible server-side flaws that enable unpaid access to paid features or model usage are eligible. UI-only unlocks, local tampering without backend effect, and theoretical bypasses are not eligible.
- **Trial Reset / Re-Enablement Abuse — $500 fixed payout.** Reproducible technical bypasses that repeatedly grant paid trial access beyond intended limits are eligible. Reports must include evidence of repeated activations and unpaid paid-feature use.
- **Subscription State / Collection Bypass — $500 fixed payout.** Reproducible flaws that allow continued paid quota consumption after cancellation, failed collection, or invalid billing state are eligible. Support workflows, payment disputes, and non-reproducible anomalies are not eligible.
- **Dangling DNS / Subdomain Takeover — $500 fixed payout.** Reports are eligible when a researcher demonstrates a reproducible claim of an unclaimed DNS target on a SpaceXSI-owned domain that can be taken over by an attacker. Reports must include clear takeover proof and are not eligible if the issue was already remediated before triage.

# Test Plan

- Users can sign up for a free account through our websites
- Please use your **hacker email alias** when testing (h1username@wearehackerone.com)

# Report Disclosures

We currently don't disclose reports submitted to our program. You must not publicly disclose the vulnerability or any information that compromises privacy of our users.
