Skip to main content  >
Learn more about HackerOne
Log in
Security page
Program guidelines
Scope
Hacktivity
Thanks
Updates
Collaborators
Program highlights
Signal Requirement
0.0 or higher past-year Signal required, with use of trial reports for hackers below it.
Managed by HackerOne
Collaboration Enabled
Includes Retesting
0
Average time to first response
3 days, 4 hours
Average time to triage
3 days, 10 hours
Average time to bounty
6 days, 14 hours
Average time from submission to bounty
7 months, 6 days
Average time to resolution
Rewards summary
Last updated on February 4, 2025. View changes 
Each severity lists the 90-day average bounty and the percentage of total resolved reports, if applicable.
Asset
Low

Avg. bounty $122
45.93% submissions

Medium

Avg. bounty $943
28.59% submissions

High

Avg. bounty $1,150
20.69% submissions

Critical

Avg. bounty $4,125
4.78% submissions

Alternate Assets
$100
$400
$800
—
Secondary Assets
$100
$400
$1,000
$2,000
Core Assets
$200
$500
$2,000
$3,000
Dyson Connected Products (IoT Hardware)
$2,000
$4,000
$6,000
$10,000
Payout Scheme
For vulnerabilities eligible for a reward, the bounty will be rewarded upon triage and validation by the Dyson security team. We will keep you informed on the progress to resolve your report.
Core Assets
www.dyson.at, api.dyson.at, www.dyson.be, api.dyson.be, www.dysoncanada.ca, api.dysoncanada.ca, www.dyson.dk, api.dyson.dk, www.fi.dyson.com, api.fi.dyson.com, api.dyson.fr, www.dyson.fr, www.dyson.de, api.dyson.de, www.dyson.ie, api.dyson.ie, www.dyson.it, api.dyson.it, www.dyson.nl, api.dyson.nl, www.dyson.no, api.dyson.no, www.dyson.pt, api.dyson.pt, www.dyson.es, api.dyson.es, www.dyson.se, api.dyson.se, shop.dyson.ch, www.dyson.ch, api.dyson.ch, www.dyson.co.uk, api.dyson.co.uk, www.dyson.com, api.dyson.com
*.cp.dyson.com
Dyson Link App
Secondary Assets
www.dyson.tw,shop.dyson.tw, www.dyson.cn, www.dyson.com.au, www.dyson.cz, www.dyson.hk, www.dyson.in, www.dyson.co.id, www.dyson.co.il, www.dyson.my, www.dyson.mx, www.dyson.co.nz, www.dyson.ph, www.dyson.pl, www.dyson.pl, www.dyson.pl,www.dyson.com.sg, www.dyson.sk, www.dyson.co.za, www.dyson.co.kr, www.dyson.co.th, www.dyson.com.tr, www.dyson.ae, www.dyson.vn, www.dyson.com.br, www.dyson.bg, www.dyson.cl, www.dyson.co, www.dyson.cr, www.dyson.com.cy, www.dyson.com.ee, www.gr.dyson.com, www.dyson.gt, www.dyson.co.jp, www.kz.dyson.com,, www.dyson.lv, www.lb.dyson.com, www.dyson.ma, www.dyson.com.pa, www.dyson.com.pe, www.dysonserbia.rs, www.dyson.si, www.dyson.com.ua, www.dyson.com.mx, www.dyson.com.ro, www.dyson.hu, www.dyson.sa, www.dyson.lt, www.kz.dyson.com, www.ar.dyson.com
Alternate Assets
Other Dyson Assets
GitHub Findings
Dyson. Cloud
Subdomains of the root domains
*.dyson.com
Out-Of-Scope
*central*.dyson.com
community.dyson.com
Chat Support
Subdomain Takeovers Related To dispatcher*.leap.dyson.cloud & publisher*.leap.dyson.cloud
Please check the scope here for more details - https://hackerone.com/dyson/policy_scopes
Scope exclusions
Core Ineligible Findings are out of scope. 
Learn more 
Platform standards deviations
This program has not committed to the following Platform Standards. As such the report severity or outcome may differ.
Severity rating for insecure direct object references (IDORs) with unpredictable IDs
Multiple reports on systemic vulnerabilities
Severity rating for vulnerable network connection in client applications
Severity rating for leakage of sensitive personally identifiable information
Third-party components: for programs consuming the component
Check here for the full Platform Standards page list.
Overview
Last updated on December 4, 2026. View changes 
Dyson Bug Bounty Program
Dyson takes the security of its customers, employees, and technology very seriously. Whilst we build our systems to be as robust as possible, we greatly value the support of security experts around the world in helping us identify and eliminate any weaknesses. To recognize these efforts and the key role security researchers play in keeping Dyson secure we offer a bounty for reporting certain qualifying security vulnerabilities. Please make sure you review and understand the program policy before submitting a report.
If you think you have found a security flaw, we welcome the chance to work with you – and reward you – to resolve the issue.
How we’ll thank you
To show our appreciation for taking the time to help keep us secure, Dyson may provide cash rewards for qualifying vulnerabilities. We will work with you to determine the impact on our company, so submissions with detailed explanations and screenshots alongside the impact you believe it faces on Dyson will go a long way to ensure that we both agree what the impact is. As a large company with many moving parts, it can take time for us to remediate vulnerabilities, especially when they involve many components or 3rd parties.
Program Rules
The scope for Dyson’s Bug Bounty program includes most of our assets and products. If it is not out of scope, and it is impactful to us or our customers, we want to hear about it. Please note that issues without security impact submitted to our program will be closed out - please review our out-of-scope section before submitting.
By submitting a report or otherwise disclosing a vulnerability to us, you are indicating that you have read and agreed to follow the rules outlined in this policy. To ensure Dyson maintains its high level of reputation, and to keep ourselves and our customers safe, we ask you to adhere to the below rules when testing:
• Social engineering techniques (e.g. phishing, vishing, smishing) of Dyson employees or users are strictly prohibited.
• Make a good faith effort to avoid privacy violations, destruction of data, and interruption or degradation of our service.
• Be respectful when interacting with our team, our team will do the same.
• Do not intentionally harm the experience or usefulness of the service to others, including degradation of services and denial of service attacks.
• Performing tests against accounts belonging to Dyson employees or customers is prohibited. Only interact with accounts you have created or with explicit permission of the account holder.
• Any physical attacks against Dyson property or data centers are not permitted.
• Include a custom HTTP header in all your traffic of the format X-Hackerone: <Username>
Report & Bounty Eligibility
We appreciate every researcher who submits valid issues to us as it allows us to improve the security of our company and our products. To qualify for a reward, and to ensure that we can continue to have a working relationship you must:
• Be the first reporter of the vulnerability.
• Submit a vulnerability within our Scope.
• Demonstrate a security impact to an asset or application in scope.
• Follow Hacker One’s disclosure guidelines.
• Have a working POC outlining the security implications for your report.
• Not have publicly disclosed the vulnerability without our consent.
• Not be employed by Dyson or any of its affiliates or an immediate family member of a person employed by Dyson or any of its affiliates.
• Provide detailed reports with reproducible steps. If the report is not detailed enough to reproduce the issue, the issue will not be eligible for a reward.
• Submit one vulnerability per report, unless you need to chain vulnerabilities to provide impact.
• Not be using duplicate Hacker One accounts.
• Subdomain takeover vulnerabilities will be triaged as low severity across all asset categories. If the researcher is unable to demonstrate an actual takeover, the bounty awarded will be reduced by 50%. Furthermore, rewards for subdomain takeover findings will only be issued in cases where a practical takeover is demonstrably achievable within the given scenario.
• All the reports related to "Promo-Code /Coupon Code / Free Shipping " vulnerabilities will be considered as Informative or N/A across all asset categories. These issues are not eligible for bounty or further triage.
• Open redirects will be considered as Informative across all asset categories.
Please note that multiple vulnerabilities caused by one underlying issue will be awarded one bounty. In the event of duplicates, we only award the first report that was received (provided that it can be fully reproduced).
Before submitting an issue on an asset, make sure it is not listed in the out-of-scope section. Vulnerabilities reported on out-of-scope assets will be closed as N/A.
Reporting guidelines & tips
Please submit reports in plaintext, not via an attached file like DOC or PDF.
Please only submit one issue per report – this ensures you will receive credit for each issue and avoids delays in processing your report.
Quality matters – please make it clear what you are reporting and what the impact is. Higher quality reports help us quickly understand the issue, reduce the need for back-and-forth, and can therefore result in higher pay-outs.
Provide detailed written steps on how to reproduce your issue.
Before assigning a severity, please consider exactly how it impacts the security or privacy of Dyson users or systems, how an attacker could exploit, and how it could be fixed.
Please fill out every section and questions on the report as this will facilitate the triage process, thus avoiding delays.
For reports on assets that fall within the other assets category, please provide additional information and indicators suggesting why the asset belongs to Dyson.
If the vulnerability is particularly complex, including a video may be helpful – but please do not submit a report that is only a video.
General software bugs that do not represent any security risk or are excluded from our program can be reported via email to security.vulnerabilities@dyson.com. Additionally, if unsure whether a domain belongs to Dyson please contact the aforementioned email address for clarification.
At this time Dyson is not permitting public disclosure of submitted reports.
Guidance on AI-Generated Reports
We’ve noticed a rise in reports created entirely by AI that lack practical value. While AI can help improve clarity and organization, reports must include your own analysis, testing, or insights to meet our standards. Submissions that appear fully automated and lack genuine human contribution will be rejected. We expect thoughtful research, solid evidence, and analytical thinking—AI should assist, not replace, your work.
Engagement and Resolution Timeframes
If you discover a potential security problem in our products, applications or websites. Please let us know as soon as possible.
Dyson will make a best effort to meet the following SLAs for hackers participating in our program:
Time to first response (from report submit) - 5 business days.
Time to triage (from report submit) - 10 business days.
Time to bounty (from triage) - 30 business days
Time to resolution (from triage) - 30 business days (Low and Medium issues may require more time)
Qualifying Vulnerabilities
Any design or implementation issue that is reproducible and substantially affects the security of Dyson is likely to qualify.
When in doubt whether we would consider a vulnerability for a reward, map out the impact the vulnerability would have to Dyson or Dyson’s customers.
Cross-Site Scripting (XSS)
We encourage researchers to demonstrate meaningful security impact beyond a basic alert(1) proof of concept when reporting cross-site scripting vulnerabilities.
Reflected cross-site scripting reports without additional demonstrated impact (e.g. account takeovers) will be assessed as Low severity. *XSS findings that require user interaction, social engineering, or are limited to the compromise of individually targeted users will generally be assessed as Medium severity or below.
High severity consideration will only be given in exceptional cases where the XSS can realistically result in widespread account compromise affecting multiple users at scale.
Non-Qualifying Vulnerabilities
Please consider (1) attack scenario / exploitability, and (2) security impact of the bug. The following issues are considered out of scope:
Reports generated using automated scanning tools
Newly disclosed "0-day" or "zero-day" vulnerabilities, publicised less than a month prior
Issues without clearly identified security impact, such as clickjacking on a static website, missing security headers, or descriptive error messages
Vulnerabilities only affecting users of outdated or unpatched browsers and platforms
Issues related to software or protocols not under Dyson control
Clickjacking or lack of X-Frame-Options on pages without an authenticated, state-changing action
CSRF on non-sensitive actions, such as login, logout, adding items to a shopping cart etc.…
Username/Email Enumeration
Attacks requiring MITM or physical access to a user's device.
Previously known vulnerable libraries without a working Proof of Concept.
Comma Separated Values (CSV) injection without demonstrating a vulnerability.
Missing best practices in SSL/TLS configuration.
Any activity that could lead to the disruption of our service (DoS). All reports related to "Lack of rate-limiting" or "Rate Limiting" related vulnerabilities will be considered as Out Of Scope.
Content spoofing and text injection issues without showing an attack vector/without being able to modify HTML/CSS
Brute-forcing coupon codes.
Lack of secure/HTTP Only flags for non-sensitive data.
Banner grabbing issues.
Bugs requiring exceedingly unlikely user interaction (e.g., requiring a user to manually type in an XSS payload)
Social Media account takeovers
We are aware the S3 software update repository (software.dyson.com) can be enumerated, but the binary images within should be encrypted. We would love to hear if they aren’t, or they can be unencrypted!
We know of the SPF issues; there is an ongoing project to rectify this, so do not submit email spoofing reports.
Credentials submitted from the sources of Dark Web.
Rate Limiting Bugs on Password Reset Endpoints.
Reports related to Outdated/Old links will not be eligible for a reward and will be considered as N/A.
Reports of cache poisoning vulnerabilities that rely on the use of "cachebusters"—such as unique or random query parameters appended to resource URLs in order to trigger the cache poisoning—are not eligible for bounty consideration. Only reports demonstrating a cache poisoning impact against default or standard asset URLs, without the need to manipulate the URL with arbitrary or non-standard parameters, will be considered within scope.
Non-Qualifying Vulnerabilities (IoT Hardware)
The following bugs relating to IoT Hardware are unlikely to be eligible for a bounty:
We are aware that Bluetooth on the device is constantly on, this was a design decision.
We are aware of the availability of some debug/serial interfaces on certain components within the product. Whilst the discovery of these interfaces will not be eligible for bounty payments, any sensitive data yielded or manipulations you can perform over said interfaces will be.
Local network flooding that causes devices to stop responding for a brief period of time.
We are aware that in some Dyson products, direct communication traffic (MQTT) between a mobile device and the product which is routed over a secured Wi-Fi network is not encrypted.
Our fine print
The information on this page is intended only for security researchers. If you’d like to know more about our security and data privacy, please see our Privacy website
The Dyson Responsible Disclosure Program
Dyson takes the security of its customers, employees and technology very seriously. Whilst we build our systems to be as robust as possible, we greatly value the support of security experts around the world in helping us identify and eliminate any weaknesses.
If you think you've found a security flaw, we welcome the chance to work with you to resolve the issue.
The information on this page is intended only for security researchers. If you’d like to know more about our security and data privacy, please see our Privacy website.
Disclosure policy: how you can help us
If you discover a potential security problem in our products, applications or websites, please let us know as soon as possible. We will endeavor to acknowledge your correspondence within 72 hours and provide regular updates to you about progress.
Finally, please make every effort to avoid privacy violations, destruction of data, and interruption or degradation of our service.
Bug Bounty Program
Dyson currently runs a Bug Bounty program on Hacker One, if you wish to submit a new report via the program, do so here:
https://hackerone.com/dyson?type=team
Vulnerability Disclosure Program
Dyson currently run a Vulnerability Disclosure Program, if you wish to submit a new report via the program, please email security.vulnerabilities@dyson.com. Please note: we do not pay bounties for issues reported to us outside of our Bug Bounty program.
Top hackers
See all hackers 
1
shubs
Reputation: 1k
2
mikee
Reputation: 1k
3
saltedfish
Reputation: 1k
4
d0xing
Reputation: 820
5
fqdn
Reputation: 775
6
malcolmx
Reputation: 715
7
todayisnew
Reputation: 507
8
hackbox-ai
Reputation: 501
9
fixit
Reputation: 473
10
dittyroma
Reputation: 464
11
jacksparrow9999
Reputation: 446
12
sergeym
Reputation: 433
Dyson
http://dyson.com
@Dyson
Dyson Ltd is a British technology company that designs and manufactures vacuum cleaners, hand dryers, bladeless fans, heaters and hair dryers.
Bounty launched in Jul 2025
Submit without Report Assistant
Rewards

Severity

Rewards

Low

Avg. bounty $122
45.93% submissions

$100 – $2,000
Medium

Avg. bounty $943
28.59% submissions

$400 – $4,000
High

Avg. bounty $1,150
20.69% submissions

$800 – $6,000
Critical

Avg. bounty $4,125
4.78% submissions

$2,000 – $10,000
Stats
Total bounties paid	$507,960
Average bounty range	$200 - $400
Top bounty range	$800 - $15,000
Bounties paid | 90 days	$51,750
Reports received | 90 days	444
Last report resolved	a month ago
Reports resolved	867
Hackers thanked	460
Assets In Scope	66
© HackerOne
Opportunities
Security
Leaderboard
Blog
Status
Docs
Support
Disclosure Guidelines
Press
Privacy
Terms
