# Rabbit Security & Bug Bounty Program (Version 1.0, effective November 2026)

Verified 20 Dec 2026 from the company's own page: https://www.rabbitmart.com/security/
Owned by Rabbit's Security team; reports to security@rabbitmart.com in English or Arabic.

## Response targets
Acknowledge 2 business days, triage and first assessment 5 business days, reward
decision within 30 days of validation. Business days are Sunday to Thursday,
Cairo time.

## Scope
- rabbitmart.com and all subdomains (*.rabbitmart.com), except those listed out of scope
- api-prod.rabbitmart.com - "Broken object-level authorization (BOLA), mass assignment, JWT misconfiguration"
- Rabbit customer app (Android and iOS)
- Checkout, cart, coupons and wallet logic on the assets above
- Cloud weaknesses reachable from those assets
Anything not listed is out of scope "even if it uses a Rabbit domain".

## Out of scope
Staging, development and test environments; payment providers including Paymob
and other third parties (bugs in Rabbit's integration with them are in scope);
corporate and warehouse networks, VPN gateways, internal admin and warehouse
management systems; port scanning, network sweeps or brute-force attacks against
any Rabbit IP range; social engineering of employees, riders, pickers, customers
or support; physical security; DoS or anything that degrades service; issues
affecting only outdated browsers; known issues and duplicates.

## Testing rules
- "Identify your traffic. Add the header `X-Bug-Bounty: <your-handle>` to every request"
- "Keep traffic low. Send no more than 5 requests per second. Don't use automated scanners that generate heavy traffic."
- "Don't affect real orders or riders. Never complete a real paid order, request a real delivery, or contact riders, pickers or support staff as part of testing. Cancel any order you create right away."
- "Don't keep what you gain. If a bug gives you money, credit, discounts or free products, don't use them. Stop and report it."
- "Stop at proof. Show the minimum needed to prove impact. Don't pivot further into our systems, change or delete data, or keep access."
- "One issue per report, unless you need to chain issues to show impact."
- Duplicates: only the first fully reproducible report is rewarded; several bugs with one root cause receive one reward.

## Personal data, safe harbour, disclosure
Egypt's Personal Data Protection Law (Law No. 151 of 2020) is named. If you access
personal data of any user: stop at once and report it; access only the minimum
needed; never download, export or keep it; delete what was accessed after
reporting and confirm the deletion. Safe harbour is explicit: "If you act in good
faith and follow this policy, Rabbit considers your research authorized",
including under Egypt's Anti-Cyber and IT Crimes Law (Law No. 175 of 2018).
Coordinated disclosure: no public details until fixed.

## Eligibility and rewards
18 or older; not a current or former Rabbit employee, contractor or vendor within
12 months; not on a sanctions list and in a country they can legally pay.
Rewards in USD, paid in EGP at the Central Bank of Egypt rate: Critical
(9.0-10.0) $1,500-2,500; High (7.0-8.9) $750-1,000; Medium (4.0-6.9) $150-300;
Low (0.1-3.9) $50-100. A report without clear reproduction steps is not eligible.

## Not rewarded
Missing headers or cookie flags with no demonstrated exploit; clickjacking
without a sensitive action; SPF/DKIM/DMARC; self-XSS; version disclosure;
rate-limit issues on non-sensitive endpoints (rate-limit bypass on login, OTP or
coupon endpoints is in scope); reports produced only by automated scanners
without proof; third-party issues; unsupported pages.
