## Twilio Security Disclosure Program Overview

Ensuring the security and integrity of the Twilio platform is critical to the service we provide to our customers. We are committed to providing a secure product and appreciate help from the community in responsibly identifying ways for us to improve Twilio. We will make an effort to respond as fast as possible.

Any place we reference Twilio also applies to M&As such as, but not limited to, SendGrid, Segment, Authy, and Stytch. We will specify further when we intend a specific Product Target group. Bounties are awarded differently per product (see Target Groups for more details on payouts).

1. **Bug Bounty Program:** Our Bug Bounty Program through HackerOne is for experienced security researchers to identify and report vulnerabilities in our applications and internet-facing assets to earn rewards. Eligible findings may qualify for monetary bounties based on severity and impact. By participating, you help us strengthen our security while receiving recognition and compensation for contributions.
2. **Vulnerability Disclosure Program:** We are committed to the security and integrity of the Twilio platform and appreciate help from our community to identify and report vulnerabilities. Our Vulnerability Disclosure Program is open to you—whether you're a customer, professional security researcher (who does not meet the Bug Bounty Program requirements), or someone who has discovered a potential issue. While this program doesn't offer monetary rewards, your contribution is invaluable to us. [Submit a vulnerability disclosure](https://www.twilio.com/en-us/security/vulnerability-disclosure-program).
3. **SendGrid abuse:** If you would like to report abuse of SendGrid's service, please see our [spam/phish reporting page](https://support.sendgrid.com/hc/en-us/articles/8830363760411-How-to-Report-Spam-Sent-by-a-SendGrid-Customer).
4. For all other security-based docs, requests, and more, please visit the [Twilio](https://www.twilio.com/en-us/security) and [Segment](https://segment.com/security/) Trust Centers.

## Bug Bounty Rules of Engagement

* Follow the [HackerOne Code of Conduct](https://www.hackerone.com/policies/code-of-conduct).
* Follow all account, credential, and asset naming requirements in **Access and Account Requirements**.
* If you think you have found a problem but cannot prove it without accessing Twilio's internal systems, submit your finding and we'll be happy to work with you for validation.

### Prohibited Behavior

These are testing restrictions, not permission to validate otherwise ineligible findings:

* DDoS/DoS attacks, including network-level and application-volumetric attacks, are prohibited. If you find a request that takes too long to answer, report it through HackerOne without attempting to exhaust resources or disrupt availability.
* Spam, phishing, and other social engineering attacks are prohibited.
* Throttle all automated testing to prevent lockout or service disruption.
* Interacting with real customers is forbidden. Only test against accounts you have created.
* Do not exfiltrate customer or employee data under any circumstance. Contact us immediately if you think this is possible or have done so inadvertently. We will work with you to assess the full impact of the vulnerability and award appropriately.
* Do not submit contact forms, create support tickets, send emails, or otherwise generate work for people outside the Twilio security team. For technical issues or questions, [work with HackerOne Support](https://support.hackerone.com/support/login), not Twilio support.
* Do not use personal emails for testing.
* Twilio uses third-party providers and services. This program does not authorize security testing of their systems.

For the initial prioritization/rating of findings, this program uses [HackerOne Report Severity](https://docs.hackerone.com/en/articles/8475343-severity). A vulnerability's priority may be modified based on its likelihood or impact.

**NOTE:** If a submission has a significant impact, bounty may be increased at Twilio's discretion.

### Access and Account Requirements

| Requirement | Description |
| --- | --- |
| Accounts | Register with your `@wearehackerone.com` [email address](https://docs.hackerone.com/en/articles/8404308-hacker-email-alias). |
| Assets, including Segment workspaces | `hackerone-<your email>-<random-string>` |
| POCs, including npm packages | `twilio-hackerone-poc-<random-string>`. Delete them once the submission is triaged. |
| Custom Request Header | `X-Bug-Bounty: <username>-twilio` |
| Segment-specific | See the **Segment target** section for more specific Segment-related details. |

We cannot provide credits at this time, and accounts will not be provisioned by Twilio. Any elevated features must be purchased by security researchers. This may be revisited for specific scenarios.

### Scope and Ineligible Findings

Review the program's structured **Scope** and **Scope exclusions** before testing. Program-specific exclusions are maintained there rather than repeated in these guidelines. Only explicitly in-scope assets are authorized for testing.

[HackerOne's Core Ineligible Findings](https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings) apply, including their qualification for rare circumstances demonstrating clear security impact. Do not perform hazardous testing to establish impact; the testing restrictions above still apply.

If you discover a critical issue that falls within a program-specific exclusion, contact HackerOne Support before performing any further validation. Twilio may consider such reports on a case-by-case basis; this does not authorize otherwise prohibited testing.

### Open Source Software

Vulnerability reports concerning our open source repositories, libraries, and SDKs are out of scope for this program and are not eligible for a bounty.

These reports can instead be submitted through the [Twilio Vulnerability Disclosure Program (VDP)](https://hackerone.com/twilio_vdp), subject to that program's scope and guidelines.

### Recognizing Functions Sandbox Runtimes

Twilio Functions and Segment Functions execute in isolated, short-lived AWS Lambda environments with minimal IAM permissions. The following indicators help identify these sandbox runtimes:

* **Segment Functions:** The AWS role ARN contains `funk-runner`.
* **Twilio Functions:** The AWS role ARN contains `lambda-role-execution` or `ZB<Function_ID>`, or the runtime username starts with `sbx_user`.

Refer to the **Execution confined to Functions sandboxes** scope exclusion when assessing findings in these environments. A shell or runtime AWS credentials alone do not demonstrate a sandbox escape. If you believe you have accessed resources beyond the function's intended scope, crossed into another account, or reached internal services, report the evidence for triage without performing prohibited testing.

### Submission Template

Please include the following information with your submission:

> - Description: A detailed description of the vulnerability.
> - Steps to Reproduce: Step-by-step information on how to reproduce it.
> - Proof of Concept: Screenshots or video.
> - Impact: Business impact—how does it affect Twilio?
> - Exploitability: How likely is this to be discovered and exploited?
> - Recommendations & References (optional).

### PII, Customer and Employee Data

As mentioned in our Rules of Engagement, **do not exfiltrate customer or employee data under any circumstance**. Contact us immediately if you think this is possible or have done so inadvertently. We will validate internally and work with you to assess the full impact of the vulnerability.

Leaked employee credentials and employee API keys will be rewarded appropriately.

### Compliance

Researchers must comply with our rules of engagement, including rate-limit and DoS testing restrictions. Twilio may ban accounts for suspicious behavior in accordance with our policies and processes. Do not open a support ticket with Twilio; instead, [create a ticket with HackerOne Support](https://support.hackerone.com/support/login) for assistance. Twilio may unban accounts, but only at Twilio's discretion.

### Similar Bugs

Reports from a single researcher for similar bugs that involve one fix may be merged and receive a single reward. This will be done at Twilio's discretion.

### Vulnerabilities Requiring User Interaction

Vulnerabilities identified where user interaction is required for exploitation will have a maximum severity of High.

### Public Disclosure

Twilio does not permit public disclosure at this point in time. Exceptions will be made when the Twilio Security team decides to publish a CVE for vulnerabilities identified in desktop apps, mobile apps, and SDKs based on the severity of the identified issue. If a CVE is published, we will reach out to the researcher for permission before mentioning them. The vulnerability will be mentioned in the [Twilio changelog](https://www.twilio.com/changelog).

### Third Party Disclosure

Twilio follows an internal process when a reported vulnerability turns out to be an issue with a third party's technology, devices, or process.

If we are aware that the third party has a security disclosure program, we will recommend that the researcher submit the report directly to that third party. If not, at Twilio's discretion, Twilio will use commercially reasonable efforts to report the discovered vulnerability directly to the affected third party.

### Twilio Safe Harbor

We will not pursue civil action or initiate a complaint to law enforcement for accidental, good faith violations of this policy. We consider activities conducted consistent with this policy to constitute “authorized” conduct under the Computer Fraud and Abuse Act. To the extent your activities are inconsistent with certain restrictions in our Acceptable Use Policy, we waive those restrictions for the limited purpose of permitting security research under this policy. We will not bring a DMCA claim against you for circumventing the technological measures we have used to protect the applications in scope.

If legal action is initiated by a third party against you and you have complied with Twilio's bug bounty policy, Twilio will take steps to make it known that your actions were conducted in compliance with this policy. In the event that you engage in conduct that is inconsistent with or unaddressed by this policy, you must submit a HackerOne report prior to engaging in such conduct. Your submission will allow us to evaluate such conduct.

Please submit a HackerOne report to us before engaging in conduct that may be inconsistent with or unaddressed by this policy.