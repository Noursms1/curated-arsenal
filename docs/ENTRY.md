# Entry: can an account be created, and what does it cost

The queue is ordered by crowding (fewest reports resolved first), but crowding
and accessibility pull against each other: a program is often quiet because few
researchers can get in. So every program is checked for its entry before it is
called next, and the check is recorded here with the evidence.

Two lists matter:

- **open** - an account can be created with an email address alone, which is the
  shape that produced the agoda and lyst results.
- **gated** - something else is required: a phone that receives a code, an
  identity document, an SSN, a company, an app that holds the session, or a
  business relationship. Each gate is named with what it asks for.

Anything the user's limits exclude (a card, an SSN or national ID, KYC, a phone
step he has not agreed to, an invented company) is a gate that stops the program
until he decides otherwise. A gate is not a finding and not a failure; it is a
fact about the program that belongs in the record.

## Four different things the register used to conflate

By the end of 2026-12-20 the door register had been read as if every non-result was the
same kind of non-result. It is not. There are four, and they call for different work:

| kind | what it means | today's doors |
| --- | --- | --- |
| **a door that does not exist** | the policy documents no way in at all - no accounts, no sandbox, no credentials | uber ("none are available"), starbucks ("does not offer test accounts"), the 40-odd programs whose policy says nothing about access |
| **a door that will not open** | an entry exists and the provider refuses it | cloudflare (one account per base address), ui (Create Account fails with reCAPTCHA present), urbancompany (`/login` 404), omise (maintenance) |
| **a door that opens but holds nothing testable** | accounts exist and there is no object to mark, or the object is behind a payment card or a policy sentence | hyatt (two accounts, no markable object without a card), bumble (best access in the register, mobile-only impact), creditkarma (provisioned objects, missing sentence) |
| **a door that opens and answers** | accounts exist, an object exists, the three answers were captured with hashes | **superhuman** (a document), **affirm** (a one-time virtual card) |

Only the last kind produces a result, and only two doors reached it today, both with
clean negatives. The other three kinds are not failures of the work - they are facts
about the programs, and each one belongs in the record with the evidence that
established it.

The practical rule that follows: **before calling a door next, say which of the four it
is.** A door of the third kind needs an object before it needs a test, and a door of the
second kind needs nothing but a retry on a different day.

Checked 2026-12-20.

| program | entry | evidence |
| --- | --- | --- |
| agoda-public | open | emailed OTP only; accounts A and B created and verified. No password exists, so no vault entry. |
| lyst | open | email + password at `lyst.com/account/login/`; policy requires the string `+hackerone` before the @ in the address. Accounts A and B created, sessions proven. |
| fetlife | open by surface, waiting on the user | signup exists but is served behind `fetlife.com/login`; the login accepts nickname, email or phone. An adult platform, so whether an account in his name is acceptable is his decision, not mine. |
| twilio | gated: phone | `auth.twilio.com/unified-mfa` requires a phone number for SMS or voice; no authenticator route. Account created and email-verified, unusable without it. |
| doordash | gated: phone | consumer signup expected to require an SMS-verified phone; not attempted. |
| hubspot | gated: company | trial asks for company name and website; not attempted. |
| rabbit | gated: app only | `rabbitmart.com` is a marketing site with no signup or login; `app.rabbitmart.com` has no DNS; `api-prod.rabbitmart.com` answers a CloudFront 403 at the root. The account path is the mobile app, which means a phone. |
| clear | gated: identity | enrollment asks name, email, zip and date of birth, and requires "a valid government-issued photo ID" or a passport. A CLEAR account is a verified identity. |
| creditkarma | gated: SSN | its own signup-trouble article says the flow asks the applicant to "Enter your full SSN". |
| fronthq | gated: company | `front.com/signup` asks email, first name, last name, company name, role and phone. |
| urbancompany | gated: app first (provisional) | no web signup found: the homepage offers "Login / Sign Up" but `/login` renders no form and the service is app-based. Not conclusive; would need a second pass. |
| omise | gated: business (provisional) | `omise.co/signup` is a 404 and the site offers only "Sign in"; payments onboarding appears to be through sales. |
| wealthsimple | unknown | `wealthsimple.com/en-ca/signup` timed out during navigation; not yet read. |
| basecamp | gated: organization name and a captcha | `app.basecamp.com/signup/account/new` asks full name, email, "Your organization's name", a terms checkbox and a password, and carries a hidden `h-captcha-response` field, so an hCaptcha guards submission. |
| gitlab | gated: captcha | `gitlab.com/users/sign_up` asks first name, last name, username, email and password, and carries a hidden `arkose_labs_token`, which is Arkose Labs' bot challenge. |
| files | unknown | `files.com/signup` rendered no form (page text was a single line); config-b is sometimes blocked there, so this needs a second read rather than a conclusion. |
| kayak | unknown, likely no account needed | `kayak.com` redirected to the country site (`kayak.ae`) and showed search, not a signup form; accounts appear optional for the surface. |
| roblox | unread | the browser's proxy timed out reaching `roblox.com/create-account`; the site was not reached, so nothing was concluded. |

## What this changes about the order

The run order is crowding within the **open** list. After the checks on 20 Dec the
open list is agoda and lyst (both proven end to end) plus fetlife, which is
waiting on the user because it is an adult platform. Everything else checked so
far is gated: a phone (twilio, doordash, rabbit, urbancompany), an identity
document (clear), an SSN (creditkarma), a company (hubspot, fronthq, basecamp) or
a captcha (gitlab, basecamp). The gated list waits on one
decision from the user covering identity, phone and company details across
programs, rather than a separate negotiation per program.

## 2026-12-20 - the pause, and the gate that replaces negotiation

The user stopped the autonomous loop. These rules bind from that message until he
says go, and they are recorded here because the register is where the gates live.

- **No new accounts.** Not on any program, in any class.
- **No personal data.** His phone number, identity document, SSN, and no invented
  company name or business identity. A program whose test account would need any
  of those is `BLOCKED_BY_REGISTRATION` from now on: not "gated, waiting on a
  decision", not a question to ask again - blocked, with the gate named.
- **`fetlife` is excluded from the list entirely**, in every class. It is no
  longer "waiting on the user"; it is out.
- **No browser profile.** The cloud browser profile that saves cookies is signed
  into Google as his personal identity, so it is not an operating identity for
  testing. Nothing touches a browser profile until he says a separate test
  identity exists, and no Google sign-in prompt is interacted with.
- **Resume only on his word**, and then limited testing on authorized targets with
  explicit request caps, a stated rate, and a review of results.

Reading of his reasoning, kept because it changes what a result is: a reflected
`Origin` with `Allow-Credentials` does not by itself prove sensitive data
exposure. A configuration is not a vulnerability. Zero findings is a real result
when the evidence says zero, and a configuration is never dressed up as a finding
to show progress.

Everything already produced stays as it stands: the 667-host takeover pass, the
2,001 response records, the two candidates recorded as candidates, this register,
the false-positive rules in `docs/VERIFICATION.md`, and the changelog with its
evidence.

## 2026-12-20 - the two candidates closed, both by registration

Both were the only live threads from the response-check pass. Neither can be
tested authenticated, and neither is a finding.

| program | asset | state | why |
| --- | --- | --- | --- |
| kiwicom | `tequila.kiwi.com` | `BLOCKED_BY_REGISTRATION` | Tequila is Kiwi.com's affiliate portal: the only entry is a magic-link login, and it answered "Unable to authenticate. Please verify your email and try again." for the research identity the program's own policy names (`<username>@wearehackerone.com`). Accounts there are provisioned for affiliates ("get in touch with affiliates@kiwi.com"), so there is no self-service registration to use. |
| airbnb | `one.airbnb.com` | `BLOCKED_BY_REGISTRATION` | the host redirects straight to Google SSO with `hd=airbnb.com` - a Google Workspace domain restriction. It is an Airbnb-staff application; no researcher identity can hold one. Left immediately without interacting with the prompt. |

Kiwi.com's policy does allow a test account for bookings (test card, `TEST`/`TEST`
passenger, `sandbox=true`), but that is the booking flow on `kiwi.com`, not an
account on `tequila.kiwi.com`. The CORS configuration stays recorded as a
candidate, unsettled on the authenticated path, and it is not a finding.

## 2026-12-20 - the door register, from every allowed program's own policy

Every one of the 66 allowed programs' policies was read from the API. Each program
appears exactly once in the totals below; where a program is both a door and a
wall, both are named on its own line and it is counted in both columns.

| | count |
| --- | --- |
| allowed programs | 66 |
| excluded entirely (`fetlife`) | 1 |
| **doors** - policy names a researcher test account | **18** |
| of which say how to create the account | 9 |
| of which only permit it | 9 |
| **walls** - a gate at signup blocks the account | **8** |
| programs that are both a door and a wall | 2 (`gitlab`, `clear`) |
| distinct programs covered by either list | 24 |
| **silent** - policy says nothing about researcher accounts | **41** |

Arithmetic, so it can be checked: 16 doors only + 6 walls only + 2 both + 41 silent
+ 1 excluded = 66. An earlier version of this register said 47 silent and 18 + 8 +
47 = 73 against 66 programs; that was wrong twice over - the silent figure had not
had the wall-only programs subtracted, and `gitlab` and `clear` were counted in
both columns without saying so. Corrected here.

### Doors that say how (9)

| program | what its policy says |
| --- | --- |
| `lyst` | "You may register for accounts as long as you include the suffix **+hackerone** before the @ in your email address." Already used: two accounts, sessions proven. |
| `cloudflare` | "You can sign up for a free Cloudflare account and use it for testing. Accounts should be created with a `@wearehackerone.com` email address." |
| `superhuman` | "When creating your test account, include both hackeronetest and your HackerOne username in the email address." |
| `wealthsimple` | "You must create an account with your HackerOne email alias" and "limit test accounts to 2 and ensure you complete account email verification." |
| `urbancompany` | a shared test account the program runs itself: "phone +91 1029384756, OTP 1234" - no personal data of ours involved. |
| `omise` | test mode only: "You can create test account without email (anonymous mode)." |
| `ui` | "Researchers should create an account at account.ui.com, enroll in Early Access, and configure their test environment." |
| `creditkarma` | no signup at all: "Please use the claim credentials feature in order to receive your test account. You will be provided with two sets of credentials." |
| `airbnb` | "Researchers can create test customer accounts and book hotel rooms (test bookings) using a fake credit card in our testing environment" - the HotelTonight test environment, not `one.airbnb.com`, which is staff SSO. |

### Doors that only permit (9)

`hyatt`, `snapchat`, `automattic`, `spacexsi`, `eternal`, `scopely`, `slack`,
`gitlab`, `clear` - each says a researcher must or should use test accounts, and
none says how to get one.

### Walls, with the gate named (8)

| program | gate | also a door? |
| --- | --- | --- |
| `twilio` | phone: `auth.twilio.com/unified-mfa` requires a phone number, no authenticator route. | no |
| `doordash` | phone: consumer signup requires an SMS-verified number. | no |
| `rabbit` | app only: the account path is the mobile app, which means a phone. | no |
| `hubspot` | company: the trial asks for a company name and website. | no |
| `fronthq` | company: signup asks email, name, company name, role and phone. | no |
| `basecamp` | company and captcha: "Your organization's name" plus an hCaptcha. | no |
| `gitlab` | captcha: signup carries an Arkose Labs token. Its policy permits a test account; the signup will not give one. | **yes** |
| `clear` | identity: a CLEAR account is a verified identity with a government photo ID or passport. | **yes** |

### Credit Karma: what its two credential sets do and do not authorise

Its policy hands a researcher two sets of credentials through the claim-credentials
feature. That is two accounts, not an authorisation to reach anyone else's data.
Any test there runs on those two accounts only, creates no account, enters no SSN
and no personal detail of the user's, and does not treat two accounts as permission
to cross the isolation between accounts or to read another user's data. Whether the
two accounts can see each other's objects is exactly the question a two-account
check asks; it is not a licence to look at a third party's.

### Silent (41)

Every remaining program. Silence is recorded as silence, not as a door: `agoda` is
OTP-only email, `kayak` needs no account, `roblox` and `files` were never read at
entry, and the rest have no statement about researcher accounts in their policy.
