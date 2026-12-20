# Programs built to be tested

The last three doors died at registration, not at the test: Cloudflare refuses a
plus-variant of a registered address, ui's Create Account fails with reCAPTCHA
present, and a two-account authorization test needs two accounts the provider will
actually issue. So the useful question across the 66 is not "which program has the
most assets" but **which program provisions, sanctions or expects two separate test
accounts**.

Read from the 65 policy texts already stored, searching for test accounts, test
credentials, sandboxes, staging environments and shared accounts, then read the
matching sentences rather than counting them.

| program | what the policy actually says | two accounts obtainable? |
| --- | --- | --- |
| **hyatt** | "Create World of Hyatt test accounts to these specifications: First name: <HackerOne handle> (for multiple accounts - <handle>one, <handle>two, etc.). Last name: 'Test'." It also created three target accounts researchers may attack. | **yes, by design** - the policy names the multiple-account case and the naming convention for it |
| **airbnb** | "Researchers can create test customer accounts and book hotel rooms (test bookings) using a fake credit card in our testing environment, which doesn't send..." | **yes** - a stated test environment with self-created accounts |
| **instacart** | "we will not be able to provide test credentials or provision any test accounts"; and separately "in order to test authentication/authorization issues, you should create multiple test accounts" | **yes by self-signup** - no credentials provided, but multiple accounts are explicitly the expectation |
| **creditkarma** | "use the claim credentials feature in order to receive your test account"; "Test accounts contain the full feature set"; "do not change the email address associated with your test account" | **yes, provisioned** - two accounts with the full consumer feature set. Blocked by the missing sentence permitting them to be pointed at each other, not by supply |
| **wealthsimple** | "You must create an account with your HackerOne email alias (e.g. hackerman@wearehackerone.com)"; additional accounts "add a plus (+) sign ... username+wealthsimple@wearehackerone.com"; "limit test accounts to 2 and ensure you complete account email verification" | **yes by design, but blocked for us** - it requires the `@wearehackerone.com` alias that does not deliver on his account |
| **urbancompany** | "you can use the shared test account: phone +91 1029384756, OTP 1234. Because many researchers use this account at the same time..." | **no** - one shared account cannot answer an isolation question, and a phone-based login is a hard stop |
| **uber** | "If you do not see any instructions about test accounts in our policy, none are available" | **no** |
| **starbucks** | "Starbucks does not offer test accounts or test cards" | **no** |
| **files** | expects reports to name "the test accounts and credential types involved with their permissions and configuration" | self-signup only |
| **superhuman** | no credential language; self-signup, and it worked | **yes by self-signup** - proven, two accounts created and one test answered |

## The order this suggests

1. **hyatt** - the only policy that writes the multiple-account case down and tells you how to name them. Nothing to interpret, nothing to ask for.
2. **airbnb** - a stated test environment, which is the shape that removes the registration problem entirely.
3. **instacart** - self-signup with the expectation of multiple accounts written into the policy.
4. **creditkarma** - provisioned accounts, waiting on one policy sentence.
5. **wealthsimple** - perfect by design and unreachable until the alias works.

## The pattern behind the pattern

The programs that are cheap to test are the ones whose policy anticipates a
researcher with two accounts. That is a property of the policy text, readable before
any account is created, and it is a better filter than asset count or crowding: three
doors in this batch failed because nobody wrote the two-account case down, and one
succeeded because the product let anyone sign up twice.
