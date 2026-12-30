# Acceptance note

One per case. It is written before any customer file moves, and the customer
receives a copy of the same version Arsenal keeps.

**It is a document, not a field.** The admin row holds only its reference, its
sha256 and the case status. No text in the admin row governs anything. Every
change is a new numbered version (`v1`, `v2`, ...); an earlier version is never
edited. The hash of the version in force goes into the receipt and into the pack.

| | |
| --- | --- |
| case id | `<case id>` |
| version | `<v1>` |
| supersedes | `<none, or the version this replaces>` |
| written at | `<ISO 8601, with the timezone>` |
| accepted by | `<the named case handler, and the time they accepted>` |
| customer | `<name, company, professional email>` |
| build | `<package name and version, and the sha256 of the file when it is later received>` |

## 1. The claims this note covers

The claims are enumerated here, in the customer's words where they are usable and
in a form both sides accept. The count is stated. The price covers the enumerated
claims and nothing outside them.

| # | claim | class | notes |
| --- | --- | --- | --- |
| C-1 | `<one verdictable proposition: one actor and precondition, one entry point or mechanism, one asserted result or impact>` | `<class>` | |
| C-2 | | | |
| C-3 | | | |

**Enumerated claims: `<n>`.** **Price: `<amount and currency>`, for one build and
the claims enumerated above.** A fourth claim, a second build, or a claim that
expands an actor, precondition, entry point, result, impact or build is a quote.
A clarification that narrows an enumerated claim is not a new claim.

## 2. The customer's affirmation

The customer affirms, in writing, that:

- they hold the right to test the build named above, and the basis of that right
  is `<state it: a program's terms, a contract, ownership of the asset>`;
- they hold the right to receive the assessment and the pack, and to act on it.

Arsenal records this affirmation. **Arsenal does not verify it**, and neither the
receipt nor the pack will say that it did: the basis is carried as
`client_attested` throughout.

## 3. The files, and how they travel

| file | what it is | expected size |
| --- | --- | --- |
| `<name as the customer will send it>` | `<build, policy document, log, screenshot, report>` | `<bytes>` |

Transfer method: `<the encrypted channel agreed for this case>`. No file is sent
through a public link, and nothing is attached to an email. The receipt names
every file as received, with its size and its sha256, and the hash of the whole
package manifest.

If a hash at intake differs from a hash the customer quoted, the file's identity
is unbound: the receipt is paused until the difference is resolved, and no verdict
is issued on the claims that rest on that file.

## 4. AI processing

`<Consent given | Consent refused>`

Without consent, no customer file, code excerpt, log, screenshot or report text is
sent to an external AI service. With consent, only the minimum material needed for
the assessment is sent, after redaction of secrets and unrelated personal data.
The pack discloses the AI service used, the categories of material sent, and the
date. Consent may be withdrawn for future processing; withdrawal does not undo
processing already disclosed in the pack.

## 5. Who may reach the files

| person or tool | role | reaches |
| --- | --- | --- |
| `<Nour Omar>` | named case handler | every file in this case |
| `<nobody else>` | | |

No other person, agent, contractor or sub-processor receives access unless they
are named in this note before transfer. Files are kept in a case-specific
location and are not shared between cases.

## 6. Retention and deletion

| material | kept for | then |
| --- | --- | --- |
| raw customer files and working copies | 30 days after delivery of the pack | deleted |
| material relevant to a dispute opened inside that period | until 30 days after the dispute closes | deleted |
| material from a case that is not accepted | 7 days | deleted |
| the acceptance note, the receipt, the file hashes and the delivered pack | 24 months | deleted, as the record of what was assessed and decided |

Deleted material may remain in encrypted backups for up to a further 30 days,
inaccessible except for disaster recovery, after which it is overwritten in the
ordinary backup cycle. The customer may ask for earlier deletion of raw files
after delivery; earlier deletion ends the possibility of reassessment from those
files, and a deletion record naming the case, the material deleted, the date and
any retained record is provided on request.

## 7. Reassessment

`<Included in the price for this case | A separate offer, quoted when it is asked for>`

Assessing evidence that was not supplied, where a verdict of `cannot_determine`
rests on it, is a further assessment unless this note expressly includes it.

## 8. The fee

The fee buys the assessment and the pack and is not contingent on the verdict.
Once the case is accepted and the pack delivered it is due whether the verdict is
`supported`, `not_supported` or `cannot_determine`: an `not_supported` verdict is a
completed assessment in which the evidence contradicts the claim, and a
`cannot_determine` verdict is a completed assessment in which the pack names the
critical link that is missing, unbound or inconclusive.

No pack fee is due for requesting a review, or while the identity of the files is
unresolved before acceptance. If, after acceptance, the assessment agreed here
cannot be carried out for a reason within Arsenal's control, that limitation is
not relabelled `cannot_determine`; the undelivered part is not charged, or is
refunded if already paid.

## 9. Acceptance

| | |
| --- | --- |
| accepted by | `<the named case handler>` |
| accepted at | `<ISO 8601, with the timezone>` |
| customer's copy sent | `<how and when, or that the customer signed the same version>` |
| this version's sha256 | `<sha256 of this document as sent>` |

Versions of this note:

| version | written at | what changed | sha256 |
| --- | --- | --- | --- |
| v1 | `<ISO 8601>` | the first version | `<sha256>` |
