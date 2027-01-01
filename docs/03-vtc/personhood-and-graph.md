# Personhood + relationships

The VTC ships two member-graph features in Phase 4:

- **Personhood** — a member asserts that they are a human, backed by
  evidence the operator's `personhood.rego` accepts: a third party's
  witness credential, or an identity verification this community
  performed in person. The flag lands as a `PersonhoodCredential` type
  on the member's VMC, which is what DTG Credentials means by a PHC —
  read [What this does and does not establish](#what-this-does-and-does-not-establish)
  before relying on it as one.
- **VRC graph** — members self-issue Verifiable Relationship
  Credentials declaring trust edges to other members, forming a
  community-internal trust graph.

Both surfaces are optional. Communities that don't need them never
emit the underlying audit events.

## Personhood lifecycle

```mermaid
stateDiagram-v2
    [*] --> NoPersonhood : member joins
    NoPersonhood --> Challenged : POST /v1/members/{did}/personhood/challenge
    Challenged --> NoPersonhood : challenge expires (10 min)
    Challenged --> Asserted : POST /v1/members/{did}/personhood/assert<br/>(VP signed by member)
    Asserted --> Revoked : POST /v1/members/{did}/personhood/revoke<br/>(admin / self / renewal-policy)
    Revoked --> Challenged : new evidence
    Asserted --> Asserted : renewal re-evaluates
    Revoked --> [*] : member departs
```

The flag lives on the Member row alongside an `asserted_at`
timestamp; tombstoning a member wipes both fields.

### Assertion ceremony

```mermaid
sequenceDiagram
    participant M as Member (subject)
    participant A as Asserter (admin / issuer)
    participant VTC as VTC

    A->>VTC: POST /v1/members/{did}/personhood/challenge
    VTC->>VTC: Store nonce in passkey_ks<br/>(10-min TTL, single-use)
    VTC-->>A: { challengeId, expiresAt,<br/>ext: { match-code } }
    A->>M: Out-of-band — share challengeId
    Note over A,M: Both derive the same 8-char code<br/>from challengeId and say it aloud
    M->>M: Assemble VP with<br/>witness credentials
    M->>VTC: POST /v1/members/{did}/personhood/assert<br/>(VP, includes challenge nonce)
    VTC->>VTC: 1) Load Member row (404 if missing)
    VTC->>VTC: 2) Consume challenge<br/>(400 on missing/expired/wrong-DID)
    VTC->>VTC: 3) Verify VP.holder == path-DID
    VTC->>VTC: 4) Verify each credential,<br/>leave out what does not verify
    VTC->>VTC: 5) Evaluate personhood.rego<br/>(default: a digest-bound witnessed/1 statement, or this<br/>community's own vetted/1 statement)
    alt policy allows
        VTC->>VTC: Set personhood=true<br/>Set asserted_at=now
        VTC->>VTC: Re-mint VMC with new flag
        VTC->>VTC: Audit: PersonhoodAsserted
        VTC-->>M: 200 + new VMC bundle
    else policy denies
        VTC-->>M: 403 + reason
    end
```

**VP-only assert** (Phase 4 D2): the request body is purely a
Verifiable Presentation. The handler verifies the VP and discards
it — no `personhood_evidence` JSON field, no separate signed-blob
shape. The verify-then-discard semantics keep PII out of the
request log.

### What the policy reads

`input.vp_claims.credentials` holds only credentials the VTC has verified, by
the check a credential in a join request gets:

- its issuer's proof verifies under the issuer's own published key;
- it is inside its validity window;
- its `credentialStatus`, where it has one, was read and is clear — a revoked
  credential does not count, nor does one whose status list cannot be read;
- its `credentialSubject.id` is the member who asserts, or, for a witness
  statement, a relationship DID the member [proved to control](#a-witness-statement-about-a-relationship-did).

A credential that fails is left out and logged with the reason; it does not
spoil the others. If nothing is left that the policy accepts, the assertion is
refused. So the `issuer` a policy compares is the DID whose key signed, in the
default policy and in one you upload, and a pseudonym is read only from a
credential the accepted provider signed. A statement under a predicate the
community has not registered still refuses the whole assertion.

A credential that arrives as a string (a JWT or an SD-JWT) is not read here.

One assertion carries at most 32 credentials, 16 of them witness statements,
and 256 KiB. A larger one is refused before anything it names is fetched, and
its challenge stays good. A presentation in a join carries at most 32 too, on
every way in (a submission, a supplement, an answered query, a wallet).

**A policy of your own must not rely on something being absent, nor count
credentials.** What does not verify is left out before the policy runs, so a
rule such as "no credential says X", "at most one credential" or "every
credential is from Y" is met by a credential that was left out. Ask for what
must be there, and for all of it on one credential:

```rego
allow if {
	some cred in input.vp_claims.credentials
	cred.issuer == "did:webvh:…provider"
	cred.credentialSubject.level == "high"
}
```

**The VTC must be able to read its own status list.** The community's identity
check names the community's status list, and the VTC fetches it like any other:
over `https`, at a public address. Where internal DNS gives the VTC a private
address for its own name, the list cannot be read, no check counts, and the
member sees only that the policy refused. The log then says `this community's
own status list could not be read`, with the address.

### Witness credentials

A Verifiable Witness Credential (VWC) is a DTG Verifiable Statement
Credential (`StatementCredential`) under the predicate
`https://registry.trustoverip.org/dtg/vsc/witnessed/1`; the VTC recognises it
by that predicate, never by a type string. It names the edge it witnessed
only by digest: `credentialSubject.object.digestMultibase`, a `sha2-256`
multihash over the witnessed relationship credential's JCS canonical form with
its top-level `proof` removed (DTG Credentials §Digest Encoding), and its
`credentialSubject.id` must be the **issuer** of that credential (the profile's
subject–object rule). Before policy runs, the VTC refuses any statement under a
predicate the community does not accept (the fail-closed accept list), and
leaves out any credential that does not verify ([above](#what-the-policy-reads)).
A VWC's subject must be the DID the member asserts with, or a relationship DID
the member [proves to control](#a-witness-statement-about-a-relationship-did) in
the same assertion. A join has no such proof ([what to
do](trusted-witnesses.md#which-did-the-witness-must-name)). Then,
for each `witnessed/1` entry, in this order, it checks that the issuer is a
witness this community [trusts](trusted-witnesses.md), that the outcome
evidence of the witnessing session travelled with the presentation and pairs
with the VWC, and recomputes the digest against every relationship credential
it holds — comparing decoded digest bytes, never encoded strings. It writes the
verdict onto the entry in `input.vp_claims.credentials` as `witness_binding`:

| `witness_binding.state` | Meaning |
|---|---|
| `untrustedWitness` | The issuer is not on the community's list of trusted witnesses. Nothing else is checked. The list is empty by default, so this is every VWC until the community names a witness. |
| `noOutcomeEvidence` | No outcome evidence for the session the VWC cites travelled with it, so it is not evidence that the witnessing completed (VTI-CMP-023). |
| `outcomeInvalid` | Outcome evidence for that session travelled with it but does not pair with it. |
| `bound` | The digest names an edge this community holds, issued by the statement's subject; `relationship_id` says which. |
| `subjectMismatch` | The digest names an edge held here, but someone other than the statement's subject issued it. Never evidence; `relationship_id` names the edge. |
| `unresolved` | A well-formed digest naming no edge held here. Not forgery — the edge may live on another community. |
| `absent` | The VWC carries no digest, so it witnesses nothing in particular. |
| `malformed` | The digest is not a `sha2-256` multihash. |

Every state after the first three implies the first three checks passed. The
verdict is the VTC's, not the presenter's: a `witness_binding` member inside a
presented credential never reaches the policy, and no policy can accept a VWC
the VTC refused as `untrustedWitness`, `noOutcomeEvidence` or `outcomeInvalid`.
In a personhood assertion such a VWC is left out before the policy runs, so the
policy doesn't see it at all.

The outcome evidence travels in the `vtc/members/personhood/assert` payload's own `outcomeEvidence`: an array of `{ "session", "outcome" }` objects,
one per VWC the member wants counted — the `evidence` that
`vta/witness/accept/0.2` returns. See [Trusted witnesses](trusted-witnesses.md).

#### A witness statement about a relationship DID

A member may keep a separate DID for each relationship, and a witness then names
that DID. `vtc/members/personhood/assert/0.3` lets such a VWC count: the member
adds `relationshipProofs`, one entry for each VWC about a relationship DID, at
most 16. An entry names the community, the member, the relationship DID, the
challenge and the digest of the VWC, and the relationship DID signs it. The VTC
counts the VWC only if every one of those is this assertion's own, and the proof
verifies under a key the relationship DID publishes. So an entry made for another
challenge, member or community counts for nothing. `assert/0.2` is still served;
there a VWC about a relationship DID doesn't count.

**The community keeps neither the entry nor the link between the two DIDs.** They
are read, checked and dropped: not stored, not logged, not in the audit trail. So
the VTC can't notice when the same relationship DID counts for a second member,
and the specification requires the community's policy to say that. The shipped
policy does:

> One relationship DID may count for more than one member

The VTC looks the relationship DID up during the assertion. A DID that lives at a
host (`did:web`, `did:webvh`) is read there, so **that host can see this
community ask for it**. A `did:key` or `did:peer` needs no host.

Where a proof doesn't verify, the VTC's log names the member and that it didn't
verify. It gives no reason, because the reason could name the relationship DID.
The lookup and everything it starts in the background run without logging.
Logging goes on for another request's own lookup of the same DID, and for a
connection to its host that such a lookup opened and that is still in use.

**Publishing the relationship is another matter.** The default policy counts a
VWC only for a relationship credential this community holds. When a member
publishes one under a relationship DID, the audit trail records which member did
it, so whoever may read the audit trail can link the two DIDs from there.

**If you uploaded a personhood policy of your own, add that sentence to it, as a
comment.** The VTC doesn't change your policy. It logs a warning at start while
the sentence is missing. A shipped default from an earlier release is replaced
by the current one.

#### What a refusal says

When the policy refuses, the answer says for each witness credential that didn't
count which one it was, by its position in the presentation, and why: for
example that its witness isn't trusted here, or that a relationship proof is
missing. It names no other person: a digest of an edge somebody else issued
(`subjectMismatch`) gets the same words as one that names no edge held here.

| Code | When |
|---|---|
| `presentationInvalid` | the presentation carries no challenge, or another one than the assertion names |
| `challengeExpired` | the challenge is unknown, used, past its ten minutes, or was opened for another member (that one stays good for its member) |

The **default policy accepts only `bound`**. A community that trusts
witnesses of edges held elsewhere can accept `unresolved` in its own
`personhood.rego` — still only from a trusted witness whose session completed:

```rego
allow if {
	some cred in input.vp_claims.credentials
	"StatementCredential" in cred.type
	cred.credentialSubject.predicate == "https://registry.trustoverip.org/dtg/vsc/witnessed/1"
	cred.witness_binding.state in {"bound", "unresolved"}
}
```

A VTC whose personhood policy is still a default an earlier release
installed — one that accepted any witness with a non-empty issuer, one
written for the credential shapes before the DTG v1 context, which recognises
no current witness statement, or one that reads the community's own identity
check as the retired plain `IdentityVerificationCredential` rather than as its
`vetted/1` statement — has it replaced by the current default at boot
(`policy::default::upgrade_stale_personhood_default`, decided by evaluating
the stored policy, not by its bytes). A personhood
policy an operator uploaded is never replaced.

Replacing or activating the personhood policy (`policy/upsert`,
`policy/activate` for purpose `personhood`) decides who this community
recognises as a person, so it takes the requester's gesture and the approval
of the other holders of `vtc.policy.admin @ policy:personhood` (kind
`policy.recognition.change`, **VTI-APV-023**), as an authority policy does
(VTI-VTC-022) — see [admin-access.md](admin-access.md) §3.2. In
single-administrator mode the bound gesture stands in, audited at `Critical`.
The capability itself is not authority-conferring: recognising a person grants
no power in the community, so granting `vtc.policy.admin @ policy:personhood`
is an ordinary grant. What is held for consent is each change it makes.

### The community's own identity check

The default policy accepts a second evidence shape: a **`vetted/1` statement
this community issued about this member**. That is the community's own
identity check — an administrator meets the person (at a desk or in person),
satisfies themselves that the DID they present is theirs, and the community
records the check under its own DID. The member later presents it over a
single-use challenge, and the community's own signature is the evidence.

The DTG VSC registry's `vetted/1`
(`https://registry.trustoverip.org/dtg/vsc/vetted/1`) admits two issuers: an
eligible member vetter, whose statement counts toward admission
([vetting](vetting.md)), and the community itself. The community does not mint
a separate credential type for its own check, so every identity check in the
graph has one shape, whoever made it:

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2",
               "https://registry.trustoverip.org/dtg/context/v1"],
  "id": "urn:uuid:…",
  "type": ["VerifiableCredential", "DTGCredential", "StatementCredential"],
  "issuer": "did:…community",
  "issuerScope": "public",
  "validFrom": "…", "validUntil": "…",
  "taskContext": "urn:uuid:<the issue request's id>",
  "taskDigestMultibase": "z…",
  "credentialSubject": {
    "id": "did:key:zMember…",
    "predicate": "https://registry.trustoverip.org/dtg/vsc/vetted/1",
    "object": { "value": {
      "community": "did:…community",
      "method": "inPerson",
      "documentClasses": ["nationalId"],
      "claimsVerified": ["name.legal"],
      "livenessConfirmed": true
    } }
  },
  "credentialStatus": { "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "…": "…" }
}
```

**No setup.** `vetted/1` is one of the core predicates every community accepts
from first boot. A community that deleted it from its accept list re-registers
it before recording checks.

**Per member** — after meeting them, a signed `vtc/endorsements/issue/0.1`
document with `typeUri` `vetted/1`:

```json
{
  "type": "https://trusttasks.org/spec/vtc/endorsements/issue/0.1",
  "payload": {
    "subjectDid": "did:key:zMember...",
    "typeUri": "https://registry.trustoverip.org/dtg/vsc/vetted/1",
    "claim": {
      "community": "did:…community",
      "method": "inPerson",
      "documentClasses": ["nationalId"],
      "claimsVerified": ["name.legal"],
      "livenessConfirmed": true
    }
  }
}
```

The `claim` is the statement's `object.value`, held to the registry's object
schema (`claimSchemaViolation` otherwise), and its `community` must be this
community's DID: a community records only its own checks. It carries none
of the three vetter-only members — `identityCommitment`,
`cardDigestMultibase`, `declaredRelationship` — and a claim with any of them is
refused: the salt behind `identityCommitment` travels to vetters inside the
card and must never reach the community, and the community is the party
weighing statements, not a related or unrelated vetter. A vetter's statement
always carries all three. The profile requires a task citation, and the exchange the community
recorded its check in is this issue request: `taskContext` is the request
document's `id` and `taskDigestMultibase` its task digest. Issuance is
admin-or-issuer gated, consumes a slot on the community's revocation status
list and is recorded as an endorsement row, so withdrawing a check later is
`vtc/endorsements/revoke/0.1` rather than anything personhood-specific
(`vtc-service/src/endorsements/ops.rs`,
`credentials::dtg::issue_vetted_statement`).

A community enforcing one membership per person also passes the person's
uniqueness pseudonym, as the `org.openvtc.uniqueness` payload extension; it is
bound server-side and never written into the statement (see [binding at
issue](#the-communitys-own-check-binding-at-issue)).

**The statement is evidence, not a status.** Personhood remains this
community's decision, recorded on the member's VMC (the `PersonhoodCredential`
hint) when the assertion succeeds. A verifier acts on that decision, not on
the statement.

The member then runs the normal challenge + assert flow, presenting that
statement. The VTC verifies it first ([what the policy
reads](#what-the-policy-reads)): signed by the community, in force, not revoked.
Then four bindings have to hold, and each is enforced by the default policy:

| Binding | Why it is there |
|---|---|
| `issuer` == this community's DID, by its verified signature | Anyone can sign a statement under a public predicate — a member vetter included, whose statement is admission evidence, not this community's check. Without this, any issuer anywhere could unlock personhood here. |
| `credentialSubject.id` == the asserting member | The route's holder-match binds the *presenter*; this binds the *statement*, so a member cannot present a check made of someone else. |
| `object.value.community` == this community's DID | `vetted/1` counts for the one community it names. |
| `credentialSubject.predicate` is `vetted/1` | A role VAC, a VMC and an `endorses/1` statement are also community-issued and also name the member. Without the predicate check, every member holding one would satisfy the policy — which is every member. |

Identity credentials from outside providers (`acceptedIdvps`) are not
`vetted/1` statements and are unchanged: they are any W3C credential meeting
the community's identity-proofing rules, read for a pseudonym under
[One membership per person](#one-membership-per-person).

#### The spoken match code

`challengeId` is a UUID: fine on a wire, hopeless read aloud. The
challenge response therefore also carries an eight-character code under
`ext["org.openvtc.match-code"]`:

```json
{
  "challengeId": "6f1c4f9e-7c2a-4f4b-9a3e-2b1d0c5e8a77",
  "expiresAt": "2026-08-24T10:15:00Z",
  "ext": { "org.openvtc.match-code": "7F4K-2QX9" }
}
```

It is **derived from the challenge id** (`SHA-256`, Crockford base32 —
no `I`, `L`, `O` or `U`, so nothing in it is mishearable), never
transmitted as an independent secret and never accepted as one. Both
parties compute it from the `challengeId` they already hold and say it
to each other; nothing checks it server-side, because there is nothing
it could prove that `proof.challenge` does not already prove. It is a
confirmation channel — a Bluetooth pairing code, not a password.

The code rides in `ext` rather than as a top-level field because
`vtc/members/personhood/challenge/0.1`'s response schema is
`additionalProperties: false`; `ext` is what the framework reserves for
ecosystem-defined members (SPEC §4.5.1), and its key pattern is why the
member is `match-code` and not `matchCode`.

#### What this does and does not establish

DTG Credentials §Personhood Credentials requires governance enforcing
**both** real human personhood **and exactly one membership per
person**. The community's own identity check is evidence for the first only — see
[Declaring personhood governance](#declaring-personhood-governance) for
publishing the claim, and [One membership per
person](#one-membership-per-person) for the second half.

### Declaring personhood governance

The spec puts PHC status outside the credential: *"PHC status is
determined by governance and trust registries, not by credential
structure"*, and the `PersonhoodCredential` type this daemon stamps on a
vetted member's VMC is *"a non-authoritative hint"*. §Governance
Considerations is blunter: *"Whether a VMC qualifies as a PHC is a
governance determination, not a schema property."*

So a community publishes what its governance requires, on its profile:

```json
"personhood": {
  "realHuman": true,
  "singleMembership": true,
  "acceptedIdvps": ["did:webvh:idvp.example"],
  "governanceFrameworkUrl": "https://acme.example/governance"
}
```

This is served **unauthenticated** at `GET /v1/community/public-profile`,
because the party who needs it is a verifier holding one of your VMCs —
someone who is not a member and has no token.

Both booleans default to `false`. A community that has not considered the
question asserts nothing, which is the only safe default for a claim a
verifier may act on.

**Setting both requires naming at least one accepted IDVP.** A community
claiming PHC status while naming nobody it trusts to verify identity has
not written its governance down, and a verifier cannot tell an unwritten
policy from a permissive one. A community that checks identities itself
lists its own C-DID — it is acting as its own identity-verification
provider. Its checks are `vetted/1` statements, which carry no pseudonym;
the uniqueness half is the pseudonym binding it makes server-side when it
records the check (see [the community's own
check](#the-communitys-own-check-binding-at-issue)).

### One membership per person

`singleMembership` is not just a declaration: **setting it turns on
enforcement.** The published claim and the check are the same switch, so a
community cannot advertise PHC status to verifiers while quietly not
checking it.

Nothing in the credential graph distinguishes one person with two DIDs
from two people — a member who joins twice presents two perfectly valid
sets of evidence, and every check passes twice. The community needs an
anchor that is stable per human, and it must come from outside.

That anchor is a **pseudonym**: an IDVP that can actually deduplicate
people — a state eID scheme, a biometric provider, a bank — derives a
deterministic value per (person, community). The same person returning
yields the same pseudonym; a different community yields an unlinkable
one. This is the rate-limiting-identifier construction from [Personhood
Credentials (Adler et al. 2024)](https://arxiv.org/abs/2408.07892), which
the spec's PHC definition cites.

From an outside provider, the daemon reads it from
`credentialSubject.pseudonym`, and **only from an issuer in
`acceptedIdvps`** — a foreign IDVP's IDVC — and claims it at personhood
assert.

#### The community's own check: binding at issue

The community's own `vetted/1` statement has a registry-fixed
`object.value` with no pseudonym member, and the community never writes one
into anything it signs. Instead the operator who made the check hands the
pseudonym to the community **at issue**, as a payload extension on
`vtc/endorsements/issue/0.1`:

```json
{
  "typeUri": "https://registry.trustoverip.org/dtg/vsc/vetted/1",
  "subjectDid": "did:key:zMember…",
  "claim": { "community": "did:…community", "method": "inPerson", "…": "…" },
  "ext": { "org.openvtc.uniqueness": { "pseudonym": "<per-person value>" } }
}
```

(`cnm member endorse … --uniqueness-pseudonym <value>`; the console does not
issue this check yet.) The community binds it to the subject in the same
pseudonym store, before anything is minted:

- a pseudonym already bound to a **different** member refuses the issue
  (`taskFailed`, `details.reason` `conflict`), and no statement is minted;
- the same member again succeeds;
- the extension is read only under `vetted/1`, and only as
  `{ "pseudonym": "<non-empty string>" }` — anything else is
  `malformedRequest`.

At personhood assert, the community's own `vetted/1` statement about the
member satisfies `singleMembership` **only if** the community holds a
binding for that member DID. Revoking the statement
(`vtc/endorsements/revoke/0.1`) releases the binding it made; a binding an
outside provider's credential made is not touched.

An assertion with neither an accepted pseudonym nor a bound community check
is refused with `personhood-pseudonym-missing`; one whose pseudonym another
member already holds is refused as a conflict, worded so it does not
disclose who that member is.

**The pseudonym itself is never stored.** It is a stable per-person
identifier, so a database full of them is the correlation target the
construction exists to avoid. What is stored is a salted digest keyed to
this community, which answers "is this person already here" and nothing
else.

**Claims are released on purge** — not on personhood revoke, and not on
leaving. Revoking personhood withdraws the community's assertion; it is not
evidence that the human stopped existing, and they are still a member.
If either released the claim, one-membership-per-person would be defeated
by revoking and rejoining under a fresh DID. The one other release is
revoking the community's own `vetted/1` statement, which withdraws the check
the binding was made on.

**A binding follows its member to a new DID** (`vtc/members/rotate`,
`acl/swap-key`), so the person stays known as one member and the next holder of
the old DID has nothing of theirs. A statement names the old DID, though: to
assert again under the new one, the member needs a new one, issued with the same
pseudonym.

A member who changed their DID under a release that did not do this has the
binding left with the old DID, and their next assertion is refused as a
conflict. `vtc personhood list` shows it: the old DID with a binding and no
mark. Release it there (`vtc personhood release --did <old did> --all`), then
issue the statement again, or have the member assert again. Do both soon: until
then nothing keeps the person from being bound to another member.

**An operator can release a binding on the host**, for one that was made in
error. With the daemon stopped:

```sh
vtc personhood list                                  # marks, checks and bindings
vtc personhood release --did <did> --binding <id>    # one of them
vtc personhood release --did <did> --all             # every one the member holds
```

The person behind a released binding can join again under another DID, and the
member needs a new binding for their next assertion. The mark itself stays until
it is revoked. The daemon audits the release at its next start, as
`AclBreakGlassWritten` with the command `vtc personhood release`.

#### What this still does not give you

The guarantee is the IDVP's, not the community's. Uniqueness is exactly as
good as your accepted providers' deduplication — which is why the spec
makes acceptable IDVPs part of what governance must publish.

**The community's own check is the weak case.** When the community binds
the pseudonym itself, uniqueness is as good as the value the operator
supplies: one derived from a document the operator saw (a hash of a national
ID number, say) deduplicates as well as that document does; one that is an
administrator's judgement that they have not met this person before supports
one-membership-per-person only in a community small enough for one person to
hold in their head. Say which in your governance framework rather than
letting the flag imply more.

Finally, this is per-community by definition — the spec's glossary says
*"exactly one membership in that VTC"*. Personhood that means something
*across* communities is a VTN-level property; see the spec's VTN
definition and the [First Person Network](https://www.firstperson.network/).

### Revocation

Three triggers:

| Trigger | Audit `reason` field |
|---|---|
| Admin via `DELETE /v1/members/{did}/personhood` | `"admin"` |
| Self via `DELETE /v1/members/me/personhood` | `"self"` |
| Renewal-policy downgrade (operator-configured) | `"renewal-policy"` |

The third is the operator-configurable failure mode discussed in
[`community-lifecycle.md`](community-lifecycle.md#renewal-failure-modes).

## VRC trust graph

A Verifiable Relationship Credential declares "I, member A, trust
member B in some specific way". The VTC stores the VRC only if the
member publishing it holds a **complete** membership, and then if the
`relationships` policy admits it (by default: the authenticated member is
current for a pairwise VRC, and both named parties are current for an
attributed one). Listing endpoints strip VRCs naming a `Purge`-departed
member.

### Publishing needs a complete membership

DTG Credentials (*Edge Verifiability*) counts a VRC as a DTG edge only when
its issuer's membership in a community the verifier accepts is complete: the
community's grant and the member's acknowledgement (the member-issued VMC),
bound to that grant, both in force. Everything this community stores is
counted as a DTG edge — the connections graph's `complete`, the edges
personhood's witness statements bind to — so the check is made at
publication, by the host, before the policy runs, and no policy can widen it.
It holds on both routes the specification recognises here:

- **Attributed** (*by disclosure*): the VRC names the membership DID.
- **Pairwise** (*by linkage to the verifier*): the VRC names a relationship
  DID. The member signs the publish document under their membership DID and
  carries a publish authorization signed by the relationship DID, bound to
  that document and to the VRC's digest. So both identifiers' controllers
  take part, and only this community learns the link between them.

A current member whose acknowledgement is missing, unbound or outside its
window is refused with `MembershipIncomplete`. The fix is to send the
member VMC (`vtc/members/vmc/0.1`; the console's **Request member VMC**) and
publish again. Edges stored before this check stay stored; the check
applies from now on.

```mermaid
graph LR
    A[Member A]
    B[Member B]
    C[Member C]

    A -->|VRC: 'trusts'| B
    B -->|VRC: 'trusts'| C
    C -->|VRC: 'trusts'| A
    A -->|VRC: 'recommends'| C

    classDef mem fill:#e9d7f7,stroke:#7e3fa6,color:#3a0a5a
    class A,B,C mem
```

### Publication

```mermaid
sequenceDiagram
    participant Issuer as Member A (issuer)
    participant VTC as VTC
    participant Subject as Member B

    Issuer->>Issuer: Mint VRC locally<br/>(sign with own key)
    Issuer->>VTC: POST /v1/relationships<br/>(VRC body)
    VTC->>VTC: Verify caller is issuer of VRC
    VTC->>VTC: Verify VRC proof against issuer's resolved DID
    VTC->>VTC: Require the publishing member's<br/>membership to be complete
    VTC->>VTC: Evaluate relationships.rego<br/>(default: both parties current members)
    VTC->>VTC: Idempotent on SHA-256 of VRC body
    VTC->>VTC: Persist row (relationships keyspace)<br/>+ secondary index (relationships_by_did)
    VTC->>VTC: Audit: VrcPublished
    VTC-->>Issuer: 201 + relationship_id
    Note over Subject: B can query their incoming VRCs<br/>via GET /v1/members/{did}/relationships
```

The secondary index makes the per-DID lookup O(matched rows)
rather than scanning the entire VRC table.

### `issuerScope` and the identifier form

Every VRC (and VPC) must declare the DTG `issuerScope` of its issuer's
identifier; the VTC refuses one without it. The publish path reads the
**identifier form** the `relationships.rego` policy sees as
`input.identifier_form` from that declaration, and passes the raw value too, as
`input.issuer_scope`:

| VRC `issuerScope` | `identifier_form` | Meaning |
|---|---|---|
| `pairwise` | `pairwise` | A relationship DID for this one counterparty — the same claim. Must carry a publish authorization (`pop`), and is refused if the DID already has an edge to anyone else. |
| `directed` | `attributed` | A persona recognised by a set of counterparties. |
| `public` | `attributed` | An identifier anyone can recognise, such as the member's membership DID. |

`attributed` has no `issuerScope` of its own: it means "not
per-counterparty", which `directed` and `public` both are — a policy that
needs to tell them apart reads `issuer_scope`. A VRC issued under the
caller's **membership DID** cannot truthfully declare `pairwise` (the whole
community recognises it) and is refused with `publish:vrcInvalid`. Whether a
`pop` is needed is unchanged: it is required whenever the VRC's issuer is not
the document signer.

### Listing + filtering

`GET /v1/members/{did}/relationships` returns every VRC where the
DID is issuer or subject. The handler strips VRCs whose **other
party** has departed with `Purge` disposition — the VRC's
counter-party is permanently anonymised, so the listing hides the
relationship to preserve the §12.3 spec invariant.

VRCs naming a `Tombstone` or `Historical` departure stay visible
(the counter-party's DID is still recoverable).

### Self-issued only (MVP)

Bilateral counter-signing (where B confirms A's VRC) is **v2**.
For Phase 4, every VRC is self-issued by the originator.

### The connections graph: half-edges vs complete edges

`GET /v1/relationships/graph` (admin-only) returns the whole edge
set for the admin UI's connections view. DTG Credentials defines a
DTG edge as **two** VRCs, one in each direction, so the response
groups by unordered pair rather than listing one entry per stored
credential:

```json
{
  "nodes": [{ "did": "did:key:zA" }, { "did": "did:key:zB" }],
  "edges": [{
    "endpoints": ["did:key:zA", "did:key:zB"],
    "halves": [
      { "id": "…", "issuerDid": "did:key:zA", "subjectDid": "did:key:zB", "createdAt": "…" },
      { "id": "…", "issuerDid": "did:key:zB", "subjectDid": "did:key:zA", "createdAt": "…" }
    ],
    "complete": true
  }]
}
```

`complete` is true only when an **in-force** VRC exists in both
directions. A single-direction edge is a *half-edge* — one party's
claim that the other has not answered.

"In force" and not merely "present": a half whose VRC has expired,
or which has been suspended, superseded or withdrawn, no longer
completes an edge. Before this the graph was read back without
re-checking anything, so a half-edge whose reciprocal had expired
years ago was indistinguishable from a live mutual relationship.
The halves themselves are still listed whatever their state — the
credential was published, and hiding it would make a lapsed edge
look like one that never existed.

The distinction matters because it is what replaced a check.
Publishing used to require the subject to be a current member; that
check was the community asserting on the subject's behalf that the
edge was legitimate. #1061 dropped it, on the DTG rule that
"community membership is not a precondition for issuing, holding,
or presenting a VRC", and on the reasoning that the subject's
consent to an edge is *their publication of the reciprocal VRC*.
That consent signal is only visible to an operator if the graph
shows whether the reciprocal VRC arrived — which is what
`complete` is.

`endpoints` is DID-sorted so a pair has one identity whichever
half was published first. `halves` can hold more than two entries:
idempotency is keyed on the credential hash, not on direction, so a
party can publish several VRCs the same way round. That does not
make an edge complete — the check is for a VRC in each direction,
not for two credentials.

Design record:
[`../05-design-notes/vrc-publish-proof-of-possession.md`](../05-design-notes/vrc-publish-proof-of-possession.md).

### Edge lifecycle: suspend, restore, supersede

An edge used to have two states — published, and deleted. A
community with a reason to stop relying on one *temporarily* had to
destroy it, and the member had to re-issue and re-publish to get it
back. That is not a smaller version of revocation; it is a
different act.

| Verb | Endpoint | Reversible |
|---|---|---|
| suspend | `POST /v1/relationships/{id}/suspend` | yes, by restore |
| restore | `POST /v1/relationships/{id}/restore` | — |
| supersede | automatic, on publishing a new VRC to the same counterparty | no |
| withdraw | `DELETE /v1/relationships/{id}` (deletes the row) | no |

Suspend and restore are authorized exactly as revocation is: the
issuer's session DID, an admin, or — for an edge published under a
pairwise relationship DID — a `VrcSuspendAuthorization` /
`VrcRestoreAuthorization` proving control of that DID, in the same
request-body `pop` field revocation uses. Both take an optional
`reason`, stored verbatim on the event and in the audit trail.

Neither touches the credential. The VRC's signature, its window and
its digest are unchanged; what changes is what the community has
recorded against it. That separation is what lets suspension exist
at all for a credential type that deliberately carries no
`credentialStatus` (planning-review D7).

**Supersession is automatic.** Publishing a second VRC to a
counterparty you already have an edge to records the displacement
on the earlier row. DTG Credentials requires an R-DID to be unique
per counterparty, so the (issuer, subject) pair *is* the
relationship, and re-issuing to it is a renewal or a correction
rather than a second relationship. Re-sending an identical
credential is still idempotent and displaces nothing.

**Restoration reverses a suspension and nothing else.** An edge
that has been superseded or withdrawn is terminal — you give effect
back by issuing a fresh VRC, which produces a new signature, a new
window and a record that a *new* assertion was made. Restoring an
edge whose `validUntil` passed while it was suspended succeeds and
still reports `expired`: a recorded event can put an artifact out
of force at any time, but no event can put one **into** force that
its own window excludes.

The precedence rule is stated once, in
`vtc-service/src/credentials/lifecycle.rs`, and every read path
resolves through it rather than re-deriving dates at the call
site.

## Community statements

Phase 4 also adds community-issued statements under an in-process
predicate registry. See [`credentials.md`](credentials.md#statements-and-the-predicate-accept-list)
for the issuance + revocation flow. Three pieces compose:

1. **Predicate accept list** — the registered endorsement types
   (`vtc/endorsement-types/register/0.1`) are predicate IRIs, each with an
   optional JSON Schema for the statement's `object.value`. Seeded once with
   the DTG VSC registry's core predicates; fail-closed for presented
   statements.
2. **Issuance** — Issuer role (or admin) sends
   `vtc/endorsements/issue/0.1` with predicate (`typeUri`) + subject +
   claim; the VTC mints a `StatementCredential` (a VEC under `endorses/1`,
   or the community's own identity check under `vetted/1`, citing the issue
   request — see [the community's own identity
   check](#the-communitys-own-identity-check)). `witnessed/1` and
   `presented/1` are `predicateNotIssuable`.
3. **Revocation** — `vtc/endorsements/revoke/0.1` flips the shared
   status-list slot.

The reserved type URI `role:vetter` is blocked from registration: it is the
workspace's own row kind, and roles are VACs, never endorsement types.

## Audit events

| Event | When emitted |
|---|---|
| `PersonhoodAsserted { reason, asserter_did_hash }` | Successful `assert` |
| `PersonhoodRevoked { reason, revoker_did_hash }` | Any revoke path |
| `VrcPublished { vrc_id, issuer_did_hash, subject_did_hash }` | `POST /v1/relationships` success |
| `VrcRevoked { vrc_id }` | `DELETE /v1/relationships/{id}` |
| `VrcSuspended { vrc_id, recorded_by, reason? }` | `POST /v1/relationships/{id}/suspend` |
| `VrcRestored { vrc_id, recorded_by, reason? }` | `POST /v1/relationships/{id}/restore` |
| `VrcSuperseded { vrc_id, superseded_by_digest_multibase }` | A later VRC to the same counterparty displaced this one |
| `CustomEndorsementIssued { endorsement_id, type_uri, ... }` | Endorsement issuance |
| `CustomEndorsementRevoked { endorsement_id, type_uri }` | Endorsement revoke + paired `StatusListFlipped` |
| `EndorsementTypeRegistered { type_uri }` | Admin uploads type |
| `EndorsementTypeDeleted { type_uri }` | Admin deletes unused type |

All actor DIDs are HMAC-hashed per the §11.1 PII policy.

## CLI quick reference

```sh
# Personhood — revoke a member's personhood credential (admin)
cnm member revoke-personhood <did>

# On the host, daemon stopped: what each mark rests on, and its bindings
vtc personhood list
vtc personhood release --did <did> --binding <id>

# Relationships (a member, as their own DID)
cnm member relationships list <did>
cnm member relationships publish ./signed-vrc.json   # a self-issued, signed VRC
cnm member relationships revoke <id>
```

Challenging and asserting personhood has no CLI verb: the member's wallet
sends `vtc/members/personhood/challenge/0.1` and then
`vtc/members/personhood/assert/0.3` with the evidence.

## See also

- [Community lifecycle](community-lifecycle.md) — personhood
  interacts with renewal failure modes.
- [Credentials](credentials.md) — VRC + custom endorsement
  status-list mechanics.
- [VTC MVP spec §6.4, §7, §12.3](../05-design-notes/vtc-mvp.md).
