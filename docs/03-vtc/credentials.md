# Credentials

The VTC issues W3C Verifiable Credentials, all using the
`eddsa-jcs-2022` data-integrity proof suite from
`affinidi-data-integrity`. Every **DTG** credential it mints conforms to the
DTG Credentials Core Specification's v1 context — `@context`
`["https://www.w3.org/ns/credentials/v2", "https://registry.trustoverip.org/dtg/context/v1"]`,
`type` `["VerifiableCredential", "DTGCredential", <exactly one subtype>]` and a
top-level `issuerScope`: the community issues as itself, under its own DID,
declaring the scope configured as `[credentials] issuer_scope`
(`vtc-service/src/credentials/dtg.rs`). The default is `public`, for a
community open to outsiders; `directed` is the minimum DTG Core allows a
community, for one whose identifier is shown only to the parties it deals
with. `pairwise` is refused — a community is never pairwise:

```toml
[credentials]
issuer_scope = "directed"   # or "public", the default
```

A verifier on this release accepts a community credential (VMC, role VAC)
declaring either. One on an earlier release accepts only `public`, so a
community configured `directed` needs its counterparties on this release or
later. Ingress admits the DTG v1 and v2 contexts second
(`DTG_CONTEXT_V2` is v1 plus a VAC's `purposes`). The retired
`firstperson.network` context, and the retired endorsement and witness types,
are refused on ingress with no alias (`credentials/ingress.rs`).

| Credential | `type` | Subject | Issued by | Typical issuance trigger |
|---|---|---|---|---|
| **VMC** — Verifiable Membership Credential (the grant) | `MembershipCredential` (+ optional `PersonhoodCredential` hint) | Member DID | VTC | On join approval, on renewal, on DID rotation |
| **Role VAC** — Verifiable Authority Credential | `AuthorityCredential`, `authority` `{ scope: <community DID>, actions: ["role:<role>"], maxAttenuation: 0 }` | Member DID | VTC | On admission with a role, role change, renewal, rotation; a vetter grant (`role:vetter`) |
| **VSC** — Verifiable Statement Credential | `StatementCredential`, `predicate` = a registered predicate, `object.value` = the claim | Member DID | VTC on behalf of Issuer role | `vtc/endorsements/issue/0.1`; a VEC under `endorses/1`, or the community's own identity check under `vetted/1` (see [personhood](personhood-and-graph.md#the-communitys-own-identity-check)) |
| **VIC** — Verifiable Invitation Credential | `InvitationCredential` | Invitee DID | VTC | `vtc/invitations/issue` |
| **VRC** — Verifiable Relationship Credential | `RelationshipCredential`, with the issuer's own `issuerScope` | Other member's DID | Member (self-issued) | `vtc/relationships/publish` |

A role VAC's action is `role:` followed by the ACL role's wire name —
`role:admin`, `role:moderator`, `role:issuer`, `role:member`,
`role:custom:<name>` — so a recognising community maps it back to a role
exactly; the vetter grant's is the bare `role:vetter` the vetting
specifications name.

## Credential lifecycle

```mermaid
graph TB
    issue[Issue credential]
    slot[Allocate status-list slot<br/>via slot allocator]
    sign["Sign through the Issuer<br/>(level 1: cached key; level 2: VTA attest)"]
    persist[Persist credential row]
    audit_i[Audit: VmcIssued / VecIssued / ...]
    return[Return signed VC<br/>+ status-list reference]

    issue --> slot --> sign --> persist --> audit_i --> return

    use([External verifier reads VC])
    fetch[GET /v1/status-lists/&#123;purpose&#125;]
    check[Check bit at credentialStatus.statusListIndex]

    use --> fetch --> check

    revoke[Revoke credential]
    flip[Flip status-list bit to 1]
    audit_r[Audit: StatusListFlipped<br/>+ CredentialRevoked]
    persist_r[Update credential row]

    revoke --> flip --> audit_r --> persist_r
```

Bit flipping is the source of truth for revocation — the credential
itself stays in the issuer's records, but the verifier sees the
slot as revoked the next time they fetch the public list.

## VMC details

A VMC contains:

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2",
               "https://registry.trustoverip.org/dtg/context/v1"],
  "id": "urn:uuid:…",
  "type": ["VerifiableCredential", "DTGCredential", "MembershipCredential",
           "PersonhoodCredential"],
  "issuer": "did:webvh:community.example.com:abc",
  "issuerScope": "public",
  "validFrom": "2026-05-14T...",
  "validUntil": "2026-06-13T...",
  "credentialSubject": { "id": "did:key:z6Mk..." },
  "credentialStatus": {
    "id": "https://community.example.com/v1/status-lists/revocation#42",
    "type": "BitstringStatusListEntry",
    "statusPurpose": "revocation",
    "statusListIndex": "42",
    "statusListCredential": "https://community.example.com/v1/status-lists/revocation"
  },
  "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "..." }
}
```

`validUntil` is **mandatory + finite**, defaulting to 30 days
(configurable per community). External verifiers MUST see a bounded
VMC. Inside the community the ACL is authoritative — expired VMC
does NOT lock the member out (renewal is unconditional on ACL
membership).

## Reading a member's credentials

`GET /v1/members/{did}/credentials` (Trust Task
`vtc/members/credentials/0.1`, admin only) returns the documents the
community holds for one member, verbatim:

- `membershipCredential` — the VMC this community issued (the grant);
- `roleCredential` — the role VAC;
- `memberVmc` + `memberVmcReceivedAt` — the member-issued reciprocal VMC
  (the acknowledgement that completes the edge), always as a pair;
- `memberVmcBound` — always present: whether the acknowledgement's digest
  was verified against the grant when it arrived.

A missing document is a real answer, not an error: a member who has not
sent their half of the pair comes back with `memberVmcBound: false` and no
`memberVmc`. An unknown member is a 404 carrying
`code: "vtc/members/credentials:notFound"`.

The member-issued acknowledgement is a DTG `MembershipCredential` issued by
the member about the community, whose `credentialSubject.digestMultibase`
digests the grant. The member may declare whatever `issuerScope` is true of
its DID; the grant it acknowledges must declare `public`, and an
acknowledgement of a grant that does not (one stored before the v1 context)
completes no edge — the member renews first. `members/show` still carries
only the identifiers — this task is for one member, never a roster.

Every read writes a `MemberCredentialsRead` audit row naming the documents
disclosed (not their contents), because the response is the credential
bodies themselves. The admin console's member detail page reads this route
for its **Credentials** card, and where the edge is not bound it shows the
grant on record beside the digest the acknowledgement names, so the reason
— and the next step, **Request member VMC** — is visible.

## Status list mechanics

```mermaid
graph LR
    subgraph Issuance
        new[New credential] --> alloc[allocator.next_slot]
        alloc --> slot42[slot 42]
        slot42 --> vc[credentialStatus.statusListIndex = 42]
    end

    subgraph Revocation
        rev[Admin revokes / member self-removes]
        rev --> bit["storage.flip(slot=42, value=1)"]
        bit --> list["BitstringStatusList credential<br/>(bit 42 now 1)"]
        list -->|GET /v1/status-lists/revocation| verifier[External verifier]
    end
```

Two status lists exist by default:

- `revocation` — flipped on member removal, credential revocation,
  custom endorsement revocation. Once flipped to `1`, never flips
  back (permanent revocation).
- `suspension` — flipped on admin suspension, can flip back to `0`
  on un-suspend.

Both lists are minted at first boot once `public_url` is configured;
the list URLs are baked into each credential's `credentialStatus`
field so verifiers can locate them.

### Who signs, by key assurance level

Every credential the community issues goes through one issuer
(`credentials::Issuer`), which reads the community's key assurance level
from its own DID document (`keyAssurance`, VTI-KEY-197):

- **Level 1** — the community's one key, held in its key bundle, signs as it
  always has; the bytes are unchanged.
- **Level 2 or 3** — every credential is an attestation artefact
  (VTI-KEY-080): the community's VTA signs it with an `attestation` key
  through `vta/dids/attest`, and the community checks the reply against its
  own published document before using it. The service holds only its
  operational key and never signs a credential with it, nor falls back to it
  when the VTA does not answer: an interactive request then fails, and is
  retried by whoever asked. Invitations (VICs) are credentials like the rest
  (VTI-KEY-080 item 5) and are attested through the VTA too. Group, badge and
  ticket credentials, which the VTA signs as the group, the event or the
  community, use `vta/dids/attest` instead of `keys/sign-document` when the
  signing identity's own document declares level 2. Audit checkpoints are
  signed with the operational key.

The level only goes up. The highest level ever read for a DID is recorded in
the `community` keyspace, and a document that later declares less — a
truncated log from the host, a stale local `did.jsonl`, a rollback — is
logged as a `security_alert` and ignored: a level-2 community never signs
locally again. For its own DID the community reads both its local log and
the resolved document and takes the higher level. A read is used for at most
five minutes; a raise re-reads at once.

A floor is recorded only where the identifier's history can be checked: the
community's own DID, and `did:webvh`, `did:webs` and `did:scid` identifiers.
A `did:web` document is whatever its host serves today, so a level read from
one is neither recorded nor honoured. `vtc setup` seeds the community's floor
from the level the provisioned bundle and its `did.jsonl` declare, so a
level-2 community is never read as level 1 by its first boot. A backup
restore keeps, for each DID, the higher of the restored floor and the one
already recorded: restoring an older backup never lowers it. An existing floor
row that cannot be read is kept through a restore and fails closed: every read
of that DID's level is refused, so nothing is issued as or verified against
it. There is no repair path yet (no task, offline command or restore replaces
the row), so report one if the log names it.

One exception keeps a level-1 community issuing while its document cannot
be read at all (no local log, the resolver down): if its key bundle has no
key roles and no level of 2 or more was ever recorded for it, it signs with
its one key, and logs `key_assurance_assumed_level_1`. A key-role bundle, a
recorded level of 2 or more, and every identity the VTA holds (groups,
events, badges) still fail closed.

### Signed when it changes, served as stored

A status list is signed when it changes, not when it is fetched. Every
change to a list wakes a publisher that signs the list as it then stands and
stores the signed copy beside the list, with a digest of the list it signed
and of who signed it (the community's DID, its level and its attestation
keys); `GET /v1/status-lists/{purpose}` serves that stored copy, byte for
byte, once its encoded list is checked against the digest, and never signs or
waits itself. A copy older than the list (after a failed signature, a crash
or a restore), or signed before a key rotation or a raise, is recognised by
its digest and signed again; an unchanged list is never re-signed, at any
level.

Admitting a member reserves a slot in the revocation list and lets the
list's lock go before the credentials are signed, so a revocation never
waits on the VTA. A slot whose credentials fail definitively (the VTA
refused, or nothing was sent) is released. A slot whose failure is ambiguous
— a timeout, or a transport lost after the VTA may have signed — is kept
assigned, never reused, and has its bit set: a credential the VTA signed but
the community never saw must not share an index with a later member's, and
it belongs to nobody admitted, so it reads as revoked. The bit and a count of
kept slots (`keptSlots` on the list's row) are written under the list's lock
before anything else happens, the publisher re-signs the list, and the keep
is logged as a `security_alert` with the event `status_list_slot_kept` and
the running count. Each kept slot costs one slot of capacity, so a count that
keeps rising means the VTA link is failing: fix it. The occupancy warning
(`status_list_occupancy_warning`) reports `members` and `kept_slots` apart.

Each reservation is also listed on the list's own row (`pending`, never
published) until it is settled: released or kept as above, or confirmed once
the member record or invitation naming the slot is stored. Every one of those
changes is the same row write as the slot's, so the record can never outlive
the reservation. If the service stops in between, the next start settles what
it left before serving anything, whether or not `public_url` is set, and
refuses to start if it cannot. A slot a record names was issued and is left
alone: a member's or invitation's, an endorsement or vetter-grant row's, a
registration's `ticketSlot`, or the authority of a group or an event's
identity. Any other is kept exactly as an ambiguous failure
is (bit set, counted, `status_list_slot_kept`), because whether the VTA signed
a credential naming it cannot be known. A request cancelled while it holds a
reservation (a timeout, a client gone) keeps the slot at once, the same way.
A backup import does not settle the restored list's reservations, because
issuance is live during an import. It logs a `security_alert` when there are
any, and they are settled at the next start, so restart after restoring.
Rolling back to a binary older than this drops the record on its next write
to the list, so roll back only with no admission in flight.

Admissions, invitations, endorsements, vetter grants, personhood and a new
group's or event identity's authority all reserve this way. A badge shared
outside the community records its holder's slot before signing, under a lock,
so it needs no reservation. An event ticket reserves its slot and records it
on the registration (`ticketSlot`) before signing, and reuses it on every
attempt, so while the VTA is not answering the events sweeper spends no slot.
One path still signs before recording a fresh slot: renewing a member whose
record predates status-list slots, a fallback for rows from early releases
(`members::ops::renew`). The sweeper also waits after
a failed attempt (5 seconds, doubling to 5 minutes), and the first attempt
the VTA does not answer ends that pass's issuing, so an outage costs one
request a pass. Once a ticket is no longer owed (the registrant withdrew, or
the event was cancelled or ended), a recorded slot that never got its ticket
has its bit set.

When signing fails — at level 2, the community's VTA unreachable or refusing
— the last signed copy keeps being served, the failure is logged as a
`security_alert` (a revocation since then is not yet published), the
diagnostics' `ext.org.openvtc.statusLists` reports the list as not
`current` until a signature lands, and the publisher retries with backoff
from 5 seconds up to 5 minutes. A list that has never been signed answers
`503`, and so does a list whose bits changed and have stayed unsigned for
more than 15 minutes: a verifier then reports `STATUS_RETRIEVAL_ERROR`
(Bitstring Status List v1.0 §3.2), never a revoked credential as valid. The
list's `ttl` would not help here: it only says when a verifier should fetch
again, and it would fetch the same stale copy. The time a list fell behind is
stored beside it (`status_list_unpublished:<purpose>`), so a restart does not
restart the 15 minutes.

### Watching the link to the VTA

A community whose credentials its VTA signs (level 2 or 3) cannot sign while
that VTA is unreachable, so it watches the link and says so. Every exchange
with the VTA — a signature, a room operation, a presigned storage request —
is recorded in the link's health, and runs under one total deadline
(VTI-TRN-050) that is the exchange's own and covers the send too: a
half-dead mediator connection or a slow resolver cannot hold a request past
it. A send cut off at the deadline ends the exchange there, with no reset
(it says nothing about the VTA's side). When the deadline passes after the
frame went out, the exchange stops waiting for the reply, forgets it, and
(over TSP) resets the relationship so the next attempt re-forms it — a local
step that may finish a moment after the deadline. A prober also asks the VTA
`trust-task-discovery/0.3` (every 5 seconds, doubling to a minute, while the
link is down or refusing; every 5 minutes while it works) and checks that it
lists `vta/dids/attest/0.1`. The prober retries no work: when the link comes
back it wakes the status-list publisher (bringing its next attempt forward,
its backoff kept), the events sweeper and the group-binding reconciler, which
each own their own retries.

The link is in one of four states:

| State | Meaning |
|---|---|
| `unknown` | Not checked yet, or no reading for 10 minutes: a reading decays, it is never latched (R6.2, VTI-TRN-052/053) |
| `reachable` | The VTA answered the last exchange |
| `unreachable` | The last exchange got no answer: not delivered, or no reply within its deadline. `consecutiveFailures` and `lastError` say how long and why |
| `refusing` | The VTA refused `vta/dids/attest` or the probe with a refusal of authority (`permissionDenied`, `unauthorized`, `forbidden`): the community holds no entry, or no attestation grant, there. The fix is the community's entry at the VTA: `pnm acl … --attestation-grant <community DID>` |

A refusal of any other task — a verifier identity's `keys/sign-jws`, a
storage account's credential — is that task's own trouble, reported where it
is used, not here. A refusal ends only on evidence that the grant is there:
an attestation the VTA accepts, or, for a refused probe, a discovery answer
listing `vta/dids/attest/0.1`. It never ages into `reachable`, so a missing
grant raises no false recovery. It is reported only on fresh evidence: with
no new refusal for 10 minutes (an answer to the probe is not one) it reads
`unknown`, so a grant added since is not shown as still refused. Where
attestations are rare, the action list's item therefore comes and goes: it
drops off as the refusal decays and returns with the next refused
attestation.

Discovery is answered only in part to a caller the VTA holds no entry for (a
VTA built with `hcp` lists only what such a caller may use), so a VTA that
does not list `vta/dids/attest/0.1` either predates it or holds no entry for
the community; the fix names both. `prober` reports whether the prober is
running (`notStarted`, `running`, `stopped`); a stopped one is said, never
shown as "not checked yet".

It is reported in three places, none of them a wire change:

- the diagnostics' `ext.org.openvtc.vtaLink`, beside `statusLists`;
- the action list's `ext["org.openvtc"].vtaLink`, beside `singleAdminMode`:
  `severity` is `critical` when the link is down at level 2 or 3 (nothing can
  be signed, and the status lists fall behind), `warning` at level 1, with
  the lists behind (`statusListsBehind`) and how many. A level that cannot be
  read counts as 2 or 3 and is shown as `keyAssuranceLevel: "unknown"`;
- the console's dashboard, as a *VTA link* and a *Status lists* row under
  *Service health*.

Each change of the reported state is logged once as a `security_alert`
(`vta_link_unreachable`, `vta_link_refusing`, `vta_link_recovered`), never
once per failed request, and not for a good first reading after boot. Alerts
follow the report, freshness included: a refusal that has decayed raises no
`refusing` alert when the VTA next answers, a fresh one raises one, and
`recovered` needs the evidence above. Readiness does not change: a VTC whose VTA is down
still serves its reads and its last signed lists.

The route answers `Cache-Control: public, no-cache, must-revalidate` with a
strong `ETag` (`"sha256-<hex>"` of the served credential), and `If-None-Match`
gets a `304`. A cache must revalidate every time, since a revocation takes
effect at once (§6.2), but an unchanged list costs no body. `must-revalidate`
(RFC 9111 §5.2.2.2) also stops a cache configured to serve stale content on
origin errors from answering the last `200` once the list is withheld; every
error, the `503` included, carries `Cache-Control: no-store`. The check of the stored copy
against its list is made once per stored copy, not on every fetch.

**Reserved-index discipline** (VTC spec §6.2): slots 0-3 are
reserved as decoys (always flipped to 1 at initial mint) so a
brand-new community doesn't reveal "this is index 0, you're the
first member". The slot allocator skips them.

### Reading another issuer's status

The VTC issues W3C Bitstring lists. When it *verifies* a presented
credential — at join, against join criteria, on an invitation — it reads
whichever mechanism that credential references:

| The credential carries | The VTC fetches | Outcomes |
|---|---|---|
| `credentialStatus` (`BitstringStatusListEntry`) | the `BitstringStatusListCredential`, its Data Integrity proof verified | bit clear → Valid; set → Revoked, or Suspended on a `suspension` list |
| `status.status_list` (`{ idx, uri }`, SD-JWT VC — swiyu, EUDI) | the IETF Token Status List at `uri` (`application/statuslist+jwt`) | `VALID` → Valid, `INVALID` → Revoked, `SUSPENDED` → Suspended |

A Token Status List is trusted only when the credential's own issuer signed
it: its `kid` must name one of that issuer's `assertionMethod` keys, and an
`iss`, if present, must be the issuer. Its `sub` must equal the referenced
`uri`, and an expired list is refused. A list the VTC cannot fetch, cannot
verify, or whose entry has no registered meaning yields **Unknown**, which a
join policy can refuse. Unknown never defaults to valid (VTI-CRD-012).
The VTA's credential vault reads both mechanisms the same way before it
presents a held credential.

## After a key rotation at level 1

At level 1 the VTC signs credentials with its own key. If its VTA rotates that
key, the new one has the old one's id, and credentials that the old key signed
no longer verify. At level 2 the VTA signs them with a key that a refresh does
not touch, so nothing is needed there.

The VTA has ended those credentials already when it rotated the key. `vtc keys refresh`
therefore says what is affected and changes nothing until it is run with
`--acknowledge-credential-break`. For a `did:webs` it does not ask, and says it at the end.
The post-quantum signing key (`#key-2`) is taken over with the others.

```sh
# With the VTC stopped, after `vtc keys request` and `vtc keys refresh`:
vtc members reissue          # shows how many members it would take
vtc members reissue --yes    # records the run; start the VTC to work it off
```

Every member gets a new membership and a new role credential, on the revocation
slot they have, at most 100 members a minute. Some are different:

| Member | What happens |
|---|---|
| Joined or renewed since the rotation | Nothing: they hold a valid one |
| Offline | The credentials wait up to 30 days; then the member is *not reached* |
| The credential has expired | They get new ones: they are still a member |
| The credential was revoked | Nothing; the member is listed as *revoked* |
| Carries a personhood mark | The new credential ends when the old one did, as the personhood policy is not asked. If that date has passed, the member must renew |

Every member has to acknowledge the new credential, as after a renewal.
Endorsements, invitations, badges and the authority of groups and rooms are not
part of this: issue again those that the old key signed.

Until the command was run after a refresh that needs it, `vtc status` (with the VTC
stopped), the log at each start, *Service health* on the console's dashboard and the
diagnostics (`ext.org.openvtc.memberReissueDue`) say that it is missing.

A run that is interrupted goes on when the VTC starts, and issues nothing twice.
Who is missing, and why, is under *Service health* on the console's dashboard and
in the diagnostics' `ext.org.openvtc.memberReissue` (at most 50 are named). With
the VTC stopped, `vtc members reissue --status` lists them all. A member who is
missing can renew by themselves. Running the command again sends to those whom it
did not reach, and tries again for those for whom issuing failed for 30 days
(*not issued*; the log says why).

If the key is rotated again while a run is open, run `vtc members reissue --yes`
again as well. Until then the run counts members as done whose credentials the
key in between signed.

## Statements and the predicate accept list

A DTG statement's meaning is its `credentialSubject.predicate`, an absolute
IRI, never a type string: every statement is a `StatementCredential`. The
community's registered **endorsement types** (`vtc/endorsement-types/*`, names
kept from before) are the **predicates it accepts**:

- A registered `typeUri` must be an absolute predicate IRI — a DTG VSC
  predicate registry IRI (`https://registry.trustoverip.org/dtg/vsc/…/1`) or
  one in a namespace the community controls. Anything else is `invalidUri`;
  the workspace's own row kind (`role:vetter`) is `reserved`. Roles are VACs
  and are never registered here.
- A new community accepts the registry's four core predicates — `endorses/1`,
  `witnessed/1`, `vetted/1`, `presented/1` — seeded once at first boot
  (`endorsement_types::seed_defaults`, guarded by a marker so a default an
  operator deletes stays deleted).
- **Verification fails closed.** A presented statement — a Vetting Statement
  at join, a witness at personhood assert, a credential of any type in a
  `present` vp_token, a join request or a wallet's answer — under a predicate
  the community has not registered is refused, never processed as a generic
  statement (`credentials::statement_rule`, over `endorsement_types::accept_list`).
- **Issuance** (`vtc/endorsements/issue/0.1`) mints a VSC under a registered
  predicate: issuer the community, `issuerScope` `public`, `object.value` the
  claim, validated against the predicate's `claimSchema`, with a revocation
  slot. Under `vetted/1` the community records its own identity check: the
  claim is a `vetted/1` object value naming this community, and the profile's
  required citation names the issue request (`taskContext` its `id`,
  `taskDigestMultibase` its task digest). The other predicates whose profile
  requires `taskContext` (`witnessed/1`, `presented/1`) are refused with
  `predicateNotIssuable`: those are made by the party that ran the exchange,
  never the community.

```mermaid
sequenceDiagram
    participant Admin
    participant Issuer
    participant VTC
    participant Member

    Admin->>VTC: vtc/endorsement-types/register/0.1<br/>typeUri=https://example.com/predicates/alumni/1<br/>claimSchema=...
    VTC-->>Admin: endorsementType
    Note over VTC: Predicate accepted.<br/>Only accepted predicates are issuable.

    Issuer->>VTC: vtc/endorsements/issue/0.1<br/>typeUri=https://example.com/predicates/alumni/1<br/>subjectDid=did:key:zMember<br/>claim={"yearGraduated":2026}
    VTC->>VTC: Verify Issuer role + ACL
    VTC->>VTC: Validate claim against schema
    VTC->>VTC: Allocate status-list slot
    VTC->>VTC: Sign VSC with LocalSigner
    VTC-->>Issuer: endorsement + signed StatementCredential
    Issuer-->>Member: (hand over the VSC)
    Member->>External: Present VSC
    External->>VTC: GET /v1/status-lists/revocation
    External->>External: Verify VSC + check status bit
```

### `claimSchema` is checked when the type is registered

A type's optional `claimSchema` binds every claim issued against it, so
`POST /v1/endorsement-types` refuses a `claimSchema` that is not itself
valid JSON Schema — `400` with the framework's `malformedRequest` code and
a message naming the part of the document that is wrong (`at
/properties/level/type: …`). Fix the schema and register again.

The check exists because the schema is only read at *issuance*: a stored
document that will not compile fails there, not here, and the caller being
refused is the issuer with a perfectly good claim. If a type registered
before this check carries a broken schema, issuance answers `500` naming
the type and saying the type must be re-registered, and the daemon logs one
`WARN` per broken type at boot. `DELETE` the type and register it again.

Statement issuance is **Issuer-role gated** (or admin). Checking the Issuer role
reads the VTC's ACL directly (the JWT-level role degrades Issuer →
Reader, per the Phase 1 deviation).

Revocation is the signed Trust Task `vtc/endorsements/revoke/0.1` with the
`endorsementId`, or the member's page in the admin console. The same task
revokes a vetter grant's VAC, which is recorded under the same kind of row.

This emits a paired audit:

- `CustomEndorsementRevoked { endorsement_id, endorsement_type }`
- `StatusListFlipped { purpose: "revocation", index: <slot>, revoked: true }`

## Renewal vs DID rotation

| | Renewal | DID rotation |
|---|---|---|
| Triggered by | `POST /v1/members/me/renew` | `POST /v1/members/me/rotate/challenge` + `…/rotate` |
| What changes | `validUntil` extended + (optionally) `personhood` re-evaluated | Member's authenticating DID swapped |
| Old credential | Superseded but bit stays 0 until separately revoked | Same — replaced by the new-DID VMC |
| Status-list slot | Preserved | Preserved |
| Audit | `MembershipRenewed` (+ `PersonhoodRevoked { reason: "renewal-policy" }` on downgrade) | `DidRotated { from, to, method }` |

Both operations preserve the member's audit identity — the
slot doesn't change, so an external verifier who pinned the
`credentialStatus.statusListIndex` sees continuous, uninterrupted
membership across renewals and rotations.

## Quick reference

There is no CLI for statements, accepted predicates, renewal or rotation;
neither `cnm` nor `pnm` has these commands. They are signed Trust Task
documents, or REST routes under `/v1` each needing its `Trust-Task` header and a
bearer token:

| Task | Route | Who |
|---|---|---|
| List accepted predicates | `GET /endorsement-types` | admin |
| Register, delete accepted predicates | signed `vtc/endorsement-types/{register,delete}/0.1` documents at `POST /trust-tasks` (no REST route) | admin |
| Issue a statement (including the community's own `vetted/1` identity check) | signed `vtc/endorsements/issue/0.1` (no REST route) | issuer or admin |
| List, show statements | signed `vtc/endorsements/{list,show}/0.1` (no REST route) | issuer or admin |
| Revoke a statement or vetter grant | signed `vtc/endorsements/revoke/0.1` (no REST route) | issuer or admin |
| Renew membership | `POST /members/me/renew` | the member |
| Rotate the member's DID | `POST /members/me/rotate/challenge`, then `POST /members/me/rotate` | the member |

`cnm vetting vetters revoke <endorsement-id>` revokes a vetter grant, which is
recorded as an endorsement row, but is meant for vetter grants only (see
[vetting](vetting.md)).

## See also

- [Community lifecycle](community-lifecycle.md) — when credentials
  get issued in the broader join → renew → leave flow.
- [Credential delivery](credential-delivery.md) — how an admitted
  member receives its VMC and role VAC.
- [Personhood + relationships](personhood-and-graph.md) — the VRC
  graph + personhood ceremony.
- [VTC MVP spec §6](../05-design-notes/vtc-mvp.md) — full
  credentials reference.
