# Community voting: threat model and the review of October 2026

Status: **current threat model** for the shipped voting code, with the October 2026 review as its record.

Community voting (VTI-VOT-001 – 100) spreads one election over four parties: the **community**
(registrar: the roll, the tickets, certification), the **ballot box** (`vti-voting-service`:
casts, the board, the result), the **trustees** (each a persona in its own VTA, holding a share
of the election key) and the **voters** (each casting through their own VTA). This note records
what each party is trusted with, the attacks an adversarial review of the first implementation
found, and what is still open.

Specifications: `voting/*` and `vta/pcs/{vote,vote-encrypted,trustee/*}` in the Trust Task
registry, `voting/_shared/0.1/CONVENTIONS.md`. Operator guides: `docs/07-voting/README.md`,
`docs/03-vtc/elections.md`, `docs/02-vta/pcs-engine.md`.

## Who is trusted with what

| Party | Trusted to | Never trusted to |
|---|---|---|
| Community | admit the roll; issue one ticket per party; count the tickets it issued truthfully | learn how anyone voted; link a ticket to a cast |
| Ballot box | stay available; keep what it accepted | report a key, a complaint, a dealing, a decryption target or a total that the signed board does not prove |
| Trustees | fewer than `threshold` of them collude | — (a `threshold` coalition can decrypt anything; that is the definition) |
| Voter's VTA | keep the member's keys and choices | — (it is the member's own agent) |

The rule that follows: **every party acts on signed evidence, verified itself, never on another
party's report of it.** The board is the evidence; the ballot box is only its keeper.

## What the review found, and the fix

| # | Attack | Fix |
|---|---|---|
| 1 | The box reports substitute transport keys; trustees seal shares to keys the box holds | trustees act on the signed enrolments in `steps`; deal pins the set (`ceremonyChanged`) |
| 2 | The box invents complaints; trustees reveal shares in answer | justify needs the complainant's own signed confirm (`noComplaint`) |
| 3 | The box replays a dealing to overwrite a key share | keys never replaces a held share (`keyMismatch`) |
| 4 | The box lists one voter's ciphertext as a "total" and collects the partials | the community computes the targets from the board it verified and signs them (`voting/trustees/authorize`); a trustee decrypts only an authorized set, once |
| 5 | One trustee complains of every other dealer late, and holds the key alone | the key forms only from ≥ `threshold` qualified dealers and confirmations (§9.6 item 5) |
| 6 | The community or box hands one voter a key it holds | the voter's VTA forms the key from the signed steps (`vote-encrypted/0.2`) |
| 7 | A voter re-casts a target's encrypted ballot under their own ticket and reads the vote off the totals (Cortier–Smyth) | proofs and the seal's AAD bind the cast's tag; the box and the audit refuse a ciphertext already on the board |
| 8 | A board with casts after the close, or a result before it, certifies | §3.9 board order, checked at certification (`orderInvalid`, `ceremonyInvalid`) |
| 9 | A rotated member gets a second ticket under the new DID | the rotation carries the tickets (VTI-VOT-022) |
| 10 | A cast signed by a `did:webvh` makes the box fetch an attacker's URL | casts must be `did:key`; signed requests name `recipient`; consequential ones carry `issuedAt` |
| 11 | A malformed payload reaches the state machine | the box validates every payload against its schema first |
| 12 | A torn receipt record misaligns every later receipt | the journal truncates a torn tail, as it does for entries |
| 13 | A box restarted between the last partial and the result never finishes | restore resumes the decryption |
| 14 | `pnm elections vote` took the ticket and cast in one run, so the community and the box could pair them by their clocks | `pnm elections ticket` is its own step; `vote` with no ticket held takes one and stops unless given `--now` |
| 15 | The voter's VTA kept the member-signed ticket request beside the casts' leaf hashes, readable without the seed, and never discarded either | the member's documents go once the ticket is held; leaf hashes and receipts are wrapped; the sweeper discards the ticket at the close and the rest 30 days later |
| 16 | Restoring a VTC backup forgets the tickets issued after it, so their holders take a second and vote twice | a restore closes issuance for good on every election whose registration had opened and whose voting had not closed; the remedy is to cancel and create it again |
| 17 | Any DID registers elections at a box until its store is full | `[communities] allowed` (none without it) and a quota of unfinished elections per community (`unavailable` past it) |
| 18 | A flood of casts holds the box's one lock through every pairing check, stalling every other community | a cast's costly checks run on bounded blocking threads without the lock; what they prove admits that one cast only |
| 19 | One `voting/board/read` of a board of large entries is an unbounded answer | a page carries at most 256 KiB of entries (at least one), fewer than `limit` |
| 20 | A box dates its heads ahead, and the community, pacing checkpoints by a head's `issuedAt`, stops taking them — leaving the box free to show different boards in between | checkpoints are paced by when the community last had a head answered, by its own clock |
| 21 | Any sender on the HTTPS door names a DID of its choosing on a signed read or step, and the box fetches it per request; a signed community or trustee request is accepted at any age | on HTTPS a non-`did:key`/`did:peer` signer is resolved only when `[communities] allowed` names it, or the election the request names lists it and that election's community is in `allowed` or is a DID that had to be resolved to register (a `did:key` community on an open box vouches for nobody); the proof's verification method must be a DID URL under the issuer before anything resolves, and verification is bounded at 15 s; community and trustee requests are held to the VTI acceptance window |

Elections registered under `voting/election/register/0.5` add these (CONVENTIONS §10):

| # | Attack | Fix |
|---|---|---|
| 22 | Anyone reading an open election's board during voting sees each ballot as it arrives | the board commits to each cast and reveals it after close; the voter's VTA checks the reveal is the cast it built (`vta/pcs/voter/receipt/0.2`, `revealMismatch`) and the one the receipt was given for |
| 23 | With few tickets issued, a result, or a decrypted ballot, shows how particular people voted | nothing is revealed or decrypted below the crowd floor. The community creates no election for fewer eligible parties, cancels one that falls short an hour before it opens, states its ticket count once (after a restore from a backup, only the number a manager agrees to), and authorizes no decryption below it (`vtc/elections/create/0.6`). The ballot box holds itself to it, and each trustee's VTA verifies the community's signed count and the floor recorded at enrolment (`vta/pcs/trustee/decrypt/0.3`, `belowCrowdFloor`), so a dishonest box alone obtains no decryption |
| 24 | A small group's vote, whose floor is 2, is presented to a member as an ordinary one | the community refuses one where the roll allows an ordinary election (`smallGroupNotAllowed`) and says what it is to whoever consents to it; the voter's VTA registers for one only with the member's explicit confirmation (`smallGroupNotConfirmed`), at every version |

Items 1 – 8 changed the wire, as `vta/pcs/trustee/*/0.2`, `vta/pcs/vote-encrypted/0.3`,
`voting/trustees/authorize/0.1` and CONVENTIONS §3.9 / §9.3 – 9.7. The 0.1 trustee and
vote-encrypted tasks are retired: their whole design was acting on the box's report.

## Still open

None of these lets a single party change a result. Each one weakens privacy or availability, or
leaves a cost unbounded:

- **An open box's registrants.** With `allow_any`, a community that resolves its own DID over
  TSP or DIDComm may register and name any DID as an auditor or a trustee, which the box will
  then resolve when that party signs on the HTTPS door. Name the communities in `allowed` to
  close it.
- **The cast door's rate.** The service does not rate-limit the anonymous HTTPS door itself;
  the guide puts that on the reverse proxy in front of it.

- **A trustee enrolled by an older version in a 0.5 election without text.** The manifest and its
  digest are the same under either rules, so the VTA cannot tell, and records neither the crowd
  floor nor the text threshold: a manifest without text may still ask for written answers.
  `trustee/decrypt/0.2` then decrypts on the community's authorization alone, with no ticket count
  and however few written answers there are. The ballot box still holds both. Clients enrol with
  `trustee/enrol/0.5`, which names the floor; a later 0.5 enrolment closes the gap for that trustee.
- **The crowd floor a trustee is told.** It comes from the client, which read it from the ballot
  box: one that is told a lower floor than registered holds the election to that, and never to less
  than 10, or 2 for a small group vote. One that is told a higher floor holds it to that for good,
  even once it holds its key: if the tickets issued never reach it, this trustee never decrypts, and
  enough of them so told keep the result from everyone. `trustee/enrol/0.5` names no refusal for
  enrolling again with a higher floor.
- **A cast that was never entered.** A ballot box that answers a cast with a signed refusal, or
  not at all, leaves the voter nothing the VTA keeps as evidence: `vta/pcs/voter/receipt` takes
  receipts only.
- **A revote the ballot box drops.** It can answer the new cast with the earlier one's place on the
  board. The VTA holds each receipt to the key its cast was sent as, so it answers `revealMismatch`
  after close, or `notIncluded` where the board holds casts in the clear. Until a committed cast is
  revealed it can only say `included`, and in an election withheld for good that is all it ever
  says. It says nothing of a cast made before the VTA kept those keys.
- **A committed cast's receipt without its entry.** A voter who cast with `vta/pcs/vote/0.4` in a
  0.5 election on a private board is given no `entry` and cannot read one. The VTA says it does not
  recognise the receipt; it never says the cast is included.

## Considered, and left as they are

- **A manager sees how many tickets are issued while voting is open.** `vtc/elections/show` gives it
  to holders of `vtc.elections.manage` (show/0.9 item 4), and the community's audit log names each
  party that took a ticket, with the time. Neither says how anyone voted, and no other member is
  given either.
- **A `listed` roll can be padded.** The crowd floor counts the DIDs a manager lists, and the
  community cannot tell whether nine of ten belong to one person. A manager who lists nine of their
  own, takes those tickets and casts them learns the tenth vote. The roll is shown to everyone on
  it, so members should look at who is listed; a roll of the community's members is harder to pad.
- **The ticket's class names the election, not its manifest** (`voter/<electionId>`). The cast
  binds the manifest anyway: the point a cast attests for, and the context its attestation is
  made under, both hash the manifest digest, so a ticket counts once per manifest. Using one
  ticket under two manifests needs the community to register the same election identifier
  twice, at two boxes, with different manifests — two elections it runs itself, each counted
  apart. A community that wants a voter to count twice can issue a second ticket; the label
  changes nothing about that.
- **The voter's VTA takes the voting key from the community, unchecked against the box.** A
  ticket under any key but the one the box registered is refused at the cast (`castInvalid`):
  the member sees the refusal, nothing links them to it, and a community that wants to keep a
  member from voting can already refuse the ticket. Checking would need `voting/election/show`
  to carry the parameters, and a private board answers no voter anyway. Where the community's
  operator also runs the box, the box could admit casts under a second key; that is the
  `sameOperator` disclosure every member is shown before taking a ticket (VTI-VOT-090).
