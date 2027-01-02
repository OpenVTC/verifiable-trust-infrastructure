# Community elections

A community runs polls, surveys and elections (`vtc/elections/*`, VTI-VOT-001 – 100) with two
parties that never share what they know:

- **The community (this VTC) is the registrar.** It decides who may vote, from its own
  records at the moment each member asks, and issues each of them one **ticket**, blind: it
  signs a request it cannot open, so it never sees the ticket it made.
- **The ballot box is a voting service** (`vti-voting-service`), never this process. It admits
  casts signed by keys made for one cast each, keeps the public (or private) board, and counts.
  It holds no roster and never learns who holds a ticket.

So the community knows who took a ticket and never sees a ballot; the ballot box sees every
ballot and never learns whose it is. Linking a voter to a ballot needs the two to collude.

## Turning it on

1. Build with the `voting` feature (`cargo build -p vtc-service --features voting`). It brings
   the PCS (arkworks) stack, so it is off by default.
2. Name the voting services this community trusts, in `config.toml`. Running one is
   [the voting service](../07-voting/README.md)'s guide:

   ```toml
   [[voting.trusted_ballot_boxes]]
   did = "did:webvh:QmBallots:votes.example.net:b1"
   operator = "Independent Ballots Ltd"
   same_operator = false
   ```

   `[voting] crowd_floor` (default 10, never less) is the fewest parties an election created
   under `create/0.6` may be put to, unless it is a small group vote — see
   [The crowd floor](#the-crowd-floor). A version of the service from before this setting does
   not start with it: take the line out before you go back to one.

   `operator` and `same_operator` are shown to every member before they take a ticket
   (`Disclosure`, VTI-VOT-090): the separation above is only as good as the two operators'
   independence, so members are told when one party runs both. The list is host configuration:
   a change is a config edit and a restart, never a Trust Task (VTI-VOT-082). Holders of
   `vtc.elections.manage` read it with `vtc/elections/ballot-boxes/list/0.1` — exactly the list
   `create` checks against — which the console's manifest builder offers as a choice and
   `cnm elections ballot-boxes` prints.
3. Grant `vtc.elections.manage` to whoever runs elections. Community administrators hold it.

The community talks to the ballot box over **TSP, then DIDComm**, signed as itself
(VTI-VOT-005). It needs its signing key, a DID resolver and messaging up; until then no election
can be created, because the ballot box is asked first.

## Running one

| Step | Task | Who |
|---|---|---|
| Read the trusted ballot boxes | `vtc/elections/ballot-boxes/list/0.1` | `vtc.elections.manage` |
| Create from a manifest | `vtc/elections/create/0.6`, under a crowd floor (0.5, 0.4 and 0.3 still served, without one) | `vtc.elections.manage` |
| Read | `vtc/elections/list/0.6` (0.5 and 0.3 still served), `vtc/elections/show/0.9` (0.8, 0.7, 0.6, 0.3 and 0.2 still served) | managers see all; anyone else an election whose roll admits them now — see [Credential rolls](#credential-rolls) for an election put to a member party |
| Take a ticket | `vtc/elections/tickets/issue/0.3` (0.1 still served) | a party the roll admits, once per election — normally through their VTA (`vta/pcs/voter/register`) |
| Close early | `vtc/elections/close/0.1` | `vtc.elections.manage`, only where the manifest allows it |
| Cancel | `vtc/elections/cancel/0.1` | `vtc.elections.manage` |
| Certify the result | `vtc/elections/certify/0.2` (0.1 still served, for an election without a crowd floor) | `vtc.elections.manage`, once the ballot box has tallied |

Casting is between the member's VTA and the ballot box (`vta/pcs/vote`, then
`voting/ballot/cast` over HTTPS, the one sessionless door). The community never sees it.

### Writing the manifest in the console

**Governance → Elections → New election** builds the manifest step by step — about, questions,
who votes, schedule, counting — and ends on a review that shows the manifest, a plain-language
summary and the digest every ticket and vote will be bound to. It checks as you go what the
community would otherwise refuse with `invalidManifest`: the schema's bounds and the rules
between fields (times in order and still ahead, a choice's bounds within its options, unique
question and option keys, the trustee rules of a sealed or totals-only election, an auditor or
trustee that is the community or the ballot box). Create stays disabled until the review is
clean. The community checks everything again on create; the form's checks are a convenience,
not the authority.

*Start from a previous election* copies one's questions, voters and counting into a fresh
identifier and schedule. The **JSON** view is the same manifest as text: anything written there
comes back into the form, except a manifest carrying something the form does not edit, which
stays in the JSON view rather than being trimmed. The unfinished draft is kept in the browser
tab until it is created or discarded.

### From the command line

An administrator: `cnm elections ballot-boxes`, `create <manifest.json>`, `list`, `show <id>`,
`close <id>`, `cancel <id> --reason …`, `certify <id> [--attestation <vc.json>]…`. The
admin console has the same under **Governance → Elections**.

`cnm elections manifest init --ballot-box <DID> [--id …] [--title …] [--out <file>]` writes a
starting manifest for the community — one yes/no question, open voting by its members for a
week from tomorrow — and `cnm elections manifest check <file>` checks one offline, printing its
digest: the schema of `vtc/elections/create/0.4`, then `vti_voting::rules::check_new_manifest`
(the same function the community runs on create: the rules between fields and voting not
already closed), then that it names this community. Only what needs the community itself — a
trusted ballot box (VTI-VOT-082) and an unused identifier — waits for `create`. Neither command
opens a session; the community's DID comes from `--vtc-did` or the profile.

### Voting from the member portal

A member with the [VTA Wallet browser extension](website-and-admin.md#member-portal) votes from
the portal's **Elections** page (`/members/#/elections`): it lists the elections the roll admits
them to, shows each one's questions and disclosure, and hands off to the wallet to take a ticket
and to vote. The ballot is filled in the wallet's own window, never the portal's page — the
portal is this community's code, and the community never sees a ballot — and the wallet sends
the cast to the ballot box itself, after a random pause, as `pnm` does. The page is not told
whether a vote was cast. The wallet must be allowed to reach the ballot box's address (the
`TrustTaskHTTPS` service in its DID document) from its popup.

Beside the community's own list, the page shows the elections the member's agent holds a
[notification](notifications.md) of from this community (VTI-NTF-063) — one the community's list
does not show them, such as an election put to the members of a party that is itself a member of
the community (VTI-VOT-015), and a mark on a listed one. Until the member opens it the page sees
only what the notification says: the election's identifier, the party it is put to, the voting
period and whether the notice was withdrawn. Opening one passes that party to the wallet as
`memberOf` for show, ticket and vote; the wallet asks the member in its own window before it
presents the membership credential that party issued, and presents no other (VTI-VOT-016). The
page presents nothing itself. A withdrawn notice cannot be opened from the page. The community's
`electionUnknown` (the same answer whether the election does not exist, is not open to the
member, or is put to a party whose membership was not shown) and `indeterminate` (a check it
could not complete, which records nothing) are shown in words, read from the `code` on the
wallet's error (the Trust Task error code, passed on verbatim) where the wallet gives one and from
its wording where it does not. A decline in the wallet's own window is not an error and can be
asked again. A wallet that predates notifications lists as before and is never sent `memberOf`.

The portal's home page puts a notified election the community does not list in *Needs your
attention* while its notice stands and its voting period, as the notice states it, has not
closed — by identifier only, since that is all the page knows of it — and links it to the same
election page, which takes `memberOf` from the notice.

### From the command line, as a member

A member, with their membership persona held by their VTA:

```sh
pnm elections show agm-2027 --vtc https://vtc.example.com/v1 --vtc-did <community DID> \
    --member <your membership DID> --context <the persona's context>
pnm elections ticket agm-2027 --vtc … --vtc-did … --member … --context …
# later — after voting opens, and not straight after the ticket
pnm elections vote agm-2027 --answer chair=alice --vtc … --vtc-did … --member … --context …
# after voting closes: is each of my casts in the board the community kept at close?
pnm elections verify agm-2027 --vtc … --vtc-did … --member … --context …
```

`show` prints each option's label beside the key `--answer` takes, and the election's manifest
digest, which `pnm` computes from what it shows. At a terminal, `vote` prints your answers by
their labels and asks before it takes a ticket or sends anything; anything but `y` or `yes` stops
it. `--manifest-digest <digest>` refuses to vote if the election no longer has that digest. It is
required wherever you are not asked: with `--yes`, which skips the question, with `--json`, and where
stdin or stderr is not a terminal. Read the election first and give the value `show` printed
(`manifestDigest` with `--json`).

Every read of an election is refused if its digest is not that of the manifest shown, if two
questions or two options share a key, or if the answer is not written as its specification has it:
an unknown state, a date that is none, `1.0` for `1`. If your VTA does not say which digest a ticket
was taken for, `show` says that it was not compared with your ticket.

Text that a community, a ballot box or a VTA wrote is shown without characters that control the
terminal, show nothing or reorder text. A line longer than the terminal is wide goes on under
`    | `, and the question before a vote shortens very long wording and says so.

`verify` is VTI-VOT-053's check. The VTA keeps every receipt (`vta/pcs/voter/receipts/list`);
`pnm` reads the head the community kept at close, fetches each cast's inclusion proof from the
ballot box over its own connection, and the VTA answers `included` or `notIncluded`. A cast the
head omits is printed in red and the command fails: the VTA keeps the receipt, with the head and
the proof that omit it, as the evidence to raise with the community. It works until the VTA sweeps
the receipts, 30 days after close. Where the manifest allows an early close and the community closed
voting early, the last head is from before the planned closing time; `verify` says so, and its date.

`verify` refuses an election, or the record of a deleted one, whose manifest digest is not the one
your ticket was taken for. Where your VTA does not say which digest that was, it says that the two
were not compared. It counts voting as closed from the manifest's closing time on, whatever state the
community gives. If the community has kept no head from the close by then, ask it for one while your
VTA still keeps the receipts.

The date and the size of the board's head are those the ballot box signed, and `verify` says the
date. Where the manifest allows an early close and the community closed the election early, the last
head is older than the planned closing time; `verify` then says that voting was closed early.

Your VTA reads the ballot box's DID document when you take the ticket and checks receipts against
that copy. If a receipt does not verify against the copy, the ballot box may have a newer key: your
VTA stores the receipt, and `vote` says that it is not checked yet. The ballot box answered that it
has your vote, and there is no reason to cast it again. If your VTA refuses the receipt for another reason, or could
not be asked, `vote` fails and prints the receipt for you to save.

`verify` says what the board shows of your vote whether or not the receipt was checked: a ballot that
was due to be revealed and was not is the first thing it says.

With `--json`, in an election with a crowd floor, `"voted": true` means that the vote was sent and
that the ballot box answered that it accepted it. It does not mean that the receipt was checked: if it was not,
`receiptNotChecked` is there too and says why. If your VTA did not keep the receipt, there is no
`voted`; `receipt` holds the receipt, and `receiptRefused` or `receiptNotKept` says why.

In an election with trustees, your VTA also reads the trustees' DID documents when you take the
ticket, and checks their signed steps against those. If a step does not verify, for example because a
trustee has a new key, or because you took the ticket before your VTA kept these documents, the vote
is refused and nothing is cast. Your VTA reads that trustee's document again and says from when to
vote again. If the trustee has revoked the key, or its current document does not verify the step
either, voting again does not help: ask the election's administrator.

Each time you run `verify` after the planned closing time, the VTA reads the document again, whether
or not a receipt needs it, and checks the stored receipts against every document it has read. Run it
at least once in the 30 days after close. For a receipt that still does not verify, `verify` says
whether your vote is on the board, and fails: the receipt is no evidence, so raise it with the
community. If the ballot box has a new key and the election closed early, `verify` works from the
planned closing time on.

For a deleted election the community's record holds no closing time, so `verify` takes it from your
VTA. A head from before that time may lack a late cast, and `verify` then says so.

Taking the ticket and voting are separate runs: the community knows when it issued a ticket and
the ballot box when a cast arrived, so a cast sent straight after its ticket can be paired by
time. `vote` with no ticket held takes one and stops; `--now` casts in the same run anyway. The VTA
then also reads the DID documents of the ballot box and the trustees moments before the vote.

The VTA signs the community's reads and the ticket request as the member
(`vta/pcs/voter/read`, `vta/pcs/voter/register` with `member`), unblinds the ticket, and
builds the cast under a key made for it alone; `pnm` posts the cast to the ballot box from
its own connection after a random pause. If the ballot box does not answer, `pnm` sends the same
cast again a few times, and it is counted once however often it arrives. The cast is never written
to disk, so running `vote` again makes a new one: where the manifest allows, it replaces the
earlier vote, and where it does not, it is refused if the earlier one arrived. In a sealed or
tallied-encrypted election the VTA encrypts the ballot (`vta/pcs/vote-encrypted`) under the
election key `show` carries: once the trustees have formed it, the community reads the board,
verifies every step of the ceremony as its trustee's signed request, and keeps the key only if
those steps form it — never a key the ballot box merely reports. A voter never
needs to read the board for it, so this works on a private board too, where the trustees read
their own ceremony and nobody else outside the community and its auditors reads anything.

#### An election with a crowd floor

An election registered with the ballot box under `voting/election/register/0.5` has a **crowd
floor**: with fewer tickets issued, no ballot, decryption or result is ever disclosed
(VTI-VOT-066). `pnm` tells one by the `crowdFloor` in the community's `vtc/elections/show/0.9`,
uses only the versions made for it — `voter/register/0.6`, `vote/0.6`, `vote-encrypted/0.6`,
`voter/receipt/0.2` — and reports any refusal: it is never sent again at an older version. A VTA
that does not serve them must be updated. Every other election is handled as above, but only
where the digest the community states is that of the whole manifest it shows (VTI-VOT-011): an
answer without a `crowdFloor` and with any other digest is refused, not run as an earlier one. So
is an answer about another election or another community than the one asked for. A community
or VTA that refuses `show/0.9` as unsupported is read at `show/0.6`. A community answers no
election of the newer rules at that version, and `pnm` then says to update the VTA. An answer that
contradicts itself is refused as well: `smallGroup`, a `crowdFloor` of 2 and
`disclosure.ballotSecrecy: false` come together or not at all, and any other floor is at least 10.
`pnm`, `cnm` and the `vtc-mcp` bridge all refuse one that does not. The digest covers the
manifest, not the `disclosure` beside it: the ballot box, board visibility, auditors, revote,
trustees and roll are shown from the manifest, and an answer whose disclosure contradicts it is
refused. Who runs the ballot box, the crowd floor, and the name and kind of a credential roll's
party are shown as what the community says, and that party always by its DID (VTI-VOT-090).

A manifest and its projection have the same digest (VTI-VOT-014), so an answer whose manifest
carries a digest in place of any text is refused, by those clients and by the VTA when it takes a
ticket or makes a cast. A question or option the manifest gives no wording is shown as having none,
with its key named as a key.

The VTA keeps the manifest's digest, and the crowd floor the member was shown, with the ticket.
`pnm elections show`, `vote` and `verify` refuse an election that now shows another of either;
where the VTA has no such record (a ticket taken before this, or by a client that does not say the
floor), `verify` says that it was not compared.

Both ask the ballot box nothing, and do not look up its DID, until a random pause of up to 20 seconds after the community's last
read is over; `--no-delay` leaves it out. This makes it harder for the two to pair a member with a
cast by time. It does not prevent it when few people vote at that moment: taking the ticket earlier,
with `pnm elections ticket`, and voting when others do protects better. `verify` pauses for every
election, those without a crowd floor included.
On a public board they then hold the community's digest and crowd floor to the ballot box's own
signed record of the election (`voting/election/show/0.5`), and nothing is cast or checked where the
two differ. A private board is closed to a voter: there the floor is the community's word alone.

- **Before a ticket**, `show`, `ticket` and `vote` print the crowd floor, the number of ballots a
  written question needs before anything at all is disclosed, and that the board is published at
  most once an hour until voting closes (VTI-VOT-065, 090).
- **A small group vote** (`smallGroup`, a crowd floor of 2) is not secret. `pnm` and `cnm` say so
  first, by itself, wherever they show one. Of any other election they say nothing of the kind:
  the community does not promise that it is secret. `pnm` warns again before a ticket and takes it
  only once the voter types the election's id. Without a terminal it needs
  `--confirm-small-group-vote <election>`, which must name that election; `--yes` and the
  environment do not confirm it, and `pnm boards take-tickets` leaves it for the voter to take
  alone (VTI-VOT-067).
- **A vote is not saved on the voter's machine.** If the command stops before the ballot box has
  answered, run it again: the ballot box counts one ballot per voter.
- **`verify` works while voting is open** as well. The receipt's head is ahead of the published
  board for up to an hour, and `verify` then says so and succeeds. Once the board is published it
  asks for a consistency proof from the receipt's head to the published one (VTI-VOT-054) and for
  the cast's inclusion.
- **After close**, on a public board, `verify` reads the whole board, recomputes the root the
  ballot box signed, holds it against the head the community kept, and checks that the ballot
  revealed for the voter's cast is the one they cast (VTI-VOT-053). It fails, with a message in
  capitals, on `NOT INCLUDED`, `REVEAL MISMATCH`, `NOT REVEALED`, `BOARD CHANGED` and `BOARD
  MISMATCH`. A private board is closed to voters: the cast's inclusion is checked against the
  community's head, and the reveal is for the community and its auditors. Voting has closed once
  the manifest's `votingClosesAt` has passed or the board says so, whatever the community answers.
- **An election the community has deleted** has no manifest left to check by. `verify` checks that
  the cast is on the last head the community kept, says `only partly checked`, and lists what was
  `NOT CHECKED`: the reveal, and that the board only grew since the cast. A head from before the
  cast does not make the vote missing: `verify` then says to ask for the head from the close.
- **`included` says that a vote of theirs is on the board, not which.** Until it is revealed, a
  commitment does not show what it holds. A ballot box that drops a later vote and answers it with
  an earlier one's place is found out at the reveal, as `REVEAL MISMATCH`, or as `NOT INCLUDED`
  where the board holds casts in the clear; both messages say so. In an election withheld for good
  nothing is ever revealed, and `verify` says that nobody can check it.
- **A withheld result** is said to be `WITHHELD FOR GOOD` with the reason, or `NO RESULT YET` while
  the community has not stated its ticket count. `verify` believes only a count the community
  signed; `show` reports the ballot box's word, and says so. Neither is a fault of the ballot box,
  so `verify` succeeds.

### What the community checks on create

The manifest must be valid as the ballot box would judge it, this community's own, name a
trusted ballot box, and use an identifier the community has not used. A sealed or
tallied-encrypted manifest names its trustees (`trustees.dids`, `threshold`): at least two, the
threshold at least two, and neither the community nor the ballot box among them; it allows no
running totals, and a tallied-encrypted one asks choice questions only (VTI-VOT-061 – 064).

The ballot box is then asked whether it already holds the election. It answers a repeated
registration as a success, so without asking, a community restored from a backup would create
afresh an election whose tickets it had issued and lost the record of. If it cannot be asked,
nothing is created (`unavailable`; `electionRefused` with `ballotBoxUnavailable` for a board's idea
or a motion): try again once it answers. If it holds this same election, the community takes it back with no more
tickets issued: see [backup and restore](backup-restore.md#elections-stop-issuing-tickets). If it
holds another one under the identifier, or this one after it ended, the creation is refused.

A new election is recorded and registered **remote first**:
`registered` only once the ballot box said so; refused at once means nothing is kept
(`ballotBoxRefused`); no answer leaves it `pendingRegistration`, and the community's own sweeper
is the one retry owner, with a capped backoff. No ticket is issued before registration.

A **binding** election that is approved while its ballot box does not answer is not lost. Its
action stays open with its approvals, and the community asks the ballot box again by itself:
after 30 seconds, then at growing intervals up to an hour (the sweeper looks once a minute). The
action says what it waits for and when the next attempt is. Every attempt repeats every check of
the first one: the approvals must still count and suffice, the ballot box must still be trusted,
and the election's times must still hold. If an approval no longer counts, the action waits for
another approver instead. An election approved while a backup is restored, or before the restart
that a restore asks for, waits in the same way. The election keeps its identifier throughout, so it
is created at most once. The requester can cancel the action, and it ends at its normal expiry. Any
other refusal, the ballot box's own among them, ends it `failed`.

### The crowd floor

An election created under `create/0.6` is held to a **crowd floor** for as long as it runs: with
fewer than that many tickets issued, a result would show how particular people voted. The
version it was created under decides, and is recorded with the election before anything is sent
to the ballot box; nothing changes it afterwards.

- **At creation** the community counts who the roll admits now. Fewer than `[voting] crowd_floor`
  is refused `belowCrowdFloor`, naming the floor.
- **A small group vote** (`"smallGroup": true`) is for 2 or more parties and fewer than the
  floor. How each of them voted can be worked out from the result: it is **not secret**, and
  anyone asked to consent to one is told so. Asked for where the roll is large enough for an
  ordinary election, or admits fewer than 2, it is refused `smallGroupNotAllowed`. A roll naming
  a party outside the community cannot be counted: the answer says so
  (`ext["org.openvtc.elections"]`).
- **A roll naming one of the community's own groups** with fewer members than the floor is created,
  and the answer and the consent both say that nothing of the election is disclosed unless that
  many tickets are issued (VTI-VOT-067; `belowCrowdFloor` in the same `ext`).
- **Until voting opens** they are counted again each minute. If too few remain, the managers get
  an [action-list](admin-access.md) item at once; an hour before voting opens the community
  cancels the election if there are still too few (VTI-VOT-066). If the community was not running
  in that hour, they are counted when it is back, no ticket is issued before that, and too few of
  them cancels it even though voting has opened. Not after a restore from a backup: the member list
  is then an older one, so a vote that has opened is left to a manager. Nobody is counted under a
  credential roll.
- **After voting closes** the community keeps a head of the closed board, then states to the
  ballot box how many tickets it issued (`voting/election/ticket-count/0.1`), once: the number is
  kept before it is sent, and no other is ever stated. The ballot box discloses nothing before
  it has it, and nothing ever if it is below the floor; such an election cannot be certified.
  A count the ballot box refuses is an action-list item, and approving sends the same one again.
- **After a restore from a backup** the count may be too low, and it cannot be corrected once
  stated. It waits for a manager to agree to the number: see
  [backup and restore](backup-restore.md).
- **The ballot box** is given the manifest without its text where the board is private
  (VTI-VOT-014). It must serve `voting/election/register/0.5`: a ballot box that does not refuses
  the creation, and an older version is never tried.
- **Reading it** takes `vtc/elections/show/0.8` or later, and a ticket `tickets/issue/0.3`; an
  older version is refused `unsupportedVersion`, naming the one to use. A small group vote needs
  `vtc/elections/show/0.9`, whose answer says that its votes are not secret
  (`disclosure.ballotSecrecy: false`). An earlier election that names more than 10,000 listed
  parties, or more than 64 auditors, is read at `show/0.7`.

An earlier version of `create` is refused (`unsupportedVersion`) where fewer than the floor may
vote: update the tool. The elections it does create, and the ones boards and meetings open for any number, have no
crowd floor. That departs from the specification: see
[where voting departs from it](../05-design-notes/voting-divergences.md).

**After an upgrade**, an election an earlier build recorded and never heard registered is not
simply delivered. The ballot box is asked whether it holds it; if it does, the election goes on.
If not, a manager is asked: approving registers it under the settings it was created with;
cancel it and create it again for the crowd floor.

### When written answers are released

A text question's answers are disclosed only once `textReleaseThreshold` ballots are counted,
and never in a count taken while voting is open (VTI-VOT-065). Under a crowd floor, too few
ballots for that withhold the whole election, its other questions included. The threshold may be anything
from 1; 10 or more is advised, and the console's builder starts at 10. A written answer can
identify its author by what it says or how it is phrased, and the fewer ballots released
together, the easier that is. So below 10:

- the builder warns the administrator in **Counting** and again in **Review**
  (`vtc/elections/create/0.4` says a composing client should);
- the election page's **What members are told** says when written answers are released, with
  the same warning;
- every member is told before they take a ticket (VTI-VOT-090): `pnm elections show` and
  `ticket` print it, and the wallet and portal derive it from the manifest's
  `textReleaseThreshold` — the disclosure itself carries no separate member for it.

The manifest a threshold below 10 can travel in is voting/_shared/0.3: `vtc/elections/create/0.4`
and `show/0.3`, `voting/election/register/0.3` and `show/0.3`, and the `vta/pcs/*` versions
that carry it (`voter/register/0.3`, `vote/0.3`, `vote-encrypted/0.4`, `trustee/enrol/0.3`,
`trustee/{deal,keys,justify}/0.4`; `voter/read/0.3` and `trustee/read/0.3` sign the 0.3 shows).
The previous versions stay served for clients that send them, and their schema still holds the
threshold to 10: `create/0.3` refuses a lower one as a malformed request, and `show/0.2`
answers an election below 10 with `unsupportedVersion`, naming 0.3. An election of 10 or more
reads the same at either version — the manifest's members, and so its digest, do not change.

The community registers an election with its ballot box at `voting/election/register/0.4`. A
ballot box from before that version refuses it `unsupportedVersion`; the community then
registers at 0.3 an election without a credential roll, and at 0.2 one of 10 or more, and an
election neither can carry is refused (`ballotBoxRefused`) until the ballot box is upgraded.

### Credential rolls

A fourth roll rule, `credential` (voting/_shared/0.4, VTI-VOT-021, VTI-VOT-025), puts a question
to the holders of a membership credential for **one DID**, named in `roll.memberOf`: this
community, one of its groups, or a party that is itself a member of this community — another
community, a group of one, or a network. `memberOf` is always a DID, never a group's local
identifier; it is present exactly when the rule is `credential`, and `listed` never is.

**Who it can name** (create/0.5 Conformance item 6, VTI-VOT-026). The community, one of its groups
(by the group's own DID), or a party that is an active member of this community — its entry
live, not suspended, not an `application`, its member record not removed — holding a
membership credential this community issued it whose slot in the community's own revocation
list is clear. Anything else is refused `rollUntrusted` and nothing is recorded; recognition
through a trust registry is not membership. Which of the three it was is recorded with the
election, so a group deleted afterwards is never mistaken for a party outside the community
(VTI-VOT-029).

**Eligibility is proven at the claim, never fixed at creation.** A member claiming a ticket
presents, in the `tickets/issue/0.3` request itself, a Verifiable Presentation of their
membership credential for `memberOf`, bound to that request (`nonce` = the request's `id`,
`domain` = the community's DID) and made by the credential's subject, who signs the request.
So a member who joins after the election is called is admitted, and one removed since is not.
The community cannot state a roll size, and reports turnout against the tickets it issued
(VTI-VOT-028). One ticket per credential subject (VTI-VOT-027); for the community's own roll
and its groups' the subject is the member's membership DID, and a rotation carries the ticket
(VTI-VOT-022).

**What is checked, in order** (tickets/issue/0.3 items 2 – 7):

1. *Before the election is looked up, and without reference to it* (VTI-VOT-018): the
   presentation's binding, its holder (the signer, one credential, about the signer), the
   issuer's proof, the validity period, and its status. A credential this community issued is
   checked against its own status list; any other's list is fetched. Where a DID document or a
   status list cannot be obtained and no check failed, the answer is the framework's
   **`indeterminate`** (retryable), identically whatever `electionId` names, and nothing is
   recorded: the client resends the same document later, with backoff.
2. The election is known and the signer may see it (below).
3. Issuance is open, the manifest is the one read.
4. Under `credential`, reading only the community's own records: a presentation is carried
   (`presentationRequired`); `memberOf` is still trusted — the group still held, the member
   party's membership still active (`rollUntrusted`); the credential proves the membership —
   item 1's checks, an issuer that is exactly `memberOf`, and for a group the community's
   authority credential to it still live (`membershipNotProven`, with `details.reason`);
   nothing revoked (`membershipRevoked`); and, for the community or a group, the records still
   hold the signer as an active member, of the group too (`notEligible`).
5. No ticket held for that subject (`alreadyIssued`).

The presentation is never kept; the issuance record holds the party, and the audit row the
credential's issuer, never the presentation or the credential (VTI-CRD-042).

**The member party is notified** (VTI-NTF-060, VTI-NTF-061). Once the ballot box has registered
an election under a roll naming a member party, the community sends that party — and nobody else —
a `notifications/notify/0.1` of the kind `election`: the community, the election's identifier,
`vtc/elections/show/0.9` to open it, the party as audience and the voting period, nothing else of
the election. If the election is cancelled or closed before voting closes, a higher revision
withdraws it. The election sweeper sends both, through the durable member push; whether the party
passes it on to its members is the party's decision ([Notifications](../02-vta/notifications.md)).

**Who sees such an election** (VTI-VOT-015, VTI-VOT-016, VTI-VOT-017). Under a roll naming the
community or a group, those its records show the roll could admit — every active member, or the
group's active members — as for any other roll. Under a roll naming a **member party**, the
community holds no record of that party's members, so:

- `list` shows it only to managers and to the party itself, never to anyone else, not even
  as a stub of its identifier;
- `show/0.6` shows it to anyone else only on a presentation in that read that passes the same
  checks a claim makes — accepted once per document, the read's `id` kept only for the
  acceptance window;
- `tickets/issue/0.3` answers every other outcome for such a signer — no presentation, a
  failed one, one another party issued, a party whose own membership has lapsed —
  `electionUnknown`, decided before the election's state or manifest is compared.

A party's member therefore learns of such an election from outside the community's list: from
the party, which the list does show it to (a notification, VTI-NTF-060 – 063, is the coming
mechanism), or from a link. Reading it already shows the community their membership of that
party, before they have seen what it asks, and the wallet tells them so.

**A deleted group** (VTI-VOT-029): the election is shown only to managers, who must cancel
it; a manager's claim is refused `rollUntrusted`, anyone else's `electionUnknown`.

**What members are told** (VTI-VOT-090): `show/0.6`'s `disclosure.rollCredential` names
`memberOf`, what it is to the community (`thisCommunity`, `communityGroup`, `memberParty`), its
name where the reader may know it (a group's, to a manager or for a group every member can see),
and that claiming a ticket shows the community the claimant's membership of it
(`presenterDisclosed`). The console's election page, `pnm elections show` and the portal show
it.

**Versions.** A credential roll travels only in voting/_shared/0.4: `create/0.5`, `show/0.6`,
`voting/election/register/0.4` and `show/0.4`, and the `vta/pcs/*` versions that carry it.
`show/0.3` and `0.2`, and `tickets/issue/0.1`, which carry no presentation, refuse a
credential-roll election `unsupportedVersion`, once the caller may see it. The community
registers at `voting/election/register/0.4`; a ballot box from before it refuses by version,
and the community falls back to 0.3 for a manifest without a credential roll (then to 0.2 as
below).

**Not yet:** a trust registry as a status source (only status lists are read), a predicate
proof of membership under an election-scoped pseudonym (the specification's open issue), and
the `notifications/*` family.

### Binding elections take two

A manifest with `binding: true` says the result decides something in the community's name. Its
creation is parked for another holder of `vtc.elections.manage` (VTI-VOT-081), after the
requester's own bound step-up, and runs itself on approval with every check above run again.
The action list shows it as `election.binding.create`.

### Tickets

One per party per election, recorded before the answer, under one lock so two requests cannot
both pass the "none held yet" check. A resend of the same signed request is answered with the
first answer. The audit row names the party and the election, and nothing derived from the
request: the identifier, the commitment and the pre-credential are exactly what a later
deanonymisation would join a ticket to its holder by. The stored pre-credential is discarded
once voting closes.

An election a caller may not see answers `electionUnknown` — the same as one that does not
exist — so a member learns nothing about an election that is not theirs. Under a credential roll
a claim carries a presentation, checked first (see [Credential rolls](#credential-rolls)).

### Checkpoints

The community reads and keeps the ballot box's signed board head when voting opens, every six
hours while it is open, and at close. Certification proves the final board consistent with
every one, so a ballot box that rewrote its board after a checkpoint is caught.

### Closing early

No ticket is issued from the moment a close is sent until the community knows what came of it. If
the ballot box does not answer, the close may still have taken effect, so members asking for a
ticket are told the election is not open while the community asks the ballot box for the
election's state, about once a minute. If voting is over, the close is recorded with the final head; if
voting is still open, tickets are issued again once the unanswered close is too old for the
ballot box to accept (about 12 minutes). None of this needs an administrator, and asking to close
again is safe.

### When the ballot box stops answering

The community keeps what it hears from each election's ballot box. Every head request is
recorded, and so is a probe sent every 6 hours before voting opens, when no head is read yet
(hourly while the box is failing): when it last answered, when it stopped answering, and why.
The log shows a warning for each unanswered registration, on the first unanswered request for a
registered election, and when the box says it no longer holds an election. It shows an info line
when the box answers again.

When a ballot box answers `electionUnknown` for a registered election (for example, its
journal was lost), the community registers the election again **by itself** only while nothing
can have been cast or kept: voting has not opened, no board head was kept, and no trustee key
was formed. The manifest is unchanged, so tickets already issued still hold. Once voting has
opened or a head was kept, a new board would not be the one voters cast on, and would not be
consistent with the heads the community kept (VTI-VOT-050, VTI-VOT-051). So it is left to an
administrator.

An administrator holding `vtc.elections.manage` is asked through the action list
(`elections.ballotBox.review`):

| Raised when | Approve | Closes by itself when |
|---|---|---|
| a registration has gone unanswered for a day | deliver it now | the box registers it |
| the box refused a registration on a later delivery | deliver it again (after fixing what it refused, such as the community's DID in the service's `[communities] allowed`) | it is registered, or cancelled |
| the box has not answered for a registered election for a day | ask it now | it answers |
| the box no longer holds an election the community cannot register again | ask it now (after restoring its `journal/`) | it answers for the election |
| fewer than the crowd floor may vote, before voting opens | count again now | enough may vote, or the election is cancelled |
| the same, in a vote that was open before a restore from a backup | let the vote go on | enough may vote, or voting closes |
| the box refused the ticket count | send the same count again; for `alreadyCounted` this changes nothing | the box takes it |
| voting is over and a restore left the ticket count in doubt | state the number shown, for good | the election is cancelled |
| the box holds no registration of an election from before an upgrade | register it as it was created | it is cancelled |

Declining dismisses the item for that trouble. A new outage or refusal raises a new item. The
item names the usual causes: the voting service not running with its configuration, not
connected to its mediator, or not listing this community.

The same is shown on the election itself, to holders of `vtc.elections.manage` only
(`vtc/elections/show/0.7` `ballotBox`, `vtc/elections/list/0.6` `ballotBoxAttention`): when the
box last answered, the outage it is in (since when, how many requests, the last error), when it
said it no longer holds the election, when the community last checked before voting opened, and
under `attention` the trouble above, with its reason. `attention` stays while the trouble does,
even after an administrator dismissed the item, and is never shown for a cancelled or tallied
election. Members are never shown any of it. The console shows it as the election's *Ballot box*
card and as a warning in the list; `cnm elections show` and `list` print it. `show/0.6` and
`list/0.5` are still served, without it.

### Certification

`certify` reads the result, the head and every entry from the ballot box itself — never from
the requester — and re-verifies the whole board from the community's own voting key
(`vti_voting::audit`, which any auditor can run too): the entries hash to the head, the board
extends every checkpoint, every cast would have been admitted, every tag counts once and
replacements follow the manifest, the result is the board's, and there are no more ballots than
tickets issued (VTI-VOT-072). Auditors' attestations — credentials from DIDs the manifest names
in `board.auditors`, attesting the election and the head the result counts — are verified and
kept beside it, never instead of it. A certified result authorizes nothing by itself.

### Sealed and tallied-encrypted elections

The trustees generate the election key on the board before voting opens (`voting/trustees/*`,
each trustee's VTA holding its keys — see [the trustee's round](../02-vta/pcs-engine.md#the-trustees-round)).
A trustee takes part with `pnm elections trustee step <election> --watch`, started once the
election is registered and left running until the result is out. Where the election has a crowd
floor, `pnm` takes the manifest digest and the floor from the ballot box's `voting/election/show/0.5`
and the VTA records them at enrolment; add `--vtc <URL>` (and `--member <DID>` where the community
knows the trustee by another DID) to hold them against the community's own answer first. If the two
differ, or the community cannot be read, nothing is signed. Nothing is decrypted until the community
has signed how many tickets it issued, and nothing ever is below the floor (VTI-VOT-066): `step` and
`status` say which.
If no key has formed by `votingOpensAt`, the ceremony has failed: no cast is admitted, and the
community cancels the election. The key forms only from at least `threshold` qualified dealers
and confirmations, so no single trustee can be left holding it. Voters cast with
`vta/pcs/vote-encrypted`, their VTAs forming the key from the signed steps `vtc/elections/show`
carries (`ceremony`). After close the community computes the decryption targets from the board
it verified and signs them (`voting/trustees/authorize`, sent by the sweeper); any `threshold`
trustees then decrypt that set and nothing else, and the ballot box publishes the result — every sealed ballot
opened (or marked spoiled, uncounted, when it does not open to a valid ballot), or each
option's total and nothing else. Every step of the ceremony is on the board as the trustee's own
signed request (a `trusteeStep` entry, CONVENTIONS §9.6), and the community verifies each proof
against the trustee's DID: a ballot box that dealt in a trustee's name, to hold the election key
itself, would have to sign as that trustee. Certification re-runs all of it from the board: the
ceremony, every step's signature, every cast's attestation over its encrypted form and a tallied ballot's proofs, every partial
decryption, and the openings and totals they give — and the board's order (CONVENTIONS §3.9):
nothing cast after the close, the authorization after the close and before any partial, one
result, last, over the board before it (`orderInvalid` / `ceremonyInvalid` faults).

### After a board is deleted

An election opened on a community board that is later deleted keeps only a tombstone: its
identifier, manifest digest, ballot box and the board heads the community kept
([boards.md](boards.md), VTI-BRD-007 – 009). `vtc/elections/show` no longer knows it; read the
tombstone with `vtc/elections/tombstones/show` (`cnm elections tombstone <election-id>`) for as
long as `[boards] tombstone_retention` keeps it. A member's `pnm elections verify` and the
wallet's "Check my vote" fall back to the tombstone when `show` answers `electionUnknown`, so a
voter can still check their receipts against the heads it keeps (VTI-VOT-053).

## Code

`vtc-service/src/elections/` (`store`, `link`, `ops`, `sweeper`), `vti-voting/src/audit.rs`,
`vtc-service/src/trust_tasks/election_tasks.rs`, `vtc-service/tests/it/election_tasks.rs`.
The protocol core is the `vti-voting` crate; the ballot box is `vti-voting-service`.
