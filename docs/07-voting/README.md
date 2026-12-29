# The voting service (`vti-voting-service`)

`vti-voting-service` runs **ballot boxes**: the party in a community election that admits
casts, keeps the board, decrypts with the trustees and publishes the result (VTI-VOT-001 – 100).
The community — a VTC — is the registrar: it decides who may vote and issues each voter a
ticket, blind. The two never share what they know. The community knows who took a ticket and
never sees a ballot; the ballot box sees every ballot and never learns whose it is.

It is a **host service**, never a role of the VTC or the VTA, for the same reasons a witness is
([the witness host service](../06-witness/README.md)):

- separation is the point, and the separation is only as good as the two operators'
  independence;
- a ballot box is public by design, so its identity is never a node's own (VTI-KEY-007);
- casts arrive anonymously, and their traffic and abuse handling belong away from a
  community's authenticated door.

One service holds ballot boxes for any number of communities. It never holds a roster.

> **Status.** Every secrecy level is served: `open`, `sealed` and `tallied-encrypted`. It runs
> end to end against a VTC over a mediator in the test suite. It has not yet run on deployed
> infrastructure. The ballot cryptography is unaudited protocol code over audited group
> operations: fine for polls and surveys; have it reviewed before a binding election.

## What it is

- **One binary, one identity.** The identity is a `did:webvh` the operator's VTA mints from the
  built-in [`ballot-box` DID template](../02-vta/did-templates.md). The VTA is the key
  custodian, and the service never acts as it.
- **TSP, then DIDComm**, through the identity's own mediator session (one websocket, both
  protocols). This is how a community registers, closes and cancels its elections, and how
  communities, auditors and trustees read boards (VTI-VOT-005).
- **HTTPS** (`POST <https_url>/trust-tasks`, advertised as `TrustTaskHTTPS`). This is the door
  a cast is always accepted on (VTI-VOT-004). A voter casts from a key made for that one cast,
  which has no mediator session to take a receipt on, and opening one would hand the mediator
  the voter's address and timing. Trustees also send their signed steps here.
- **Every answer is signed** as the service's DID. A receipt and a board head are evidence.
- **A file journal.** Every accepted step is written and `sync_data`'d before the answer. On
  restart the board is replayed through the same rules.

## Setup

Setup is two-phase, as for the witness and the VTC.

**1. Mint a setup key**, and print the grant to run at the operator's VTA:

```sh
vti-voting-service setup --setup-key-out /secrets/voting-setup-key.json   # --context voting
```

**2. Grant it** from a `pnm` connected to the operator's VTA (step 1 prints the command):

```sh
pnm contexts create --id voting --name "Voting service" \
  --admin-did did:key:z6Mk… --admin-expires 1h
```

**3. Provision** the identity from a setup file:

```toml
# voting-setup.toml
config_path    = "/etc/vti-voting/config.toml"
vta_did        = "did:webvh:Qm…:vta.operator.example"
context        = "voting"                              # default
setup_key_file = "/secrets/voting-setup-key.json"
mediator_did   = "did:webvh:Qm…:mediator.example"      # where communities reach it
https_url      = "https://ballots.example.net"         # the cast door, advertised in the DID
webvh_server   = "prod"            # a DID-hosting server registered at the VTA…
# url          = "https://ballots.example.net/did"     # …or serve the DID log yourself
# data_dir     = "/var/lib/vti-voting"                 # default: data/ beside config_path
# listen       = "127.0.0.1:8740"                      # default
# resolver_url = "ws://resolver:8080/did/v1/ws"        # optional resolver sidecar

[secrets]                            # where the identity's keys are kept
backend = "keyring"
```

```sh
vti-voting-service setup --from voting-setup.toml     # prints ballot_box_did=…
```

Setup asks the VTA to render the `ballot-box` template at that mediator and `https_url`. It
opens the sealed bundle, keeps the keys in the `[secrets]` store (never in `config.toml`), and
writes an owner-only `config.toml`. With `url` instead of `webvh_server` it also writes the DID
log for you to serve where the DID resolves. The setup DID is never handed off. Its grant ends
at `--admin-expires`, and setup prints the `pnm acl delete` that ends it sooner.

## Configuration

`config.toml`, as setup writes it:

```toml
data_dir         = "/var/lib/vti-voting"
listen           = "127.0.0.1:8740"
operator_vta_did = "did:webvh:Qm…:vta.operator.example"
# resolver_url   = "ws://resolver:8080/did/v1/ws"

[secrets]
backend = "keyring"

[identity]
did          = "did:webvh:Qm…:ballots.example.net"
mediator_did = "did:webvh:Qm…:mediator.example"

[communities]                     # added by you: setup leaves it out
allowed        = ["did:webvh:Qm…:vtc.example.org"]
# allow_any    = true             # an open box: any community's elections (never with allowed)
# max_unfinished = 20             # default
# max_awaiting_count = 100        # default

# trust_xff_cidrs = ["10.0.0.0/8"] # the TLS proxy, whose X-Forwarded-For the limits read; none by default

# [rate_limits]                   # POST /trust-tasks; these are the defaults
# address_burst = 120             # per client address: back to back,
# address_interval_ms = 250       #   then one per interval
# total_per_sec = 200             # every client together: the flood backstop
# total_burst = 400
```

| Key | Meaning |
|---|---|
| `data_dir` | The journal: one directory per election, named by a digest of the community and election (no caller-supplied string becomes a path). Back it up; it **is** the boards. Encrypt the backups and let them expire: they may hold votes that were never to be revealed (["What it keeps"](#what-it-keeps)). With `[identity]`, `data_dir/store` also keeps the service's TSP relationships, so a restart does not forget the communities it talks to. |
| `listen` | Where the HTTPS binding is served. Terminate TLS in front of it, at the host `https_url` names. |
| `operator_vta_did` | The VTA that minted the identity. The service never answers as it. |
| `resolver_url` | Optional DID resolver sidecar. |
| `[secrets]` | The identity's keys, with the same backends as the VTA and VTC. |
| `[identity]` | The provisioned DID and its mediator. Without it the service runs as a test `did:key` over HTTPS only, which no community can reach. |
| `[rate_limits]` | How many requests the HTTPS door takes, refused before the body is read. Per client address a burst of `address_burst`, then one every `address_interval_ms` (the VTC's per-address ceiling on its own door), refused `429` with `Retry-After`; then across every client `total_per_sec`, bursts of `total_burst`, refused as the retryable `unavailable`. Each is at least 1. The client is the TCP peer (an IPv6 client's `/64`), or, when that peer is a proxy named in `trust_xff_cidrs`, the client its `X-Forwarded-For` names. The health reads are not limited. |
| `trust_xff_cidrs` | The reverse proxies in front of `listen`, by CIDR, whose `X-Forwarded-For` the per-address limit reads, as the VTA's and VTC's. **Empty by default**, and then every voter behind the TLS proxy is charged to the proxy's address and shares one budget: name the proxy here. The header is read only when the TCP peer is inside a listed range, walked from the right past each listed proxy, so a client cannot pick its own bucket; an unreadable chain from a listed proxy is refused `400`. A range covering every address (`0.0.0.0/0`, `::/0`) is a load error. Name only proxies that overwrite or append to the header, never a layer-4 (TCP) forwarder. |
| `[communities]` | Whose elections it registers: the community DIDs in `allowed`, or any with `allow_any = true`. **Without it, none**: a box anyone can register with is a store anyone can fill. `max_unfinished` bounds each community's elections not yet tallied or cancelled, and `max_awaiting_count`, apart from it, those that have closed and wait for the community to state how many tickets it issued, for which there is no deadline. A registration past either is answered `unavailable`, and the VTC delivers it again until an election finishes or a count arrives. Nothing is deleted to make room. |

Every key is checked: an unknown one is a load error, never a silently ignored setting.

## Running

```sh
vti-voting-service run --config /etc/vti-voting/config.toml
```

`run` restores every election from the journal. One that cannot be read (a damaged file, or a
record written by a later release) is named in an error log line, by its directory under
`data_dir/journal`, and the rest are served. Every request about it, a new registration included,
is answered `unavailable`, so it is never started again over the record that is there. Restore that
directory from a backup, or go back to the release that wrote it, and restart. Then `run`:

- **Opens the identity's mediator session.** It waits until the DID resolves over the network,
  connects with capped, jittered backoff, and supervises the session as the witness does.
  TSP relationships are kept in `data_dir/store`, not in memory: TSP drops, unanswered, every
  frame from a party it holds no relationship with, and a community keeps its half across the
  service's restart. Kept in memory, a restart left every community's registrations waiting
  forever (a VTC now also re-forms the relationship when a reply times out).
- **Serves HTTPS on `listen`.**

SIGINT or SIGTERM closes both.

**Put a reverse proxy in front of `listen`.** It terminates TLS for `https_url`, and should
rate-limit and cap request sizes per source. The cast door is anonymous by design, and the
service itself does neither.

### Health checks

Two unauthenticated `GET`s on the same listener, each answering JSON with `status`, the
service's `did` and `messaging` (`connected`, `notConnected`, or `disabled` without an
`[identity]`):

| Path | Answers | Use it for |
|---|---|---|
| `/health` | always `200` while the process serves | the load balancer or proxy upstream check. Casts arrive over HTTPS and keep working while the mediator is away, so this never pulls the cast door. |
| `/health/ready` | `200` only while the mediator session is connected; `503` otherwise, and always without an `[identity]` | alerting. While it is `503`, communities cannot register, close or cancel elections. |

`messaging` is the session supervisor's live report: it turns `notConnected` when the socket
drops and back when it reconnects, never latched at the first connect.

```sh
curl -fsS http://127.0.0.1:8740/health/ready
```

## Letting a community use it

The box's operator adds the community's DID to `[communities] allowed` and restarts the
service. The community's operator adds the ballot box to the VTC's `config.toml`, and restarts
it. Both are host configuration, never a Trust Task (VTI-VOT-082):

```toml
[[voting.trusted_ballot_boxes]]
did = "did:webvh:Qm…:ballots.example.net"
operator = "Independent Ballots Ltd"
same_operator = false      # true when the community's operator runs this service too
```

The VTC must be built with `--features voting`. `operator` and `same_operator` are shown to
every member before they take a ticket (VTI-VOT-090).

From there, [Community elections](../03-vtc/elections.md) is the community's guide:

- managers create with `cnm elections create` or the console's **Elections** page;
- members vote with `pnm elections vote`;
- trustees take part with `pnm elections trustee step`.

## What it serves

| Task | Over | Who |
|---|---|---|
| `voting/election/register`, `close`, `cancel` | TSP / DIDComm | the community the payload names, by proof (and by transport) |
| `voting/election/ticket-count` | TSP / DIDComm | the community, by proof, after close |
| `voting/ballot/cast`, `cast-encrypted` | HTTPS | nobody's identity: the cast's PCS attestation, under the community's registered voting key |
| `voting/trustees/enrol`, `deal`, `confirm`, `justify`, `decrypt` | HTTPS (or TSP / DIDComm) | the trustee the manifest names at that index, by proof |
| `voting/trustees/authorize` | TSP / DIDComm | the community, by proof, after close |
| `voting/election/show`, `voting/trustees/status` | any | public board: anyone; private board: the community, its auditors and its trustees |
| `voting/board/*`, `voting/result/show` | any | public board: anyone; private board: the community and its auditors (and a receipt holder, for one entry's inclusion) |

An election a caller may not read is answered `electionUnknown`, exactly as one that does not
exist.

**Versions.** Any version not listed is refused `unsupportedVersion`, naming the ones served.

| Task | Versions |
|---|---|
| `voting/election/register`, `show` | 0.5, 0.4, 0.3, 0.2 |
| `voting/board/read` | 0.3, 0.2 |
| `voting/election/close`, `voting/ballot/cast`, `voting/board/head`, `voting/board/consistency`, `voting/result/show`, `voting/trustees/decrypt`, `voting/trustees/status` | 0.2, 0.1 |
| every other task, `voting/election/ticket-count` among them | 0.1 |

The version an election was registered under decides its rules for good. The version of a later
request decides only the form of its answer. An election registered at 0.4 or before runs and
answers as it always has, and one registered at 0.5 hides its casts and waits for a ticket count
([below](#elections-registered-at-05)) even for a client that knows only the older tasks. Where an
older form has no place for what its reader needs, the request is refused `unsupportedVersion`
and names the version that has:

- `show` before 0.5 of an election registered at 0.5;
- `board/read` 0.2 of a page holding an entry kind it does not define;
- `trustees/status` 0.1 once the community's ticket count is on the board, because a trustee has to
  check that count itself.

A 0.1 cast receipt for such an election is given without the commitment; sending the same cast
again at 0.2 returns it.

0.4 (voting/_shared/0.4) adds the `credential`
roll rule — the holders of a membership credential for the one DID `roll.memberOf` names
(VTI-VOT-025). The ballot box only stores and serves that roll: who may vote is the
community's to decide, at each ticket claim. A 0.3 or 0.2 registration carrying one fails its
schema (`malformedRequest`), and a 0.3 or 0.2 `show` of such an election is refused
`unsupportedVersion`, naming 0.4. Register and show differ between 0.2 and 0.3 only in the manifest's least
`textReleaseThreshold` — the counted ballots before any written answer is disclosed: 10 under
0.2, 1 under 0.3 (VTI-VOT-065). The ballot box never refuses 1 – 9 at 0.3. A 0.2 registration
below 10 fails its schema (`malformedRequest`), and a 0.2 `show` of an election below 10 is
refused `unsupportedVersion`, naming 0.3, rather than answered in a shape 0.2 forbids. An
election registered at either version is one election, read at either where its threshold
allows.

Each trustee step goes on the board as the trustee's signed request, as received
(`trusteeStep`). That lets anyone check who took it, and stops a ballot box dealing in a
trustee's name to hold the election key itself. `voting/trustees/status` returns those steps
(`steps`), and the trustees' VTAs act on them, never on the summary beside them.

<a id="elections-registered-at-05"></a>

**Elections registered at 0.5.** Registration states a crowd floor: 10 or more, or 2 for a small
group vote (`smallGroup: true`). Then:

1. While voting is open the board and its head are published once an hour at most. Everyone, the
   community included, sees the same number of ballots until the next hour. A voter's receipt
   shows their own cast at once. An open election's casts are on the board only as commitments.
2. Voting closes at `votingClosesAt`, or when the community closes it early. The state is `closed`
   and `voting/result/show` answers `notTallied`.
3. The community sends `voting/election/ticket-count`: how many tickets it issued, signed. It goes
   on the board as received, and is final: the same number again is answered as before, another is
   refused `alreadyCounted`.
4. If the count reaches the floor, and enough ballots were cast to release written answers where a
   question asks for them, an open election is revealed and tallied in that same call. An encrypted
   one waits for `voting/trustees/authorize` and its trustees. Otherwise nothing is ever disclosed.
   The election stays `closed`, and the board shows the count and the tags alone.

The service never asks for the count and sets no deadline for it. An election still waiting counts
towards `max_awaiting_count`, and its casts stay in `secrets.log`. If a community reports an
election stuck at `closed`, look on its board for a `ticketCount` entry: with none, the community
has to send one; with one, the election is withheld for good.

There is no timer behind any of this. The hour's publication, the scheduled close and the finishing
of a step that a crash cut short happen when the election is next asked for. A scheduled close is
dated `votingClosesAt`, however late that is.

After close the community signs which ciphertexts are decrypted (`voting/trustees/authorize`); the
service accepts that only if it computes the same targets, puts it on the board
(`decryptionAuthorized`), and refuses partial decryptions before it.

What the service refuses before reading a request:

- a signed request without a `recipient`;
- a consequential request (register, close, cancel, ticket count, casts, trustee steps, authorize)
  without an `issuedAt`, or with one more than five minutes ahead;
- a cast not signed by a `did:key` — a cast's key is made for it, and must resolve without the
  service fetching anything the sender chose;
- a community's or a trustee's request (register, close, cancel, ticket count, trustee steps, authorize)
  issued longer ago than the acceptance window every VTI node applies (ten minutes, with a
  minute's clock skew), as `expired`: a copy of one is not a standing instruction;
- a proof whose verification method is not a DID URL (with a fragment) under the issuer, before
  anything is resolved;
- on the HTTPS door, which proves no sender, a signer the service has no reason to know, as
  `permissionDenied` and before anything is fetched. A `did:key` or `did:peer` resolves with no
  I/O; any other DID is resolved only for a community named in `[communities] allowed`, or for a
  party the election the request names — held here — lists (its community, auditors or
  trustees), and then only when that election's community is named in `allowed` or is itself a
  DID that had to be resolved to register (so over TSP or DIDComm). On an open box
  (`allow_any`) a `did:key` community's auditors and trustees sign with a `did:key` or
  `did:peer` on this door, or reach the box over TSP or DIDComm;
- verification that takes longer than 15 seconds, resolution included, as `unavailable`;
- a payload that does not validate against its task's schema.

And when it reads a cast: an encrypted form whose ciphertexts are already on the board under
another tag (a copied ballot).

**Limits.** A registration from a community not in `[communities]` is `permissionDenied`, and
one past `max_unfinished` or `max_awaiting_count` is `unavailable`. A cast's costly checks — the attestation's pairing
and a tallied ballot's proofs — run on blocking threads, at most one per core, without the lock
over the boxes, so a flood of casts never holds up another community's registration, read or
trustee step. A `voting/board/read` page carries at most 256 KiB of entries (always at least
one), fewer than `limit` where entries are large; `next` says where to continue.

## A first poll

A public poll is the shortest path to see it work. With the service running and the VTC trusting
it:

1. Write a manifest — the console's **New election** builds one, or from the command line:
   ```sh
   cnm elections manifest init --ballot-box <this service's DID> --out poll.json
   ```
   The starter is an open poll with a public board. Set the question, and move
   `votingOpensAt` to a couple of minutes ahead so the registration lands first.
2. Check it offline, create it, then check it registered:
   ```sh
   cnm elections manifest check poll.json
   cnm elections create poll.json
   cnm elections show <id>        # expect "registered"
   ```
3. Members take a ticket, then vote in a later run (a cast straight after its ticket can be
   paired with it by time; `--now` does both at once anyway):
   ```sh
   pnm elections ticket <id> --vtc … --vtc-did … --member … --context …
   pnm elections vote <id> --answer <question>=<option> \
       --vtc … --vtc-did … --member … --context …
   ```
4. Close and certify:
   ```sh
   cnm elections close <id>
   cnm elections certify <id>
   ```

## What it sees, and what it keeps

**What it sees:** every ballot, or its encryption; the board; and the address and timing a cast
arrived from. It never sees a member DID: casts are signed by one-time keys, and their tags
link nothing across elections.

<a id="what-it-keeps"></a>

**What it keeps:** the registration, the board and the receipt tokens, durably, and for an
election published in hourly batches (VTI-VOT-054) the last batch, so that a restart shows
neither more of its board nor less. A crash part way
through writing a record loses only that record, whose answer was never sent; a restart finishes
a decryption whose result it had not yet written. A community or
an auditor holding a signed head holds the service to the board it showed them
(`voting/board/consistency`). The community checkpoints heads while voting is open, and
certification proves the final board extends every one.

**What it keeps secret, and deletes:** in an open election registered under
`voting/election/register/0.5` the board shows only a commitment to each cast until close
(VTI-VOT-061). The cast and the random value that opens the commitment are kept in the election's
`secrets.log`, which only the service's own user can read, and are never logged. They are written
before the board entry. A refused cast, or a refused question about a receipt, is logged with its
task and code alone: neither who signed it nor why, since the reason can quote a ballot. The
receipt a cast was answered with is kept in `data_dir/store` for as long as its document may be
sent again, so protect that directory as you do the journal. If a secret is lost or damaged the election can never be counted, so it is not
served, and the service's log names the entry at fault.

They stay until the community states how many tickets it issued, however long that takes. Once the
outcome is on the board they are deleted: at once when the election is cancelled, when the count
is below the crowd floor, or when there are too few ballots to release text; and after a full
reveal, when they are public. A crash before the deletion is made good at the next start.

**What deletion does not reach:** backups and snapshots taken while the file existed, and the old
blocks of an SSD or a copy-on-write file system. Whoever holds one of those can read how each
pseudonymous tag voted. Encrypt the volume and its backups, and keep the backups no longer than
you need. A backup restored without `secrets.log` leaves every election that still needs it
unserved.

## Code

`vti-voting-service/src/`:
- `setup.rs`, `config.rs`, `run.rs`;
- `messaging.rs`: the host session, `vti_common::host_session`;
- `http.rs`;
- `dispatch.rs`: one dispatcher behind both;
- `journal.rs`.

Every rule of every task is `vti_voting::service::BallotBox`. The test that runs it against a
VTC over a mediator is in `vtc-service/tests/it/election_tasks.rs`.
