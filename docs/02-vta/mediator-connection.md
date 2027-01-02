# Mediator connection: readiness gate and reconnect

How a VTA establishes and keeps its outbound DIDComm connection to its mediator,
and the `[mediator_readiness]` settings that tune it.

Audience: operators deploying a VTA behind a load balancer, in Kubernetes, or
anywhere the VTA's DID document becomes resolvable *after* the process starts.

## The problem this solves

The mediator authenticates a VTA by **resolving the VTA's DID itself** — it
fetches the DID document to get the key that decrypts the authcrypt handshake.
That creates a cold-start ordering hazard:

1. The VTA boots and publishes its `did:webvh`.
2. The VTA immediately opens the mediator websocket.
3. The mediator tries to resolve the VTA's DID — but the document isn't served
   yet (the DID host hasn't published it, or the LB target fronting it isn't
   healthy).
4. The resolution fails, the mediator rejects the handshake with a 403, and —
   worse — the mediator's resolver **negative-caches** the failure, so the next
   several attempts fail even after the document goes live.

Before the readiness gate, the VTA burned a short retry burst against that and
then gave up until an operator restarted it.

## What the VTA does now

A single background supervisor owns the whole mediator lifecycle. Nothing below
runs on the startup path, so `/health` is live throughout and a `SIGTERM` is
honoured immediately — including mid-gate.

### 1. Self-readiness gate

Before the first connect, the VTA waits until **its own DID fully resolves over
the network**, through the configured resolver (`resolver_url` when set, local
resolution otherwise). A pass means the mediator can do the same lookup and
authenticate us.

Resolution — not an HTTP probe of the `did.jsonl` URL — is deliberately the whole
check:

- A bare `200` on `did.jsonl` doesn't imply resolvability; a `200` serving a
  partial or malformed log still fails resolution.
- A direct HTTP probe would test *the VTA's own egress to the DID host*, which is
  the wrong path when egress is restricted to a resolver sidecar — there the VTA
  cannot reach the DID host directly at all, so the probe could never succeed.

Only network-resolved methods are gated (`did:webvh`, `did:web`). A `did:key` VTA
resolves from its own identifier with no network fetch, so it skips the wait
entirely. An unrecognised method is also not gated — DIDComm is not withheld on
the strength of a probe we can't reason about.

The gate retries with capped exponential backoff and full jitter up to
`max_wait_secs`, then applies `on_timeout`.

### 2. Connect, with retry

The connect itself retries on the same backoff scheme. The classic failure here
is the mediator's *own* negative cache from step 4 above: it clears on its own
timer, so retrying means the VTA **self-heals with no restart**.

Every attempt re-confirms self-resolution first, so a VTA that can't resolve
itself never storms the mediator with unauthenticatable handshakes.

A *successful* confirmation is trusted for 300 s (the gate's pass included), so
a run of failed connects does not re-fetch the VTA's own `did.jsonl` on every
attempt. That matters most for a VTA that hosts its own log: each fetch lands on
its own unauthenticated routes, from its own address, against the same per-IP
rate limiter as everything else from that address. 300 s is the default document
TTL of the resolver the mediator authenticates us through, so the mediator is
already acting on a copy of our document that old. A failed confirmation is
never remembered — an unresolvable VTA re-checks on every attempt, paced by the
backoff.

### 3. Session supervision

Once connected, the supervisor watches the session. If the inbound loop ends, it
tears the session down — unpublishing the outbound wiring, then stopping the
websocket — and reconnects. Without this the VTA would go silently deaf for the
rest of the process while still looking healthy.

The teardown is not optional: the mediator permits **one socket per DID**, so
reconnecting while the old socket is still auto-reconnecting would have the two
duel over the slot (each evicting the other as `duplicate-channel`).

A rotation of the VTA's own keys ends the session the same way (key-roles step
10d): the session was authenticated to the mediator by a key now retired, and a
retired key is used for nothing, a session it opened included. The rotation
takes the replaced keys out of every holder and then, under the same lock a
connect holds from copying the secrets to installing its session
(`own_identity::OWN_SECRETS_LOCK`), unpublishes the session's wiring and signals
its inbound loop (`DIDCommBridge::end_session`). The supervisor tears it down as
above — the old socket is stopped before any new one opens — and reconnects with
the keys held then: the successors for the legacy `webvh/dids/rotate-keys` of
the VTA's own `did:webvh`, which installs them under the same ids. A rotation
that changes the ids — a `did:webs` role rotation, or an own-DID entry that
moves the authentication or key-agreement key to a new id — switches the
running VTA to the new keys once the host serves them
(`own_key_switch::switch_to_own_document` → `own_identity::switch_own_keys`):
the live ids (`AppState::own_keys`) are swapped whole under the same lock, the
replaced keys leave every holder and their material is refused for good, and
the session is ended. The connect that follows reads the new ids from one
snapshot and reconnects on the one socket the DID is allowed, with the new keys
— no restart. The switch reads the stored document with no fallback: where it
cannot be read, or the new keys cannot be loaded, every key held under an id
the document does not list (every key held, for a document that cannot be
read) is taken out of use, the session is ended, and the switch is owed. What
is taken out is retired for good only where a successful read proves the
document no longer lists its material; a key the document lists under a new id
(a raise carries its ML-KEM-1024 key so, except under `previousKeys: revoke`,
which mints a new one) is installed by the retry. `/readyz`
answers `503` while the switch is owed, and the VTA retries it from the
document as it then reads (5 s doubling to 5 minutes, twelve retries; a retry
never reinstalls a retired key). Meanwhile the connect refuses to start without a
key (`own_identity::session_secrets`) and keeps retrying at the capped backoff,
with a `security_alert` on every attempt, until a retry switches or a restart
loads the keys. Frames
sent to the new key meanwhile wait at the mediator — unless
`drain_inbox_on_start` (or `--flush-queues`) is set, in which case the restart
that loads the key deletes them first.

A rotation of the VTA's own hosted `did:webvh` is remote first (R2.1). The
hosting service verifies every request's proof against the document it serves,
so the entry is published signed by the key that document still lists — over
whichever transport the host advertises, the live session included — and only
once the host has it are the successors promoted, swapped into every holder and
the session ended. That publish is the replaced key's last use: it is retired
by the entry naming its successor. Until then the successors are inert staging
records. If the publish is not confirmed, the VTA keeps the keys it holds and
completes the rotation at once, in the rotation's own task
(`complete_own_rotation`: it asks the host which version it serves, publishes
the entry again with the held keys if the host lacks it, then swaps). When the
host already serves the rotation — a lost reply, the `published` marker failing
to write, or a crash between the confirmation and the swap — it refuses the
held key, its `did/info` included, so the completion reads the DID's published
document as a resolver does and swaps without publishing again. While the
completion keeps failing, a background task retries it with backoff (from 5
seconds to 5 minutes, back to 5 seconds after an answer that the keys held are
still served) and raises a `security_alert` on each attempt once it has been
pending a minute. Any update of the DID also completes it, for example
`pnm --transport rest did-mgmt dids edit --did <did> --ttl <seconds> --yes`
(for a DID at level 2 a change of its document, since its time to live can't be
changed), as does a restart, which holds the rotation at boot and loads the held keys. A
boot that cannot read its staged rotations treats one as pending. Because it
cannot tell which keys such a rotation replaced, it refuses every key that
could be its own, at every door, until the first completion attempt has read
the staged rotations. That attempt runs in the background within seconds of
boot, and REST is already serving by then.

Which keys could be its own is decided from the VTA's DID alone, without
reading the store, since a failed store read is what put the boot here:

- every key named under the DID;
- every key named under a DID that carries the same SCID. This is where a
  `did:scid` VTA's keys are named, under its `did:webvh` log.
- any key holding the same material as one of those, whatever it is named.

A `did:scid` that carries no SCID refuses every key. While the refusal stands,
a key whose record cannot be read is refused too.

The refusal covers keys loaded from the store (issued credentials, the
authorization credential, the sealed-transfer producer key) as well as those
it signs replies and requests with. It covers the messaging SDK too. The SDK
reads the VTA's keys inside its own code: to decrypt a `vault/upsert` sealed
secret, to encrypt a `vault/release` or `vault/proxy-login` answer, and to
authenticate to the mediator. So the SDK is given its keys through a gate
(`own_identity::gated_sdk_resolver`) that answers nothing for a refused key.
While the refusal stands, nothing is decrypted, encrypted or authenticated
with those keys, and the operation fails before it changes anything. The
startup queue recovery (`drain_inbox_on_start`, `--flush-queues`), which
authenticates to the mediator, waits for the refusal to end and runs before
the first connect after it. If the attempt finds nothing staged, it
clears the pending rotation and the refusal. If it finds a staged rotation and
reads every key that rotation replaces, the refusal narrows to those keys,
which is what a boot that could read them presumes. If it cannot read one of
them, the wider refusal stays and the attempt is retried. A staging record
that cannot be decoded is never taken to mean nothing is staged: if it belongs
to the VTA's own DID, the boot recovery and the completion both fail, so the
refusal stays.

A `did:scid` VTA and its `did:webvh` log are one identity. The pending rotation
and the refusal apply under either DID, and the completion reads the log's
records. If the log cannot be found, or its DID record is missing, the refusal
stays and an alert is raised.

A rotation of a `did:scid` VTA's own keys works exactly as a `did:webvh` VTA's
does. The rotation is recognised as the VTA's own when it is of exactly the
VTA's log: the configured DID, or the `did:webvh` log its stored `did:scid`
identity names. Another log with the same SCID, under another domain, is not
the VTA's own, though the refusal and pending maps treat the two as one
identity. So the rotation is held
for its publish, and the boot recovery holds an unconfirmed one. The entry is
published signed as the `did:scid`, with the key the served document lists.
The completion runs in-process, at once, from the background retry, on the
next update or at boot. It reads the log's records: its `published` marker,
its staging records and its published document. It signs as the `did:scid`.

The VTA's live secrets are held under the `did:scid`'s method ids: the bare
`did:scid`, and also the `src` form when the configured DID carries one. The
swap retires the replaced keys under those ids and installs the successors
there. It also ends the live session and makes the push re-issue due, which is
recorded for the identity. Nothing is ever held under the log's ids, so every
signer and every door reads the successor.

While a rotation is pending, the supervisor opens a session with the keys held
only if the host answered `did/info` with the version before the rotation:
the host verifies that request against the document it serves, so its answer
shows the keys held are current. If the host refused them or the outcome is
unknown, no session is opened, since a mediator still caching the old document
would accept the retired keys. The supervisor re-checks every 15 seconds, and
that wait does not count toward the reconnect horizon. When the host refused
the held keys, which shows they are retired, the live session is ended as well.
If the host did not answer, the live session is kept.

Once the host has refused the held keys, they sign nothing until the rotation
completes: no reply, request, push, credential, checkpoint or session. So the
VTA answers no request it must sign. The same holds after a restart, until the
host answers the held keys. Each completion attempt first resolves the
published document, and completes as soon as that document lists the rotation.
If the published document never lists it (the host refused the keys
in error), the held keys are put to the host once an hour by one `did/info`.
An answer clears the refusal, and the rotation is republished. A restart puts
them to the host at once, so a restart is the way out of a refusal that should
not stand. The refused alert says so.

After a restart with a rotation of its own keys pending, the VTA signs nothing
until its host answers — except the one `did/info` it sends that host to ask:
the boot presumes the held keys refused, and only the host's answer clears
that (or confirms it). While the host is unreachable, every Trust Task the VTA
would answer with a success gets instead an unsigned `trust-task-error` with
HTTP status 500, code `internalError` and `retryable: false`. Its message names
the verification method it would not sign with and says the request was
completed and its answer withheld. So the work is done: a client must not
retry a change on this error. Errors are still sent, unsigned. This is
deliberate. It fails closed: the
held keys may already be retired by an entry the host took before the restart,
and a retired key is used for nothing, so the VTA gives up availability until
the host can say which keys are current. Restore the host's reachability (or
its egress path) rather than looking for a way around the refusal.

When the boot's recovery of staged rotations itself fails, the VTA cannot read
which keys a pending rotation replaces. It still treats a rotation of its own
DID as pending, but it records the refusal with no key material, so only the
resolver's door is closed: reply proofs, originated requests and pushes,
consent and step-up requests, the first-enable handshake, checkpoints and the
session's keys. The key store's door — issued credentials, the authorization
credential and the sealed-transfer producer key — is not reached, because it
refuses by material. That narrower block lasts until the first completion
attempt, which scans the staging records and decides: with nothing staged it
clears the pending rotation and the refusal; otherwise the rotation goes on as
any pending one does, and the resolver's door stays closed until the host
answers the keys held or the rotation completes.

A rotation attempted while one is pending is refused, naming
the pending one. A reconnect after the swap is refused until the mediator
resolves the new document, past its DID-resolution cache; the backoff covers
it.

Whatever ends a session — a rotation, a dropped socket, an inbox watch — its
teardown cancels its end signal, so every copy of its transport refuses to
send, stops its ATM's authentication task (any authentication in flight is
cancelled, so none caches a token afterwards, and nothing still holding the ATM
authenticates again), and takes the VTA's own keys out of the ATM's copy
(`DIDCommBridge::tear_down_session`). Before that, it aborts the session's
outbox loops (drain, outbox poll, confirmation sweep, reaper and the Trust Task
push drain). The delivery crate's loops never end on their own, and an ended
session's loops kept draining the shared outbox over the dead transport: each
failed send counted as an attempt and pushed the entry's next try back. The
entries stay queued for the next session's loops. The REST push drain uses no
mediator session, so it runs once for the process and keeps delivering REST
pushes while the VTA is off its mediator.

Send a rotation of the VTA's own keys over REST (`pnm --transport rest`): one
sent over DIDComm or TSP is answered on the session the rotation ends, so its
reply is lost and the caller sees a timeout although the rotation committed.
Both tasks are keyed, so sending it again is safe.

Raising the VTA's own identity to key assurance level 2
(`vta/dids/upgrade/1.3`, VTI-KEY-147) ends the session too, earlier: from the
moment the raise is published the host may serve a document that no longer
lists the level-1 keys, so every key the VTA holds for its identity is refused
at every door — the session's included, and the connect — until the VTA has
switched to the level-2 keys, in process, once the host serves the raise.
While the raise is in flight the VTA does not connect and `/readyz` answers
503. A raise whose publish the host did not confirm, or that a restart
interrupted, is settled in the background from the log the host serves
publicly, and the VTA connects with its level-2 keys once it is. One the host
will never take is withdrawn only by `vta key-roles plans discard`, once the
VTA has recorded the host serving the pre-raise log; the VTA then connects
with its level-1 keys again. The raise is published over HTTPS, so a host that
offers only TSP or DIDComm cannot take it. Once raised, a VTA whose own
document cannot be read refuses to start rather than fall back to `#key-0` and
`#key-1`, which the raise retired. Send the raise over REST: one sent over
DIDComm or TSP is answered on the session it ends.

A VTA set up at level 2 (`key_assurance_level = 2`, opt-in; level 1 is the
default for a new VTA) starts that way: it
connects with its `operational` key and receives on its `messaging` key from
its first boot, and, like a raised VTA, refuses to start if its own document
cannot be read. Its mediator must run vta-sdk 0.112.0 or later (#3328) to
verify the proof sets the VTA's credentials and attestations carry.

A session must stay up for at least 60s to count as healthy and reset the
backoff. A connect that succeeds and instantly drops is treated as a failed
attempt, so a flapping mediator escalates the backoff instead of being retried at
full rate.

### 4. The VTA's own mediator account (`setup_acl`)

A mediator whose `global_acl_default` is explicit-allow refuses every message
forwarded to an account it has not been told to open. With `[messaging]
setup_acl = true` the VTA sends the mediator `messaging/account/update` for its
own DID on each session's socket, over the transport the mediator's DID document
advertises (DIDComm where it offers it, TSP when that is all it offers), and
again each time the socket reconnects within the session, since a mediator that
restarts without persistent storage closes the account again. A failed or
unanswered update is logged as a warning. The VTC does the same, through the
same code (`vti_common::mediator_account`).

### 5. Collecting what live delivery missed

A message the mediator stores but does not push to the socket waits in the
inbox, counting against its sender's per-peer queue. Two things bring it in,
both by asking the mediator to push the stored inbox again (live delivery off,
then on: a mediator ignores a request to turn on live delivery that is already
on, so turning it on alone asks for nothing):

- **The mediator's resync signal.** When the mediator cannot queue a live push
  to a connected socket, it sends that socket an unthreaded Message Pickup 3.0
  `status` reporting how many messages wait. The VTA (and the VTC, and the
  witness and voting services) hand it to the inbox watch, which asks for
  redelivery at once — at most once every 5 s, however many signals arrive. It
  is acted on only when authenticated as the VTA's own mediator, unthreaded,
  about the VTA's own inbox and reporting at least one message; it is a hint to
  go and look, nothing more.
- **The inbox watch's periodic check** (every 30 s), for anything waiting
  longer than a live push takes, signal or not.

## Configuration

All optional, under `[mediator_readiness]` in the VTA's `config.toml`. The
defaults are intended to be correct for a normal LB/Kubernetes deployment —
most operators need none of this.

```toml
[mediator_readiness]
enabled                     = true   # run the gate at all
retry_secs                  = 5      # base backoff interval
backoff_cap_secs            = 30     # cap on the gate's backoff
max_wait_secs               = 300    # how long the gate waits
on_timeout                  = "skip" # skip | proceed | fail
reconnect                   = true   # retry the connect, and reconnect dropped sessions
reconnect_backoff_cap_secs  = 60     # cap on the reconnect backoff
reconnect_max_elapsed_secs  = 0      # 0 = retry forever
```

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Run the self-readiness gate. `false` connects immediately — only sensible where the DID is known-published before boot. |
| `retry_secs` | `5` | Base interval. Attempt `n` sleeps a uniform random duration in `[0, min(cap, retry_secs * 2^n)]` (full jitter), so a fleet coming up together doesn't probe in lock-step. |
| `backoff_cap_secs` | `30` | Upper bound on the gate's per-attempt interval. |
| `max_wait_secs` | `300` | How long the gate waits before applying `on_timeout`. Cancellable — a shutdown signal abandons the wait immediately. |
| `on_timeout` | `"skip"` | See below. |
| `reconnect` | `true` | Retry a failed connect, and reconnect a dropped session. `false` restores the legacy single-shot behaviour. |
| `reconnect_backoff_cap_secs` | `60` | Upper bound on the reconnect interval. Larger than `backoff_cap_secs` because it must outlast a resolver negative-cache TTL. |
| `reconnect_max_elapsed_secs` | `0` | Give up after this many seconds of *continuous* failure; `0` never gives up. Measured from the start of the current failure run and reset by any healthy session — a VTA that ran for a week then dropped gets the full budget. |

### `on_timeout` policies

| Value | Behaviour |
|---|---|
| `"skip"` (default) | Don't start DIDComm this boot. REST stays fully live, so the LB target turns healthy and the DID can finish publishing; a later restart reconnects. |
| `"proceed"` | Connect anyway, best-effort, accepting that the handshake may be rejected. The reconnect loop still applies. |
| `"fail"` | Treat it as fatal and shut the process down. Use where an orchestrator should recreate the pod rather than run it without DIDComm. |

## Operating notes

- **`/health`, `/livez` and `/readyz` are never gated on the mediator.** The
  REST listener starts before the supervisor, so a VTA waiting on its DID is
  healthy and ready from the LB's point of view, which is what lets the DID
  become resolvable in the first place. `/readyz` fails only on the store, and
  `/livez` only on a poisoned store
  ([Health probes](../04-reference/health-probes.md)).
- **A gate timeout under `skip` is not an error state.** The VTA runs
  REST-only. If that is unacceptable for your deployment, use `fail`.
- **`did:key` VTAs are unaffected** by every setting here.
- **What to check when the gate times out.** The log names the DID and, for
  `did:webvh`, where its document is expected to be published. Fetch that URL and
  confirm it returns a complete log; if the VTA uses a resolver sidecar, check the
  sidecar can reach the DID host.

## Code

- `vta-service/src/messaging/readiness.rs` — the gate, the resolution probe, and
  the shared backoff/jitter helpers.
- `vta-service/src/server.rs` — `MessagingConnect`, the supervisor.
- `vta-service/src/messaging/service.rs` — `build_messaging` /
  `connect_transport`, including the socket teardown every error path takes.
- `vta-config/src/lib.rs` — `MediatorReadinessConfig`, `ReadinessTimeoutPolicy`.
- `vti-common/src/inbox.rs` — the inbox watch, the resync signal
  (`is_resync_signal`, `InboxWatch::note_mediator_status`) and redelivery.
