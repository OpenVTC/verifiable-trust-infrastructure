# Health probes: `/livez`, `/readyz` and `/health`

The VTA and the VTC each serve three unauthenticated probe routes at the root
of their REST listener. They are outside authentication, rate limiting, the
request trace, and the VTC's host and surface gating, so they answer the same
on every host the service is reached on.

| Route | Answers | Fails when | Use it for |
|---|---|---|---|
| `GET /livez` | `200 {"status":"ok"}` | `503 {"status":"storePoisoned"}` once the store is poisoned | Kubernetes `livenessProbe` |
| `GET /readyz` | `200 {"status":"ready","storage":"ok"}` (the VTA adds `"ownKeys":"ok"`) | `503 {"status":"notReady","storage":"unavailable"}` while the store is unavailable; on the VTA also `503` with `"ownKeys":"unavailable"` while a switch to its own changed key ids is owed | Kubernetes `readinessProbe`, load-balancer target health |
| `GET /health` | `200 {"status":"ok"}` (the VTC adds `version` and `vtc_did`) | never | existing monitors; unchanged |

## What each one checks

**`/livez` fails on one thing: a poisoned store.** When a flush, a journal
write or a background worker fails (a disk I/O error, a full volume), fjall
*poisons* the database: it refuses every write from then on, and only
reopening the database clears it. fjall's own guidance is to let the
application crash and recover, and a restart is that reopen. So once the store
check finds the store poisoned, `/livez` answers `503` for the rest of the
process's life, readiness answers `503` too, and the log says so once at
`error` (`store is poisoned and refuses every write until it is reopened`).
The process also [stops itself](#a-poisoned-store-ends-the-process), for the
supervisors that call no probe.

Nothing else fails `/livez`: not a missing data directory, a slow disk, an
unreachable mediator or an unpublished DID. A restart would cure none of them
and would throw away the state that might, so a liveness probe that failed on
them would turn a dependency problem into a restart loop. `/livez` runs the
same cached store check as `/readyz`, so a deployment that probes only
liveness still learns of a poisoned store; a check that times out leaves the
process live.

**`/readyz` checks the store**, because every request needs it:

- **Local store (fjall)**: the database still accepts a journal flush to OS
  buffers, which fails once fjall has poisoned it after an I/O error (checked
  first, so a poisoned store is recognised as one), and the data directory
  still holds the database (an open database goes on answering from memory
  after its volume is detached or its directory deleted). Neither check writes
  data or fsyncs.
- **Enclave (vsock) store**: one read round trip through the parent's storage
  proxy. The parent's own fjall database is the parent's to supervise: a
  failure there fails readiness, never the enclave's liveness.

A check that takes longer than 800 ms counts as a failure, so a stalled disk
or proxy gets the instance drained instead of holding the probe open. One
result answers for one second: however many callers probe, the store is
checked at most once a second. The cause of a failure is logged (`readiness:
store check failed`) and never put in the body.

**The VTA's `/readyz` also checks its own keys.** When its own DID's
authentication or key-agreement key moves to a new id (a level-1 → level-2
raise, a did:webs role rotation), the running VTA switches to the keys its
published document lists, in process. A switch that fails takes every key the
document does not list out of service and leaves the switch owed: `ownKeys` is
`unavailable` and `/readyz` answers `503`, because the VTA cannot sign or
decrypt as itself with those keys. The VTA retries the switch with capped
backoff (5 s doubling to 5 minutes, twelve retries), and `/readyz` answers
`200` again as soon as one succeeds. After the last retry it stays `503`, with
a `security_alert` in the log, until a restart loads the keys the document
lists. `/livez` is unaffected.

**`/readyz` does not check the mediator.** DIDComm and TSP have their own
reconnect supervisor ([Mediator connection](../02-vta/mediator-connection.md)),
and REST callers are served without them, so draining the instance would turn
a degraded transport into an outage.

## A poisoned store ends the process

The VTA and the VTC look at their own store every 5 seconds. Once it has been
poisoned for **30 seconds**, and is still poisoned then, the service logs one
`error` that starts with `stopping: the store refuses every write`, shuts down
as it does on SIGTERM, and exits with code **1**, so that its supervisor starts
it again and the database is reopened. A shutdown that takes longer than
60 seconds is cut short, also with code 1.

Nothing else ends the process: not a failed write, a disk that is full without
fjall having poisoned the database, a missing data directory, or a disk that is
slow or stalled. Stopping the service yourself during the 30 seconds is an
ordinary stop with exit code 0.

**Set the supervisor to restart on failure**, with a pause between attempts:
see [Docker](#docker) and [launchd and systemd](#launchd-and-systemd). Run from
a terminal, or under a supervisor that does not restart, the service stays
down until you start it.

**If it keeps stopping**, the disk under the data directory is full or failing,
and restarting does not cure that. The 30 seconds and the supervisor's pause
keep such a loop slow. Alert on repeated restarts, then check the free space
and the I/O errors in the system log.

Two builds do not stop themselves:

- **Enclave (`vta-enclave`)**: nothing restarts the process in an enclave from
  outside, and the database is the parent's, not the enclave's. When the
  parent's database is poisoned the enclave's `/readyz` answers `503`, and
  after 30 seconds the parent's `enclave-proxy` ends itself with code 1. It
  reopens the database when it is started again, which `deploy-enclave.sh`
  arranges; under another supervisor, set it to restart on failure.
- **Embedded in another application**: the VTA stays up, able to read, until
  the application stops it.

## Kubernetes

```yaml
livenessProbe:
  httpGet: { path: /livez, port: 8100 }
  periodSeconds: 10
  failureThreshold: 3
readinessProbe:
  httpGet: { path: /readyz, port: 8100 }
  periodSeconds: 5
  failureThreshold: 2
```

Use the service's own listen port (the VTC defaults to `8200`). A VTA built
without REST serves no probes; use an exec probe or the mediator-side signals
instead.

## Docker

The image's `HEALTHCHECK` asks `/livez` on port `8100`, so a container whose
store is poisoned turns `unhealthy` after three failed checks. Kubernetes
ignores it; use the probes above there. Docker Swarm replaces an unhealthy
container. Docker alone and Docker Compose only show the state; what restarts
the container there is its restart policy, once the process has
[ended itself](#a-poisoned-store-ends-the-process). Set one, because the
default is not to restart:

```yaml
services:
  vta:
    restart: unless-stopped   # docker run --restart unless-stopped
```

`on-failure` works too. A container that has been up for 10 seconds or more is
restarted almost at once, so the service's own 30 seconds are what paces a
loop.

## launchd and systemd

Both restart a process that exits, and neither calls a probe, so they rely on
the service [ending itself](#a-poisoned-store-ends-the-process).

**systemd** restarts nothing unless told to. In the unit (shown for the VTA;
the VTC is the same):

```ini
[Service]
ExecStart=/usr/local/bin/vta --config /etc/vta/config.toml
Restart=on-failure
RestartSec=30
```

`on-failure` leaves an ordinary stop alone. `RestartSec` also paces a service
that cannot start, for example because the disk is still full; its default is
100 ms.

**launchd**: `KeepAlive` with `SuccessfulExit = false` and a
`ThrottleInterval` of 30, as in
[the VTA's template](../02-vta/macos-launchd.md#restart-behaviour).
