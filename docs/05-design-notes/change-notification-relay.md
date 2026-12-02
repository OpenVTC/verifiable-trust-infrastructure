# Change-notification relay: provider pings to a VTA with no endpoint of its own

Status: **proposal** (2026-12-02). Nothing here is built or specified. The
specification chapter (§9) comes before any code. First use: calendar
connectors (`docs/02-vta/calendar.md`, VTI-CAL-100 – 132).

## 0. Summary

A VTA makes outbound calls only. It serves no public REST endpoint, and that is
deliberate. SaaS providers announce changes by calling a public HTTPS address
(Google *push notifications*, Microsoft Graph *change notifications*). A VTA
has no such address, so today it polls. A connector's busy time is read back
at most hourly (VTI-CAL-110), so a meeting booked at Google can take up to an
hour to count as busy for a booking page or a find-a-time answer.

A **change-notification relay** is a small host service, run by a third party,
a community or the principal. It:

- owns one public HTTPS address
- receives the provider's pings at that address
- forwards each ping to the VTA that opened the channel, over TSP (DIDComm as
  the fallback), holding it until the VTA acknowledges it

The VTA then reads what changed **from the provider, itself**, with the grant it
already holds. The relay never holds a token, never calls a provider and never
sees calendar content.

The ping is a hint, never data. A forged, replayed or dropped ping costs at
most one extra read or some freshness. That is why the relay needs no enclave
and no attestation.

## 1. Context: why this and not a broker

This note replaces an earlier idea, the *Verifiable Trust Broker* (VTB): an
attested service that would hold one registered OAuth app per provider,
exchange codes and refresh tokens in an enclave, and seal the tokens to each
VTA. A review of that proposal against this repository found:

1. **The sign-in return wasn't bound to the user's browser.** Routing a code to
   a VTA by `state` alone lets an attacker start a sign-in from their own VTA,
   send the victim the link, and receive the victim's tokens.
2. **Google refresh isn't "sign-in only".** A confidential client needs its
   secret for every refresh. Every tenant's refresh token would pass through
   the broker hourly, forever: a permanent liveness dependency and a harvest
   point.
3. **Microsoft gains nothing.** A client assertion isn't bound to a code or a
   user, so handing one to any VTA effectively publishes the app credential.
   The public client already works (device code or loopback).
4. **The problem is smaller than stated.** OpenVTC's built-in installed-app
   clients (#2967, plugin #471) already cover:
   - Google from `pnm`
   - Google from the extension, by loopback capture
   - Microsoft everywhere
   - CalDAV, with an app password

   The remaining sign-in risk is Google's review objecting to a Desktop client
   inside an extension.
5. **"Forgets tokens" conflicts with R1.1.** A send returning `Ok` isn't
   delivery. Anything one-shot must stay in an outbox until it is acknowledged.
6. **Data-path adapters** (mail, chat, payments) would put the service on the
   data path, so each would need its own threat model.
7. **KMS-gating the client secret proves little.** The operator owns the
   provider project and can always mint a new secret. What would actually
   protect users is the attested *sealing* key.
8. **Provider policy is unaddressed.** The app owner is accountable to the
   provider for downstream data handling.

The one capability installed-app sign-in genuinely cannot provide is **a public
address for inbound pings**. That needs no token custody, so it is built first
and alone. A sign-in broker stays a possible later fallback, only if Google
rejects the extension's Desktop client. If it is ever built, it must meet the
review's requirements: a browser-bound handoff to the local client, an outbox
until acknowledged, the refresh dependency disclosed, and no Microsoft. That
fallback is out of scope here.

## 2. Parties and trust

| Party | Holds | Learns | Can do if hostile |
|---|---|---|---|
| Provider (Google, Microsoft) | The user's data; the grant | Everything, as today | Unchanged by this design |
| Relay | Channel → VTA DID map; pending pings | That a channel changed, and when; the provider's resource identifiers (§6) | Drop, delay, replay or forge pings. Each costs freshness or one extra read; the poll backstop bounds the delay. |
| VTA | The grant, the channel token, the data it reads | Everything, as today | — |
| Anyone on the internet | — | The relay's address | Post to it. Unknown channels and wrong tokens are dropped (§4.3). |

The relay sees **metadata only**, and §6 lists exactly what. The relay makes
**no outbound HTTP calls**: its only outbound traffic is Trust Tasks to VTAs
over TSP or DIDComm. That closes off SSRF, and keeps the relay from carrying
any data outward.

## 3. Lifecycle

```text
VTA                          Relay                        Provider
 │ relay/channels/open ─────▶ │  (TSP)                       │
 │ ◀── channelId, address,    │                              │
 │     expires                │                              │
 │ watch / subscribe (address, token, channelId) ──────────▶ │   (the VTA's own HTTPS call)
 │                            │ ◀── validation (Microsoft) ──│
 │                            │ ── echo ───────────────────▶ │
 │                            │ ◀── ping (IDs, token) ───────│
 │                            │ ── 2xx once queued ────────▶ │
 │ ◀── relay/notifications/   │                              │
 │     deliver (TSP)          │                              │
 │ ── ack ──────────────────▶ │  (outbox entry released)     │
 │ check token; read changes ──────────────────────────────▶ │   (the VTA's own HTTPS call)
 │ renew before expiry; poll hourly regardless               │
```

### 3.1 Opening a channel

`relay/channels/open` (sent by the VTA, over TSP; DIDComm as fallback):

- **Request:**
  - `provider`: `google` or `microsoft`, an append-only enum
  - `tokenDigest`: SHA-256 of the channel token the VTA chose
  - `requestedLifetime`
- **Response:**
  - `channelId`: chosen by the relay, at least 128 random bits
  - `address`: `https://<relay>/v1/hooks/<channelId>`
  - `expires`: no later than the requested lifetime and the relay's own limit

The channel is bound to the **sending DID**: the only DID TSP or DIDComm
authenticated for that request. A channel delivers only to that DID. One DID
can't open a channel that delivers to another.

`relay/channels/renew` extends `expires`. `relay/channels/close` ends the
channel. The relay also ends a channel at expiry. After that the channel ID is
dead: later pings for it are dropped and never reach a newer channel.

### 3.2 Subscribing at the provider

The VTA subscribes using its own grant, exactly as a SaaS app would, giving the
relay's `address`:

- **Google**: `events.watch` on each calendar whose busy time is read
  (VTI-CAL-110), with `id = channelId`, `address` and
  `token = <channel token>`. Google posts a `sync` message first. Each later
  ping carries these headers:
  - `X-Goog-Channel-ID`
  - `X-Goog-Channel-Token`
  - `X-Goog-Resource-ID`
  - `X-Goog-Resource-State`
  - `X-Goog-Message-Number`
- **Microsoft**: a Graph subscription on the calendar's events, with
  `notificationUrl = address`, `clientState = <channel token>` and
  `lifecycleNotificationUrl = address`. It uses **basic notifications only**
  (`includeResourceData` off), so no event content is ever posted. Graph first
  validates the URL by posting a `validationToken`. The relay echoes it, as
  plain text, for an address that belongs to an open channel.

The **channel token** is the VTA's secret per channel, at least 128 random
bits. The VTA stores it with the connector, under the same custody as the other
connector secrets (VTI-CAL-106). It is excluded from backups: after a restore,
the VTA opens new channels.

### 3.3 Receiving a ping (relay)

1. Look up the channel from the path. If it is unknown, closed or expired:
   answer `404` and record nothing.
2. Check the token header or `clientState` against `tokenDigest`. On a
   mismatch, answer `403` and record nothing. This only keeps noise away from
   VTAs; the VTA checks the token again (§3.4).
3. Take a **fixed allow-list of fields** per provider (state, message number,
   resource ID, expiry, a lifecycle event) and cap each one. Discard everything
   else, including `X-Goog-Resource-URI` and Graph's `resource` path. Discarded
   fields are never stored, forwarded or logged.
4. **Coalesce:** each channel holds at most one pending entry. A new ping
   replaces the pending one and keeps the highest message number. Storage is
   therefore bounded by the number of open channels, not by how many pings
   arrive.
5. Answer the provider `2xx` once the entry is durably queued. Graph requires
   an answer within about 3 seconds, so queuing must not wait on the VTA.

### 3.4 Delivery to the VTA

`relay/notifications/deliver` (sent by the relay, served by the VTA) carries:

- `channelId`
- `provider`
- the allow-listed fields
- the channel token, passed through unchanged
- `receivedAt`

The VTA:

1. Accepts the task only from the relay DID recorded on that channel. No ACL
   entry is needed; the channel record is the standing. The task is charged to
   a per-relay operation budget (VTI-TRN-029), never to the clients' budget.
2. Checks the channel token in constant time.
3. **Acknowledges** the task, then marks that connector's busy read-back as due
   and runs a settle pass. Reads are debounced: no more than one read per
   connector per 30 seconds, so a storm of pings can't push the VTA past the
   provider's rate limits.
4. Treats a lifecycle event (Graph `reauthorizationRequired`,
   `subscriptionRemoved` or `missed`; a Google `not_exists`) as "renew or
   re-subscribe now, and read once".

**Retry has one owner** (`retry-and-idempotency.md`): the relay's outbox. It
resends until acknowledged or until the entry is 24 hours old, then drops it.
The VTA's hourly poll covers anything dropped. The VTA never asks the relay to
resend.

### 3.5 What stays the same

- **The hourly poll stays** (R6.2). A channel's health is a fact the VTA
  observes ("last ping", "expires"), never a latched "push is working" flag
  that switches the poll off. Lengthening the poll interval when a channel is
  healthy can be considered after real deployment data, behind the same
  non-latching rule.
- Outbound writes (the outbox, VTI-CAL-108) are unchanged. They are already
  driven by the VTA's own state and swept every minute.
- **CalDAV** has no standard push, so CalDAV and iCal-address connectors keep
  polling.

## 4. Abuse and limits

- **Channel IDs and tokens are unguessable**, so guessing an address gets a
  `404` and guessing a token gets a `403`. Neither reaches a VTA.
- **Per-DID quotas** at the relay: open channels (for example 50), opens per
  hour, and deliveries per minute. A DID with no standing at the relay can open
  channels only within a small budget (VTI-TRN-029's rule for senders without
  standing).
- **Per-source-IP rate limits** on the public hook route, with a body cap
  (64 KiB is ample for basic notifications).
- **Replay** of an old ping is harmless: at most one extra read, which the
  debounce absorbs.
- **No fan-out:** one channel delivers to one DID. The relay never forwards to
  a DID it learned from a ping.

## 5. Identity and transport

- The relay is a **host service** in the pattern of `vti-witness`: a
  `did:webvh` minted by the operator's VTA from a built-in template (proposed:
  `notification-relay`, with `#tsp` and `#didcomm` at the mediator and no
  `VTARest`), plus one mediator session (one socket per DID). Its public hook
  route is a foreign-protocol REST exception, declared as such (see the
  workspace `CLAUDE.md`, "Exceptions to every remote operation is a Trust
  Task").
- Transport between the VTA and the relay follows the normal rule: TSP, then
  DIDComm, chosen from both DID documents. `NoMatchingProtocol` is an error,
  never a downgrade.
- **Which relays a VTA uses is the principal's choice**, per VTA. It is set
  with `vta/relays/{add,list,remove}` (or the connector settings; see §8). The
  default is **none**: an unset choice means polling only, the most restrictive
  interpretation.

## 6. What the relay learns, honestly

Even with the allow-list in §3.3, the relay operator learns:

- **which DID** has channels at which **provider**, and how many
- **when** each channel changes, which reveals activity patterns
- **the provider's identifiers**, received before they can be discarded: for
  Google, the resource URI names the calendar ID, which for a primary calendar
  is the user's **email address**; for Microsoft, the `resource` path carries
  the user's directory object ID and event IDs

Mitigations:

- **Pairwise identity:** the VTA talks to each relay as a DID used for nothing
  else, derived under the VTA's own custody rules. The relay then can't link
  its channels to the VTA's public DID or to other relays.
- **Discard on receipt:** identifiers are discarded at the edge and never
  logged (§3.3). This is a promise, not a guarantee; it is the operator's
  conduct.
- **Choice of operator:** run your own relay, use your community's, or use none.

An attested relay could make "discard on receipt" verifiable. Since the worst
case is metadata, this note does not require it.

## 7. Provider prerequisites (verify before §9)

1. **Google webhook domain.** Google has historically required a push
   notification address's domain to be verified and registered against the
   Cloud project that owns the OAuth client. If that still applies, every relay
   domain would have to be registered in OpenVTC's project. That would tie
   self-hosted and community relays to the client owner and decide whether
   "run your own relay" is real for Google. **This must be answered first.**
2. **Google channel limits:** the maximum `expiration` for `events.watch`, and
   any per-project channel quota at OpenVTC's scale.
3. **Graph:**
   - the subscription lifetime for calendar events
   - the validation and acknowledgement deadlines
   - whether calendar events need the subscription to be renewed through
     lifecycle notifications

   The note assumes basic notifications. Rich notifications are not used.
4. **Policy:** subscribing to changes needs no scope beyond those the
   connectors already hold. Confirm that neither provider treats a third-party
   notification endpoint as a change to the app's data handling that needs
   re-review.

## 8. Open questions

- **A general family, or calendar-specific?** The relay is provider-agnostic
  (a channel, a token, a ping), so `relay/*` and `vta/relays/*` are proposed as
  general families. The calendar chapter would say only "a connector MAY
  subscribe through a relay the principal chose". Other inbound-ping providers
  (repository webhooks, payment events) would each need their own allow-list
  and a note, and only for **content-free** pings: anything carrying data puts
  the relay on the data path, which is out of scope (§1, point 6).
- **Can a relay serve several VTAs behind one Google project** without domain
  verification? That depends on §7.1.
- **Should the relay pass the token through,** or should it present a MAC the
  VTA can check? Passing it through is simpler, and the relay sees the token
  regardless.
- **A VTC as a relay operator for its members:** standing could come from
  membership instead of a budget for strangers. Worth a line in the spec, not a
  dependency.

## 9. Plan

| Phase | Deliverable |
|---|---|
| P0 | Answer §7 (Google domain verification first). If it is blocking, record how, and decide whether the relay is only OpenVTC-run for Google. |
| P1 | A VTI spec chapter, *Change-notification relays* (proposed `VTI-RLY-*`): channel binding, token, allow-list, outbox until acknowledged, coalescing, quotas, metadata disclosure, no outbound HTTP. A VTI-CAL addition: a connector MAY subscribe through a relay, and the poll stays. |
| P2 | Trust Task specifications in dtgwg-trust-tasks-tf: `relay/channels/{open,renew,close}/0.1`, `relay/notifications/deliver/0.1`, `vta/relays/{add,list,remove}/0.1`. Pinned in `vti-specs-core` and `vti-specs-vta`. |
| P3 | The relay host service (`publish = false`), the `notification-relay` template, Google first. |
| P4 | VTA side: relay choice, pairwise relay identity, channel lifecycle in `calendar_connectors`, the `deliver` handler, debounce; `pnm` and the extension let the principal choose a relay. |
| P5 | Microsoft Graph subscriptions and lifecycle notifications. |
