# vta-hcp-client

The Human Context Protocol **Context Client** for a Verifiable Trust Agent
(VTA): ask a person's VTA for access to part of their context, then read and
write under the grant — without the access token ever reaching a return value,
a log or a model's context (HCP 10.5).

```rust,ignore
use std::sync::Arc;
use vta_hcp_client::{ClientSecrets, GrantStatus, HcpClient, HcpConfig, HcpEvent, QueryArgs};
use vta_sdk::session::SessionStore;

// The client's own identity, minted on first use and kept under `hcp:<vta_did>`.
let store = SessionStore::new("my-app", sessions_dir);
let (identity, _minted) = ClientSecrets::load_or_create(&store, vta_did)?;

let client = HcpClient::new(
    HcpConfig::new(identity, vta_did)
        .with_observer(Arc::new(|event: &HcpEvent| tracing::info!(?event, "hcp"))),
)?;

let status = client.request_access(serde_json::json!({ "access": [ /* … */ ] })).await?;
let status = client.wait_for_grant(status.handle(), std::time::Duration::from_secs(120)).await?;
if let GrantStatus::Granted(grant) = status {
    let answer = client.query(&grant.handle, QueryArgs::new("seat preference", purpose)).await?;
    // `answer.payload` is scrubbed of the token.
}
client.shutdown().await;
```

- **Transport**: one `vta-sdk` mediator session, on the leg the VTA's DID
  document chooses — TSP, else DIDComm. `hcp/*` is never sent over REST.
- **Holds**: a request held while the person decides is resubmitted on its own
  thread, never before the VTA's `retryAfter` — on demand
  (`access_status`) or by following the hold (`wait_for_grant`).
- **Persistent grants** are renewed before their token runs out. A VTA that
  refuses only for now does not end the grant: the call fails with
  `HcpError::PutOff`, which says how long to wait.
- **Revocation notices** are verified, applied once, acknowledged every time,
  and reported to the observer.
- **One-scan starts** (`hcp/grants/fetch-request/0.1`, `hcp/grants/issued/0.1`):
  a site that runs as a fresh `did:peer` (`ClientSecrets::mint_site_for`)
  offers its request behind a code (`offer_by_code`); the person's VTA fetches
  it when they scan, and pushes the grant once they approve
  (`wait_for_pushed_grant`). The pushed grant is an ordinary handle. Not yet
  proven against a live VTA and mediator; see the crate docs.

```rust,ignore
let site = ClientSecrets::mint_site_for(vta_did, None).await?;
let client = HcpClient::new(HcpConfig::new(site, vta_did))?;
let offer = client.offer_by_code(request, "Example Travel", Duration::from_secs(600)).await?;
show_qr(&offer.code.link()?);
let status = client.wait_for_pushed_grant(&offer.handle, Duration::from_secs(600)).await?;
```

- **The connect scan** (`connect_scan`; links flows `vta-ask` and `hcp-connect`,
  answer task `hcp/grants/vta-answer/0.1`): a site that knows **no VTA** shows
  a code, the person's VTA answers with a signed task, and the site then sends
  `hcp/grants/request` to the VTA that answered. The first answer that proves
  itself wins and every other changes nothing; an answer with no proof or a
  proof that does not verify is ignored; a VTA DID, mediator or endpoint that
  breaks the host rules (VTI-LNK-060, `host_rules`) is never resolved or
  contacted. The match number (`match_number`) is a wallet convention the
  client never requires. The answer task is a local draft, not yet pinned;
  the mediator inbox is not proven live.

```rust,ignore
let scan = ConnectScan::new(&site_did, "Example Travel", SystemTime::now(), Duration::from_secs(600))?
    .shown_on_site();
show_qr(&scan.vta_ask_link()?);
let inbox = MediatorInbox::connect(&site_secrets, &site_mediator_did).await?;
let docs = ResolverDocuments(None);
if let Some(vta) = wait_for_answer(&scan, &inbox, &resolver, &docs, Duration::from_secs(600)).await {
    let (client, status) = scan.request_access(scan.config_for(&vta), request).await?;
    // the visitor confirms what arrives before the site uses it
}
```

- **One scan with no VTA known** (`open_scan`; R4): a site with a mediator of
  its own makes the code first (`OpenOffer::connect`), takes the first fetch
  whose sender proves itself as the VTA it names (TSP or DIDComm), and holds
  the push to that VTA. VTI-LNK-060 applies before the site contacts the VTA.
  What arrives is shown (`arrived`) and not used until the visitor confirms
  (`confirm`, then `confirmed`). A code relayed to another page stays a stated
  risk. The host passes an observer, a notice log and a grant-store builder
  (`OpenHost`); with a store the grant survives a restart: the host keeps the
  site's identity (`mint_site` holds it in memory only) and the VTA's DID
  (`bound_vta`), rebuilds an `HcpClient` over them and the store, and calls
  `restore_grants`. Not run against a live mediator or VTA.

```rust,ignore
let site = ClientSecrets::mint_site(&site_mediator_did)?;
let offer = OpenOffer::connect(site, &site_mediator_did,
    OpenRequest::new("Example Travel", request, Duration::from_secs(600)), None,
    // keep the grant across a restart: the store is built once the VTA is known
    OpenHost::new().with_grant_store(|vta| GrantStore::new(records.clone(), vta))).await?;
show_qr(&offer.code().link()?);
if let OpenStatus::Bound { status: GrantStatus::Granted(_), .. } = offer.wait(Duration::from_secs(600)).await? {
    show(offer.arrived().await);          // the visitor sees what arrived
    offer.confirm().await?;               // and confirms it
    let (client, handle) = offer.confirmed().await?;
}
```

  **Without a code**: take the VTA's address from the visitor, build an
  `HcpConfig` for it and call `request_access`. There is then no code and no
  number; the person approves from the wallet's Requests screen.

## Origin

This crate started from two HCP clients: the one behind `vta-mcp`'s `hcp_*`
tools, and the one Brendan A. Miller and Alberto Leon wrote for the
`vta-agent-memory` Claude Code plugin
([OpenVTC/vta-agent-memory#72](https://github.com/OpenVTC/vta-agent-memory/pull/72),
kept at the tag `archive/agent-connect-with-hcp-2026-12-06` on
`bmiller59/vta-agent-memory`). Their grant, notice, `read-own` and `relinquish`
cases, which settled how a late grant answer, an expired or refused token and a
relinquishment behave, are this crate's tests under "Cases settled by the
vta-agent-memory HCP client", each naming the case it came from. The one-scan
site support follows their `hcp connect --await-fetch` (its code format, its
fetch and push checks, and recording a pushed grant before acknowledging it);
their one-scan vector is vendored unchanged as `tests/fixtures/hcp-fetch.json`
(see `tests/fixtures/README.md`), and their `hcp_await_fetch.rs` cases are
ported in `src/client/tests.rs` and `src/one_scan/tests.rs`, each naming its
source. Commits that draw on their code credit them as co-authors.

License: Apache-2.0.
