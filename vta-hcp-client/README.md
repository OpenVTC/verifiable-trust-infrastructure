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
- **Persistent grants** are renewed before their token runs out.
- **Revocation notices** are verified, applied once, acknowledged every time,
  and reported to the observer.

## Origin

This crate started from two HCP clients: the one behind `vta-mcp`'s `hcp_*`
tools, and the one Brendan A. Miller and Alberto Leon wrote for the
`vta-agent-memory` Claude Code plugin
([OpenVTC/vta-agent-memory#72](https://github.com/OpenVTC/vta-agent-memory/pull/72),
kept at the tag `archive/agent-connect-with-hcp-2026-12-06` on
`bmiller59/vta-agent-memory`). Their grant, notice, `read-own` and `relinquish`
cases, which settled how a late grant answer, an expired or refused token and a
relinquishment behave, are this crate's tests under "Cases settled by the
vta-agent-memory HCP client", each naming the case it came from. Their one-scan
vector (`hcp-fetch.json`) comes in with the one-scan site support. Commits that
draw on their code credit them as co-authors.

License: Apache-2.0.
