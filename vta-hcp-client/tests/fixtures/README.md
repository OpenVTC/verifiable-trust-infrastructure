# Test vectors

## `hcp-fetch.json`

The one-scan fetch (`hcp/grants/fetch-request/0.1` and `hcp/grants/issued/0.1`,
VTI #3030), from the code a site shows to the acknowledgement of the pushed
grant, every message signed (`eddsa-jcs-2022`). A `did:key` stands in for the
VTA; the site is a `did:peer:2` whose one `tsp` service names its mediator.
Test values only: the access token is fake and no key in it is used anywhere.

It comes, byte for byte, from the HCP client that Brendan A. Miller and Alberto
Leon wrote for the `vta-agent-memory` Claude Code plugin:
`tests/fixtures/agent-connect/hcp-fetch.json` at commit `78dfc30`, written by
that plugin's `tests/hcp_await_fetch.rs` from a run against its fake VTA. The
commit is archived at the tag `archive/agent-connect-with-hcp-2026-12-06` on
`bmiller59/vta-agent-memory`. Keyring copies the same file.

It was written again on 2026-12-19 by the same generator with one change: the
request id (`REQUEST_ID`) is now `u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3cE`,
43 characters for 32 bytes. It is also the code's `_id`, and the id it had
before, `...cD3e`, was 42 characters, which leaves 4 unused bits in the last
character and `e` sets one. VTI-LNK-033 requires the unused bits to be zero. The
generator makes its keys on each run, so every DID, message id and proof in the
file changed with it.

That change to the generator is not yet in a published commit of the plugin:
the archived commit above still writes the old id, so running it again would
undo this fix. Until a commit with the new id is published and named here, this
file is the source. Copies, Keyring's included, are taken from it, not from the
plugin.

`src/one_scan/tests.rs` reads it (`the_fixture_is_read_and_checked_as_it_says`):
the code's link is rebuilt and parsed, every proof is verified as its issuer,
the fetch is read as this crate reads one, and the threads and grant ids that
tie the messages together are checked.

Do not edit it here. If the format changes, take the new file from its source
and say where it came from in this README.
