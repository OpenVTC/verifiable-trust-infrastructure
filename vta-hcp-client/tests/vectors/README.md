# Vectors for the kit

## `connect-scan.json`

Link and number vectors for the connect scan (links specification flows
`vta-ask` and `hcp-connect`), written to be reused by the developer kit's other
bindings. Where each part comes from is in the file's `description`: the match
numbers and the `hcp-connect` links are Keyring's, the `vta-ask` cases follow the
draft registration. `src/connect_scan/tests.rs` reads it and holds this crate's
readers and writers to it, and the match number to the independent computation
the numbers came with. The signed answers are not in it: a signature needs a
key, so each binding makes its own from `hcp/grants/vta-answer/0.1`.
