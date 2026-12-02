# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.2.0...vti-specs-hcp-v0.2.1) — 2026-12-02


### Added

- **hcp**: Serve hcp/entries/get/0.3, purpose optional for the Management Client ([#2982](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2982))

Pins hcp/entries/get 0.3 (dtgwg-trust-tasks-tf #1473) beside 0.1 and 0.2,
  which the re-pin marks superseded, and serves it behind `hcp`.

  - With no accessToken (the enrolled Management Client, DID-proven, by
    entryId, through `tokenless_management`), `purpose` may be left out: it is
    recorded on the context.read event when stated and never checked; absent,
    the event carries no purpose (the suite's question 60).
  - With a token, `purpose` is still required: a token request without one is
    malformedRequest (`entry_ops::PURPOSE_WITH_TOKEN`); with one, 0.3 is 0.1.
  - `HcpProvider::get_entry_managed` and `entry_ops::get_managed` take the 0.3
    payload (purpose optional); 0.1 (by a management token) and 0.2 payloads
    read as 0.3 and are answered in their own version's shape. These methods are
    unreleased since #2969, so no `!`.
  - Wiring: TASK_HCP_ENTRIES_GET_0_3, dispatch, KNOWN_FEATURE_GATED_URIS,
    agent admission, event mapping, RETRY_SAFETY (ReadOnly), a conformance
    witness, HCP_URIS and the guard's pinned count (19).
  - Docs: hcp.md (the question-60 departure from HCP 5.2.2), hcp-plan.md,
    hcp-tasks.md, the three CLAUDE.md files.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.1.1...vti-specs-hcp-v0.2.0) — 2026-12-01


### Added

- **hcp**: Serve entries/{get,revise,withdraw} 0.2 for the Management Client ([#2977](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2977))

* feat(hcp): serve entries/{get,revise,withdraw} 0.2 for the Management Client

  Pins hcp/entries/{get,revise,withdraw}/0.2 beside 0.1 (dtgwg-trust-tasks-tf
  `accessToken` being optional: with none, the request is the Management
  Client's, proven by its request as the enrolled admin DID with the admin role,
  the same gate as the governance tasks (question 56). It must name the entry by
  `entryId` (a `ref` is permissionDenied), and reaches the Management Client's
  entry operations from #2969: any state, the whole Entry, `directives` null,
  the person's write under no grant, events with no client. A tokenless request
  from anyone else is permissionDenied. With a token, 0.2 is handled as 0.1.

  Keyring can now edit and delete entries without a management token, which no
  HCP operation issues. The `*_managed` provider methods take the 0.2 payloads
  (a 0.1 payload always fits them); they are unreleased since #2969, so this is
  not a break. The hcp.md §12 divergence about Keyring having no `entryId` path
  is removed.

- **hcp**: Serve hcp/export for the Management Client ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979))

Pulls hcp/export/0.1 (HCP 5.4.1) forward from V2 so a Management Client
  (Keyring) can find the id of every entry it reads, revises or withdraws by
  entryId. HCP keeps entries/query a Context Client operation (HCP 5.1); the
  suite's path for the Management Client to list entries is export.

  - Governance: the enrolled Management Client, DID-proven with no token or
    with a Management Client token; a Context Client's token is
    permissionDenied, and the agent is refused at the ACL (export is not on
    its zero-authority hook).
  - Content: every entry the VTA holds, in every state, with its id;
    excludeDeleted, superseded versions and the audit log only where asked,
    options always naming includeVersions and includeAudit (question 42);
    the directives; rules and delegations [] (the VTA holds neither yet).
  - Size: one document under the task's 14 MiB response bound; beyond it
    hcp/export:tooLarge, never truncated, recording nothing.
  - Audit: context.exported with the options used, recorded before the answer,
    failing closed (HCP 8.1, 8.4).
  - Repeated requests: Keyed, so a re-delivered document is answered with the
    original response and no second event.

  Breaking for vta-hcp: HcpEventKind::ContextExported changes the type of
  HcpEventKind::ALL ([Self; 10]). HcpProvider::export has a default.

- **hcp**: Serve the H1 context plane: entries get/revise/withdraw, grants read-own/relinquish, shares/report ([#2963](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2963))

The VTA now serves six more hcp/* 0.1 tasks behind the `hcp` feature, all
  sent by the agent client under its grant token over TSP or DIDComm, admitted
  like hcp/entries/query on the zero-authority hook (hcp-plan.md §3.4, H1).

  - Pins hcp/entries/{get,revise,withdraw}, hcp/grants/{read-own,relinquish}
    and hcp/shares/report 0.1 in vti-specs-hcp.
  - hcp/entries/get (HCP 5.2.2): one entry the client was disclosed under the
    same grant, by its `ref`, any version it has; `minimization.method` `none`;
    the directives as a list; `context.read` recorded first. A ref never given
    under the grant, a withdrawn entry, a version it lacks, or a purpose the
    entry's `permittedPurposes` exclude answer the one permissionDenied.
  - hcp/entries/revise (HCP 5.1, 5.2.4): needs `write` on every category of the
    entry; a compare-and-set writes `expectedVersion + 1` and keeps the
    replaced version whole (entry version history in hcp_entries,
    `version:<id>\0<n>`); a stale `expectedVersion` is hcp:versionConflict
    after the authorization checks and changes nothing; schema, subject and
    classification never change; the create write rules hold
    (person-declared only); `context.revised` carries the version and reason.
  - hcp/entries/withdraw (HCP 5.2.5, question 10): the entry becomes
    `deleted`, never hard-deleted; a repeat succeeds and is audited again; a
    withdrawn entry is never queried, got or revised again.
  - hcp/grants/read-own (HCP 5.2.6, question 18): the client's own grant and
    the directives that apply to it.
  - hcp/grants/relinquish (HCP 5.2.7): tombstones only the token's own grant
    (another grantId is permissionDenied), records one grant.revoked best
    effort, sends no notice; on UNCONDITIONED_URIS beside grants/revoke.
  - hcp/shares/report (HCP 5.2.8): `context.shared` recorded with `permitted`
    either way; a share no `onwardSharing` detail allowed (purpose, domains,
    notTo, every entry disclosed and active) is then permissionDenied.
  - Every caller holds a Context Client's token (the VTA issues no Management
    Client token yet), so `entryId` is permissionDenied (question 6).

  BREAKING CHANGE (vta-hcp): `HcpEventKind` gains `ContextRevised` and
  `ContextWithdrawn`, so `HcpEventKind::ALL` is now `[Self; 9]`, and
  `EntryRecord` gains `status` and `version_recorded_at` (serde defaults, so
  stored rows read unchanged). The new `HcpProvider` methods have defaults.

  Divergences recorded in hcp.md §12: a relinquishment from the agent, which
  has no standing, stays bounded by the budget for senders without standing
  (VTI-TRN-029), so it can be refused `unavailable` when throttled, against
  hcp/grants/relinquish's MUST NOT; the Management Client's `entryId` path
  waits on management tokens (H0). The HTTP carriage waits on A10.

- **hcp**: Serve hcp/directives/set (A7) ([#2956](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2956))

The VTA now serves hcp/directives/set/0.1 behind the `hcp` feature, pulled
  forward from V1 so Keyring can set "Answers on" against a real VTA.

  - Pins hcp/directives/set 0.1 in vti-specs-hcp.
  - vta-hcp: `directives::set` stores the directive the Management Client
    sets for the person (HCP 6.4). The provider sets `directiveId`, `setBy`
    (`context-subject`) and `createdAt`. Absent `categories` and `operators`
    stay absent. `directive.set` is recorded before the directive is stored,
    failing closed (VTI-AUD-003, HCP 8.4), with `directiveId`, `action`,
    `effect`, `categories`, `operators` and `setBy`, never the `text`
    (VTI-AUD-005); hcp/audit/read shows it.
  - Every hcp/entries/query result carries, as a list, each directive whose
    operators match the client's Client Operator (a DNS domain by host or
    subdomain, anything else exactly, as for standing rules, HCP 6.3) and
    whose categories include a disclosed entry's category, either absent
    meaning every (HCP 6.4, 5.2.1).
  - `HcpProvider::set_directive` has a default implementation, so adding it
    breaks no other implementation; `HcpStores::directives()` keeps its
    signature and `all_directives()` lists them.
  - Spine: governance like hcp/grants/revoke (the enrolled admin DID, no
    `accessToken`, HCP 6.1.9); a dispatch entry under the feature, the
    token-carrying list, the `directive.set` refusal event, a `Keyed`
    retry-safety row, a conformance witness, HCP_URIS, and the MCP guard
    census count.
  - Docs: hcp-plan.md, hcp-tasks.md (A7 done), hcp.md, the CLAUDE.md files.



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.1.0...vti-specs-hcp-v0.1.1) — 2026-12-01


### Added

- **hcp**: Pin the hcp/* 0.1 suite in vti-specs-hcp (A1) ([#2859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2859))

HCP V0 task A1 (docs/05-design-notes/hcp-tasks.md): pins the seven hcp/*
  0.1 tasks V0 speaks in vti-specs-hcp: hcp/grants/{request,revoke,revoked},
  hcp/entries/{query,create}, hcp/audit/read and hcp/disclosures/summary. The
  bundles are as published at trusttasks.org, digests in the lock, and
  trust-tasks-build 0.3.0 generates every one. vti-specs re-exports the family
  as vti_specs::hcp and merges its index; the six generated tables stay
  disjoint.

  Pinned is not served: nothing dispatches an hcp/* task until A8 wires the
  handlers behind the `hcp` feature. The one census that holds every pinned
  request URI, vti-mcp-common's verb classification, gains `revoked`
  (hcp/grants/revoked, a provider's revocation notice) as mutating, beside
  `granted` and `notice`.

  The suite is `draft`, so a version may change in place upstream:
  `trust-tasks -C vti-specs-hcp check` is what says a re-pin still matches.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-hcp-v0.1.0) — 2026-11-28


### Added

- **hcp**: Skeleton vti-specs-hcp and vta-hcp crates behind the hcp feature (X0b) ([#2852](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2852))

HCP V0 task X0b (docs/05-design-notes/hcp-tasks.md):

  - vti-specs-hcp 0.1.0: the generated hcp/* wire-type crate on the
    vti-specs-vtn pattern (trust-tasks-build 0.2.2, empty trust-tasks.toml and
    lock); the hcp/* 0.1 pins and the vti-specs re-export are A1.
  - vta-hcp 0.1.0: an empty subsystem crate with no dependencies, never on
    vta-service.
  - vta-service feature `hcp` = ["dep:vta-hcp"], off by default; cargo-machete
    ignore until A2 uses it.
  - vta-keyspaces: the hcp.md §10 names (HCP_GRANTS … HCP_NOTICES) and an HCP
    slice, declared but not yet in ALL; each joins ALL with its backup,
    DID-deletion and context-deletion decisions when first written.
  - Workspace and default members, Dockerfile.nitro COPY lines, CLAUDE.md crate
    map and table, publish counts (42 of 53), semver-report.sh exclusion of
    vta-hcp, a feature-flags.md row and a `vta-service hcp` clippy step in
    Feature combos (vta-service builds).


