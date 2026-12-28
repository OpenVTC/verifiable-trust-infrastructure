//! Census: `trust-tasks/index.json` must agree with what the router
//! actually enforces (#537 follow-up).
//!
//! The manifest describes the **retired** `openvtc/vtc` authority. Nothing
//! previously checked it against the code, so it drifted in both directions:
//! entries for tasks no route binds, and live routes the manifest never
//! published. Publication now happens upstream, against canonical
//! `spec/vtc/*` slugs — see [`every_bound_canonical_task_exists_in_the_registry`],
//! which is the assertion that matters for anything shipping today.
//!
//! Task bindings are attached as tower layers (`tt` / `ttl` in
//! `routes/mod.rs`), so a built `Router` cannot be enumerated for them.
//! This census therefore reads the wiring sites as source text. That is
//! blunt, but the wiring is confined to a small number of files and a
//! false positive here is a compile-visible string, not a silent pass.
//!
//! Both directions allow explicit, reasoned exceptions — see
//! [`UNBOUND_OK`] and [`UNPUBLISHED_OK`]. Anything not listed there is a
//! failure. Adding an entry to those tables is a deliberate act with a
//! stated reason; letting the manifest drift is not.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const PREFIX: &str = "https://trusttasks.org/openvtc/vtc/";

/// Manifest entries that legitimately bind no route.
///
/// **Empty, and that is the finished state (#710).** It once held seven
/// entries, all the same Phase-0 shared-mount workaround: two verbs sharing a
/// mount collapse onto one task, so the unselected sibling shipped on disk and
/// in the manifest while binding nothing.
///
/// None of them needed an exception in the end. Five were retired as their
/// families moved to `spec/vtc/*`, and the assertion below skips retired
/// entries. The last two — `endorsement-types/list/1.0` and
/// `members/personhood/revoke/1.0` — were still `draft` while the routes they
/// described had *already* moved: `GET /v1/endorsement-types` enforces
/// `spec/vtc/endorsement-types/register/0.1` and
/// `DELETE /v1/members/{did}/personhood` enforces
/// `spec/vtc/members/personhood/assert/0.1`. Two live drafts on a retired
/// authority describing nothing. Both are retired now, pointing at the
/// canonical `list/0.1` and `revoke/0.1` the upstream registry publishes.
///
/// Note what this does *not* fix: those two mounts still collapse a second
/// verb onto a sibling's canonical task. The fan-out is unblocked — Phase 2c
/// established that `task_routes` layers the method router and axum merges
/// same-path method routers per method, pinned by
/// `vti_common::trust_task::openapi::per_method_tasks_on_one_path_are_enforced_independently`
/// — but it is a canonical-side split, not an authority migration, so it is
/// left for its own change.
///
/// The table stays (empty) because the assertion is still load-bearing: a
/// manifest row that goes back to `draft` with no route behind it fails here.
const UNBOUND_OK: &[(&str, &str)] = &[];

/// Task URIs the code binds that the manifest does not publish.
///
/// **Empty, and that is the finished state (#709).** This table once carried
/// twenty entries — whole feature families that shipped after the manifest was
/// last reconciled and were never published. None of them were resolved by
/// authoring twenty specs into this manifest. They were resolved by the #710
/// migration: every one of those tasks now binds a canonical
/// `https://trusttasks.org/spec/vtc/<slug>` URI published by the upstream
/// registry, which [`every_bound_canonical_task_exists_in_the_registry`] verifies
/// against `trust_tasks_rs` rather than against anything local.
///
/// So the backlog did not get published here; the surface it described moved
/// off this authority entirely. What is left on `openvtc/vtc/` is the two
/// entries in [`AWAITING_CANONICAL_FOLD`], and both *are* in the manifest.
///
/// The table stays (empty) because the assertion below is still load-bearing:
/// a new `openvtc/vtc/` binding with no manifest row fails rather than
/// silently reopening the backlog. Adding a row again is a deliberate act.
const UNPUBLISHED_OK: &[(&str, &str)] = &[];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("vtc-service has a parent")
        .to_path_buf()
}

struct Task {
    status: String,
    path: String,
}

fn manifest() -> BTreeMap<String, Task> {
    let raw = std::fs::read_to_string(workspace_root().join("trust-tasks/index.json"))
        .expect("read trust-tasks/index.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse index.json");
    doc["tasks"]
        .as_array()
        .expect("tasks array")
        .iter()
        .map(|t| {
            (
                t["id"].as_str().expect("task id").to_owned(),
                Task {
                    status: t["status"].as_str().expect("task status").to_owned(),
                    path: t["path"].as_str().expect("task path").to_owned(),
                },
            )
        })
        .collect()
}

/// Every `https://trusttasks.org/openvtc/vtc/...` literal in the crates
/// that wire or dispatch tasks. Response types (`#response` suffix) are
/// not separately published, so the fragment is trimmed off.
fn bound_task_uris() -> BTreeSet<String> {
    let root = workspace_root();
    let mut found = BTreeSet::new();
    for crate_src in BINDING_SITES {
        collect_from_dir(&root.join(crate_src), &mut found);
    }
    found
}

/// Every place a Trust-Task URI is bound, dispatched, or sent as a header.
///
/// **All four, not just the router.** A router-only scan is what produced the
/// wrong residual count in #799: four tasks are `vta-sdk` DIDComm constants
/// with no REST mount, so nothing in `routes/mod.rs` mentions them. The admin
/// SPA is worse — it sends `Trust-Task` headers as TypeScript string literals
/// with no type-system backstop, so a missed one fails at runtime in the UI
/// and nothing in the Rust build notices. It is compiled into the binary by
/// `build.rs`, so it cannot lag the daemon by even one release.
const BINDING_SITES: &[&str] = &[
    "vtc-service/src",
    "vta-sdk/src",
    "cnm-cli/src",
    "vtc-service/admin-ui/src",
];

fn collect_from_dir(dir: &Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("read source dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_from_dir(&path, out);
        } else if path
            .extension()
            .is_some_and(|e| e == "rs" || e == "ts" || e == "tsx")
        {
            let text = std::fs::read_to_string(&path).expect("read source file");
            for (idx, _) in text.match_indices(PREFIX) {
                // Only string literals count. Doc comments carry `{verb}`-style
                // URI templates that are documentation, not bindings.
                if idx == 0 || !text[..idx].ends_with('"') {
                    continue;
                }
                let rest = &text[idx..];
                let Some(end) = rest.find('"') else { continue };
                let uri = &rest[..end];
                // `.../foo/1.0#response` publishes under `.../foo/1.0`.
                let uri = uri.split('#').next().expect("split yields a head");
                out.insert(uri.to_owned());
            }
        }
    }
}

fn exceptions(table: &[(&str, &str)]) -> BTreeSet<String> {
    table
        .iter()
        .map(|(slug, _)| format!("{PREFIX}{slug}"))
        .collect()
}

/// A live manifest entry with no route behind it is either drift or a
/// documented exception. Nothing in between.
#[test]
fn every_published_task_is_bound_or_excepted() {
    let bound = bound_task_uris();
    let allowed = exceptions(UNBOUND_OK);

    let orphans: Vec<_> = manifest()
        .iter()
        .filter(|(_, t)| t.status != "retired")
        .map(|(id, _)| id.clone())
        .filter(|id| !bound.contains(id) && !allowed.contains(id))
        .collect();

    assert!(
        orphans.is_empty(),
        "manifest publishes tasks no route binds:\n  {}\n\n\
         Either wire them, retire them (status + supersededBy, SPEC \u{a7}5.3), \
         or add them to UNBOUND_OK with a reason.",
        orphans.join("\n  ")
    );
}

/// A task the code enforces but the manifest never published is
/// invisible to consumers building against trusttasks.org.
#[test]
fn every_bound_task_is_published_or_excepted() {
    let published: BTreeSet<String> = manifest().into_keys().collect();
    let allowed = exceptions(UNPUBLISHED_OK);

    let missing: Vec<_> = bound_task_uris()
        .into_iter()
        .filter(|id| !published.contains(id) && !allowed.contains(id))
        .collect();

    assert!(
        missing.is_empty(),
        "routes enforce tasks the manifest does not publish:\n  {}\n\n\
         Add a manifest entry (plus spec.md + schema.json on disk), \
         or add them to UNPUBLISHED_OK with a reason.",
        missing.join("\n  ")
    );
}

/// Retirement is only meaningful if nothing still enforces the task.
/// This is the assertion that makes the #537 sign-out/whoami class of
/// drift impossible to reintroduce silently.
#[test]
fn retired_tasks_are_not_bound() {
    let bound = bound_task_uris();
    let still_wired: Vec<_> = manifest()
        .iter()
        .filter(|(id, t)| t.status == "retired" && bound.contains(*id))
        .map(|(id, _)| id.clone())
        .collect();

    assert!(
        still_wired.is_empty(),
        "retired tasks are still enforced by a route:\n  {}",
        still_wired.join("\n  ")
    );
}

/// SPEC \u{a7}5.3 vocabulary is lowercase, and `retired` is the only status
/// permitted to carry `supersededBy` (\u{a7}7.3 item 11).
#[test]
fn manifest_status_vocabulary_matches_spec() {
    let raw = std::fs::read_to_string(workspace_root().join("trust-tasks/index.json"))
        .expect("read index.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse index.json");

    for task in doc["tasks"].as_array().expect("tasks array") {
        let id = task["id"].as_str().expect("task id");
        let status = task["status"].as_str().expect("task status");
        assert!(
            matches!(status, "draft" | "candidate" | "standard" | "retired"),
            "{id}: status {status:?} is not SPEC \u{a7}5.3 vocabulary"
        );
        let superseded = task.get("supersededBy").is_some();
        assert_eq!(
            superseded,
            status == "retired",
            "{id}: supersededBy is required on retired specs and forbidden otherwise"
        );
    }
}

/// Every manifest entry must have its spec + schema on disk, or the
/// published registry links to nothing.
#[test]
fn every_manifest_entry_has_files_on_disk() {
    let root = workspace_root().join("trust-tasks");
    let missing: Vec<_> = manifest()
        .into_iter()
        .flat_map(|(id, t)| {
            ["spec.md", "schema.json"]
                .into_iter()
                .filter(|f| !root.join(&t.path).join(f).exists())
                .map(|f| format!("{id} -> {}/{f}", t.path))
                .collect::<Vec<_>>()
        })
        .collect();

    assert!(
        missing.is_empty(),
        "manifest entries missing files:\n  {}",
        missing.join("\n  ")
    );
}

// ---------------------------------------------------------------------------
// Migration guards (#710)
// ---------------------------------------------------------------------------

/// The `openvtc/vtc/*` URIs still awaiting a canonical disposition.
///
/// **Empty — the migration is done (#710).** Nothing in this workspace binds
/// the `https://trusttasks.org/openvtc/vtc/` authority any more. The list only
/// ever shrank: every entry was either folded onto a canonical spec, deleted
/// outright, or — for the last two — repointed once the canonical spec it
/// needed was authored upstream.
///
/// Worth keeping the shape of what was learned emptying it: of the ten
/// dispositions recorded here over the migration, **most of the recorded
/// blockers were wrong**, and each was wrong in a way that had kept real work
/// parked. Three assumed a `confirm/1.0` gate that could not apply, one named
/// a target task that would have reintroduced a policy bypass, one assumed an
/// endpoint had to survive when nothing called it, and one cited a duplicate
/// relationship that did not exist. Only `admin/config/{export,import}` had a
/// blocker that held up — and even there, the *fix* it proposed was wrong.
/// Verify a blocker before planning work on it.
///
/// The table stays because the assertion below is still load-bearing: a new
/// `openvtc/vtc/` URI appearing anywhere fails, which is the point — the
/// authority is retired, and nothing should be added to it.
const AWAITING_CANONICAL_FOLD: &[(&str, &str)] = &[
    // `admin/config/{export,import}/1.0` are GONE — repointed to the canonical
    // `spec/vtc/config/{export,import}/0.1` authored in trust-tasks-tf#147.
    //
    // These were the last two, and the only ones whose recorded blocker was
    // *real*: no canonical counterpart existed. `specs/config/` published
    // `show`, `patch`, `reload` and `restart` and nothing to migrate to.
    //
    // The blocker's proposed fix — promote them into the generic `config/*`
    // family with `communityProfile` pushed into `ext` — was dropped. The
    // profile and its diff are roughly half the import's payload, so the
    // "generic" task would have been a hollow shell in its only real use.
    // They are `vtc/`-slugged instead, following `vtc/backup/{export,import}`.
    //
    // The repoint was not a rename: `confirm` moved from a query string into
    // the payload (a Trust Task is one interface over REST, DIDComm and TSP,
    // and only REST has a query string), the `*Applied` lists folded into the
    // change arrays behind a `status` discriminant, and `pendingRestart` is
    // now reported on the preview as well as the apply.
    //
    // The three `admin/passkeys/*` entries are GONE, folded onto the
    // canonical `auth/passkey/{list,enroll/*,revoke/*}` tasks authored in
    // trust-tasks-tf#145.
    //
    // Their recorded blocker was wrong, which is why they sat here so long.
    // The note said each needed a `confirm/1.0` gate; `confirm/request` is an
    // ASYNCHRONOUS delegation whose response returns out of band on the
    // approver's own transport. This surface never needed that — it verifies
    // the user in-band, in the same request, via WebAuthn. The canonical specs
    // were written from this implementation rather than the other way round,
    // so the fold changed URIs and nothing else.
    // `auth/admin-login/1.0` is GONE — the route was deleted, not repointed.
    //
    // Its recorded blocker ("the cookie side-effect moves to a binding/ext")
    // assumed the endpoint had to survive. It did not: it ran the same
    // `authenticate_and_mint` as `POST /v1/auth/` and only appended the
    // `Set-Cookie` pair, which `spec/vtc/auth/admin-session/0.2` already mints
    // from an access token the caller holds. Login is
    // `spec/auth/authenticate/0.3` then `spec/vtc/auth/admin-session/0.2` —
    // the path the admin SPA already used. Nothing called `admin-login`.
    //
    // `config/legacy/manage/1.0` is GONE — `GET, PATCH /v1/config` deleted.
    //
    // Its recorded blocker ("strict duplicate of admin/config/manage") was
    // wrong twice: that task was itself retired, and the two surfaces shared
    // no field. The real disposition came from a field-by-field audit —
    // `vtc_did` / `vtc_name` / `vtc_description` are owned by
    // `spec/vtc/community/profile/{show,update}/0.1` (show is any-session,
    // matching the legacy GET), `public_url` by `spec/config/{show,patch}/0.1`
    // over the same db-overlay the legacy PATCH wrote. Identity immutability
    // survives structurally, pinned by `tests/config_identity.rs`.
    // `members/promote-to-admin/1.0` is GONE — folded onto the canonical
    // `spec/vtc/members/update/0.1` (`PATCH /v1/members/{did}` with
    // `role: admin`), gated on a live step-up elevation.
    //
    // Its recorded blocker named `acl/change-role` as the target, which does
    // not hold: that task is bound to `PATCH /v1/acl/{did}`, a bare ACL write
    // that never runs `role_change.rego` and serves non-member ACL rows.
    // Routing admin promotion through it would have reintroduced the P0.14
    // policy bypass. `members/update` already ran the role-change ceremony.
    // The three raw-byte website entries are GONE — de-listed, not folded.
    // `deploy`, `files/show` and `files/write` moved file bytes, and a Trust
    // Task payload is a JSON document, so no canonical spec could ever
    // supersede them. Their routes lost the header gate (never the auth gate)
    // and their specs left the tree. `files/delete` carries a path rather than
    // a payload, so it took the canonical task it should always have had.
];

/// No `openvtc/vtc/` URI may appear outside the shrinking fold list.
///
/// The authority is retired. This is what stops the migration regressing one
/// literal at a time — a new binding on the old authority fails here rather
/// than being discovered by a downstream consumer.
#[test]
fn no_new_bindings_on_the_retired_authority() {
    let bound = bound_task_uris();
    let allowed = exceptions(AWAITING_CANONICAL_FOLD);
    let unexpected: BTreeSet<_> = bound.difference(&allowed).cloned().collect();
    assert!(
        unexpected.is_empty(),
        "these bind the retired `openvtc/vtc/` authority and are not in \
         AWAITING_CANONICAL_FOLD:\n  {}\n\nRepoint them to \
         https://trusttasks.org/spec/vtc/<slug>/<ver>, or — if the task is \
         genuinely awaiting a canonical fold — add it to the list with a reason.",
        unexpected.iter().cloned().collect::<Vec<_>>().join("\n  ")
    );
}

/// Families binding the canonical authority that the registry does not publish,
/// with the **exact** number of unpublished URIs each currently has.
///
/// Binding `https://trusttasks.org/spec/<slug>` asserts the registry serves
/// that slug. An entry here is an admission that it does not — kept visible and
/// counted rather than silently tolerated.
///
/// **The count is asserted, which is what makes a family-level exception safe.**
/// Listing 68 URIs individually would be unreadable; excluding a whole family
/// without a count would let the next unpublished task in it pass unnoticed,
/// which is the failure mode this assertion exists to prevent. Pinning the
/// number means the debt can only shrink: publish some upstream and the count
/// drops (update it here); add a new unpublished one and the count rises and
/// this test fails.
///
/// Widening the assertion below from `spec/vtc/` to the whole `spec/` authority
/// (#821) is what produced this list. **None of it was previously checked by
/// anything.**
const UNPUBLISHED_CANONICAL_OK: &[(&str, usize, &str)] = &[
    // `vtc/relationships/persona/0.1` (the VPC annotation, #1067) was bound
    // here ahead of its spec, the only `spec/vtc/` entry this list ever had,
    // and went back to zero when its REST route was removed unspecified and
    // uncalled (#2023) — parked until trustoverip/dtgwg-cred-spec#9 settles.
    // `auth/passkey/admin-list/0.1` was bound here ahead of its release and
    // went back to zero once trust-tasks-rs indexed and generated it
    // (`auth::passkey::admin_list::v0_1` replaced the hand-written stand-in).
    // `git-ns/bridge/job/0.4` and `git-ns/namespace/reseat/0.3` were sent
    // and served ahead of their release here, and went back to zero with
    // trust-tasks-rs 0.23, which generates both.
    //
    // Direct admission's `vtc/members/admit/0.1` and
    // `vtc/members/make-membership/0.1` were bound here ahead of their
    // specifications, on local wire types, and went back to zero with
    // trust-tasks-rs 0.31.9 (trust-tasks-tf #784), which generates both.
    //
    // Hidden vetting's four tasks (`zkp-pcs`) were bound ahead of the 0.22 line reaching this
    // graph, and went back to zero with it: trust-tasks-rs 0.22.2 serves all four.
    //
    // Peer identity vetting (`vetting/*`, `vtc/vetting/*`) and join manifest
    // 0.2 were bound ahead of their specs here, and went back to zero with
    // trust-tasks-rs 0.20.4, which serves all nine and generates their wire
    // types.
    //
    // Not a dispatchable task: the framework's error envelope is a *response*
    // type, deliberately absent from the task index, so `schema_for` will never
    // resolve it. This entry is permanent — the others are debt.
    (
        "https://trusttasks.org/spec/trust-task-error/",
        1,
        "framework error envelope — a response type, not a task; absent from the task index by design",
    ),
    // The vault archival lifecycle (PR #540): archive, unarchive, restore,
    // purge. Authored as local "openvtc 0.1 extensions" and never taken
    // upstream, so each claims a `trusttasks.org/spec/vault/` ID the registry
    // does not serve.
    //
    // 12 -> 4: the credential-store half of that lifecycle is no longer debt.
    // The whole `vault/credentials/*` family — receive, query, get, and its
    // four lifecycle verbs — was specified upstream
    // (trustoverip/dtgwg-trust-tasks-tf#338) and ships in trust-tasks-rs
    // 0.17.4, so those eight URIs now resolve against the registry that serves
    // them. What is left is the four *secrets*-store verbs, which still have
    // no spec.
    (
        "https://trusttasks.org/spec/vault/",
        4,
        "vault + credential-store archival lifecycle (#540) — never authored upstream",
    ),
    // The bulk of the VTA's own Trust Task surface at 1.0 — keys, contexts,
    // backup, seeds, acl, audit, attestation, config, discovery, management,
    // provision-integration, and the webvh dids / servers / agent-name
    // families. The registry publishes 22 `vta/*` tasks (did-templates,
    // credentials, memory, passkey-vms, webvh/dids/update); the workspace binds
    // 77.
    (
        "https://trusttasks.org/spec/vta/",
        4,
        "VTA Trust Task surface at 1.0 — predates the registry and was never reconciled with it. \
         Down from 55 via #840 phase A: config/{get,update} onto config/{show,patch}, \
         provision-integration/request onto provision/integration/0.2, acl/* onto the \
         canonical acl/{grant,show,list,update,revoke} family, and audit/list-logs onto \
         audit/list/0.1. Phase A complete at 46; phase B folded \
         webvh/dids/get-log into webvh/dids/get, and webvh/servers/{add,update} \
         into webvh/servers/register. Phase D (#888) took the last eight: \
         keys/{list,create,get,rename,revoke,sign,derive-and-sign,\
         derive-and-sign-document} onto the canonical top-level keys/* family \
         authored upstream in dtgwg-trust-tasks-tf#167. \
         webvh/servers/reconcile/0.1 went 36 → 37 → 36 inside a day: added \
         with the host/VTA DID reconcile, specced upstream as \
         dtgwg-trust-tasks-tf#210, and cleared here by the move to \
         trust-tasks-rs 0.6.1. It is the first entry this list has gained and \
         lost, and the round trip is the point — the number went up when a URI \
         was bound ahead of its spec, and came back down when the registry \
         served it. That is the whole mechanism working, not an exception to it. \
         \
         36 → 14 is the largest single fall this list has taken: trust-tasks \
         #240 specified the `vta/contexts/*` and `vta/webvh/*` families — 22 \
         URIs — and taking trust-tasks-rs 0.11 made the registry serve them. \
         The same move retired those 22 from UNSPECCED_DISPATCHED_URIS into \
         real conformance witnesses, so they went from bound-but-unchecked to \
         validated against a published schema on every request. What is left \
         is mostly the seeds, backup and attestation families. \
         \
         14 → 13 is a different mechanism from every fall above it. \
         `vta/discovery/capabilities/1.0` was not folded onto a canonical \
         family and was not specified upstream — it was RETIRED (#1043), \
         audited member by member and found to hold nothing a better source \
         did not already answer. A URI leaves this list either by gaining a \
         spec or by ceasing to exist, and the two are worth telling apart: \
         the first grows the registry, the second does not. 13 -> 7 is the whole \
         `vta/backup/*` family plus `vta/management/reload-services`, specified upstream as \
         dtgwg-trust-tasks-tf#347 and served here by the move to trust-tasks-rs 0.17.7 — the \
         same mechanism as the 22 above it, and the same move retired all six from \
         UNSPECCED_DISPATCHED_URIS into real conformance witnesses. What is left is the seeds \
         and attestation families and the vault secrets lifecycle. 7 -> 6 is a third \
         mechanism, and worth telling apart from the two above it. \
         `vta/seeds/export-mnemonic/1.0` neither gained a spec at this authority nor was \
         simply deleted: the operation MOVED to `keys/export-secret/0.1` on the canonical \
         authority, specified upstream as dtgwg-trust-tasks-tf#446, and the `vta/` URI was \
         retired behind it. That is the right route for this one precisely because the note \
         below is right — a `vta/seeds/*` URI returning key material should never gain a spec \
         under that name. It exported no seed and no mnemonic; it was a per-key secret export \
         wearing the name of what it was migrated from, and moving it to the keys family is \
         what let it be specified honestly. The `vta/seeds/*` entries that remain are \
         list and rotate, and the note still holds for them. \
         6 -> 4 is the retirement of `vta/attestation/{status,report}/1.0`: the attestation \
         reads are the canonical public `vta/attestation/{status,report}/0.1` tasks \
         (dtgwg-trust-tasks-tf#654), and the unspecced 1.0 URIs are no longer bound",
    ),
];

/// Superseded or retired versions the code names — to refuse them, or to map
/// them to their successor — that VTI neither sends nor serves, so `vti-specs`
/// does not pin them. Each is still published; a stale entry (pinned again, or
/// no longer named) fails the test below.
const NAMED_NOT_PINNED: &[(&str, &str)] = &[
    (
        "https://trusttasks.org/spec/confirm/response/0.1",
        "retired for task-consent/decision/0.2; named by the proof-purpose classifier",
    ),
    (
        "https://trusttasks.org/spec/git-ns/drift/resolve/0.3",
        "superseded by 0.4; named by the git-ns tests",
    ),
    (
        "https://trusttasks.org/spec/git-ns/repo/adopt/0.1",
        "superseded by 0.3; named by the git-ns rule tests",
    ),
    (
        "https://trusttasks.org/spec/git-ns/right/grant/0.1",
        "the `framework` label a projected right carries, not a task VTI sends",
    ),
    (
        "https://trusttasks.org/spec/provision/integration/0.1",
        "historical wire form `ProvisionSpecVersion::V0_1` names; never sent",
    ),
    (
        "https://trusttasks.org/spec/provision/integration/0.2",
        "historical wire form `ProvisionSpecVersion::V0_2` names; never sent",
    ),
    (
        "https://trusttasks.org/spec/witness/session/0.1",
        "superseded by 0.2; named to refuse a 0.1 session",
    ),
    (
        "https://trusttasks.org/spec/witness/session/submit/0.1",
        "superseded by 0.2; named to refuse a 0.1 submission",
    ),
];

/// Every `trusttasks.org/spec/` URI the code binds must be one VTI pins (and
/// so one the registry publishes).
///
/// Cross-checked against the generated `vti_specs` schema index rather than a
/// hand-maintained list, so it tracks the pinned versions: a typo, a stale
/// slug, or a task repointed to a spec that was never authored all fail here
/// instead of at runtime. `schema_for` returning `None` means no `vti-specs-*`
/// lock pins that version.
///
/// **Scoped to the whole `spec/` authority, not one family (#821).** This
/// checked only the `spec/vtc/` prefix until the `credential-exchange` family
/// showed what that costs: five of its specs existed solely as files in this
/// repo while claiming a `trusttasks.org` ID no consumer could resolve, and
/// three more bound URIs had no spec anywhere at all. Every one of them passed
/// this test, because none of them started with `spec/vtc/`.
///
/// A per-family prefix is the wrong shape for the assertion — it defends the
/// family someone remembered to name, and silently exempts the next one. The
/// claim being tested is about the *authority*: if we bind a
/// `trusttasks.org/spec/` URI, we are asserting the registry serves it.
#[test]
fn every_bound_canonical_task_exists_in_the_registry() {
    const SPEC_PREFIX: &str = "https://trusttasks.org/spec/";
    let root = workspace_root();
    let mut bound = BTreeSet::new();
    for crate_src in BINDING_SITES {
        collect_prefixed(&root.join(crate_src), SPEC_PREFIX, &mut bound);
    }
    // Narrowing to the whole `spec/` authority catches strings that are not
    // task URIs at all, so filter on the shape the registry actually defines:
    // a Type URI ends in a `MAJOR.MINOR` segment (SPEC §6.1). One rule, two
    // classes excluded — family *prefixes* used to build or assert URIs
    // (`https://trusttasks.org/spec/vault/`, from `vta-sdk`'s
    // `ALLOWED_PREFIXES`), and shared schema `$id`s, which are components
    // rather than tasks and are deliberately absent from the task index
    // (`vault/_shared/0.1/vault-secret`).
    bound.retain(|uri| {
        uri.rsplit('/')
            .next()
            .is_some_and(|last| match last.split_once('.') {
                Some((major, minor)) => {
                    !major.is_empty()
                        && !minor.is_empty()
                        && major.bytes().all(|b| b.is_ascii_digit())
                        && minor.bytes().all(|b| b.is_ascii_digit())
                }
                None => false,
            })
    });
    assert!(
        !bound.is_empty(),
        "found no spec/ task bindings at all — the scan is broken, not the code"
    );

    for (uri, reason) in NAMED_NOT_PINNED {
        assert!(
            bound.contains(*uri) && vti_specs::schema_index::schema_for(uri).is_none(),
            "`{uri}` is in NAMED_NOT_PINNED ({reason}) but is pinned now or no \
             longer named — remove the stale entry"
        );
    }
    let missing: Vec<_> = bound
        .iter()
        .filter(|uri| vti_specs::schema_index::schema_for(uri).is_none())
        .filter(|uri| !NAMED_NOT_PINNED.iter().any(|(named, _)| named == uri))
        .cloned()
        .collect();

    // Excepted families: the count must match exactly, so the debt can shrink
    // but never grow unnoticed.
    for (family, expected, reason) in UNPUBLISHED_CANONICAL_OK {
        let actual = missing.iter().filter(|u| u.starts_with(family)).count();
        assert_eq!(
            actual, *expected,
            "{family} has {actual} unpublished URIs, expected {expected} ({reason}).\n\n\
             If it went DOWN, some were published upstream — lower the count here.\n\
             If it went UP, a new URI was bound on an authority the registry does \
             not serve. Author the spec upstream, or bind an authority we control; \
             raising this number is the wrong fix."
        );
    }

    let unknown: Vec<_> = missing
        .into_iter()
        .filter(|uri| {
            !UNPUBLISHED_CANONICAL_OK
                .iter()
                .any(|(family, _, _)| uri.starts_with(family))
        })
        .collect();
    assert!(
        unknown.is_empty(),
        "these trusttasks.org/spec/ URIs are bound but no `vti-specs-*` lock \
         pins them:\n  {}\n\nPin the version (CLAUDE.md, \"Pinning a task \
         version\"). If the registry has no such version, the slug is wrong or \
         the spec was never authored upstream: binding a `trusttasks.org/spec/` \
         URI asserts the registry serves it — author the spec upstream, or bind \
         an authority we control.",
        unknown.join("\n  ")
    );
}

/// As [`collect_from_dir`], for an arbitrary URI prefix.
fn collect_prefixed(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("read source dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_prefixed(&path, prefix, out);
            continue;
        }
        if !path
            .extension()
            .is_some_and(|e| e == "rs" || e == "ts" || e == "tsx")
        {
            continue;
        }
        // Skip the console's own test files, for the reason
        // [`collect_prefixed_in_file`] already records on the other side of
        // this comparison: a URI in a fixture is not wiring. A test names a
        // URI to *simulate* a server, and it may legitimately name one the
        // console only ever receives — `trust-task-error/0.5` is the framework
        // error document's type, which no route binds and no client sends, so
        // reading it as a `Trust-Task` header reports a dead page that does
        // not exist. Every URI the console really puts on the wire is a
        // `trustTask:` option in non-test source, so nothing is lost.
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(".test."))
        {
            continue;
        }
        collect_prefixed_in_file(&path, prefix, out);
    }
}

/// As [`collect_prefixed`], for one named file — the router wiring is a
/// single file, and scanning the crate instead would let a URI mentioned in
/// a test fixture stand in for a route that binds a different one.
fn collect_prefixed_in_file(path: &Path, prefix: &str, out: &mut BTreeSet<String>) {
    let text = std::fs::read_to_string(path).expect("read source file");
    for (idx, _) in text.match_indices(prefix) {
        if idx == 0 || !text[..idx].ends_with('"') {
            continue;
        }
        let rest = &text[idx..];
        let Some(end) = rest.find('"') else { continue };
        let uri = rest[..end].split('#').next().expect("head").to_owned();
        out.insert(uri);
    }
}

// ─── The admin SPA against the router (#1211) ──────────────────────────────

/// The admin console is the router's only in-repo REST client, and every call
/// it makes carries a `Trust-Task` header that
/// [`vti_common::trust_task`]'s gate matches **exactly**. A URI the router
/// does not bind is a 415 before the handler runs.
///
/// Nothing checked the two against each other. The census above asks whether a
/// bound URI *exists upstream*, which `relationships/graph/0.1` did — it is a
/// real published task, just not the one the service mounts after #1112
/// retargeted the mount to `/0.2` and left the SPA's copy behind. The result
/// was a Relationships page that could only ever render "Could not load the
/// relationships graph.", shipped by a `!`-flagged commit whose whole subject
/// was conformance.
///
/// The generated wire types cannot catch this. `utoipa` does not put the
/// Trust-Task value in the OpenAPI document — the `graph` operation comes out
/// as `header?: never` — so the URI is hand-copied on both sides, in two
/// languages, and only this assertion pairs them.
///
/// There is no exception table for headers. A header the router does not
/// enforce is not a case to document; it is a dead page. Signed-document types
/// are not headers, and are checked against the dispatcher instead
/// ([`SIGNED_DOCUMENT_TYPES`]).
/// The signed-document types the admin console sends — the Repos plugin's
/// `git-ns/*` changes (`plugins/repos/actions.ts`). Checked against
/// `git_ns::tasks::served_uris` in the test below; not headers.
const SIGNED_DOCUMENT_TYPES: &[&str] = &[
    "https://trusttasks.org/spec/git-ns/namespace/bind/0.2",
    "https://trusttasks.org/spec/git-ns/namespace/unbind/0.1",
    "https://trusttasks.org/spec/git-ns/namespace/reseat/0.5",
    "https://trusttasks.org/spec/git-ns/right/grant/0.5",
    "https://trusttasks.org/spec/git-ns/right/revoke/0.5",
    "https://trusttasks.org/spec/git-ns/right/break-glass/0.3",
    "https://trusttasks.org/spec/git-ns/right/ratify/0.3",
    "https://trusttasks.org/spec/git-ns/repo/adopt/0.4",
    "https://trusttasks.org/spec/git-ns/repo/transfer/0.4",
    "https://trusttasks.org/spec/git-ns/repo/archive/0.4",
    "https://trusttasks.org/spec/git-ns/repo/create/0.5",
    "https://trusttasks.org/spec/git-ns/drift/resolve/0.5",
    "https://trusttasks.org/spec/git-ns/roles/reproject/0.2",
    // The administrator's reads, which replaced the console's bearer views.
    "https://trusttasks.org/spec/git-ns/view/0.7",
    "https://trusttasks.org/spec/git-ns/namespace/list/0.3",
    "https://trusttasks.org/spec/git-ns/repo/list/0.3",
    "https://trusttasks.org/spec/git-ns/right/list/0.4",
    "https://trusttasks.org/spec/git-ns/right/issued-by-departed/0.4",
    "https://trusttasks.org/spec/git-ns/bridge/job/list/0.5",
    "https://trusttasks.org/spec/git-ns/projection/show/0.4",
    "https://trusttasks.org/spec/git-ns/account/list/0.3",
    "https://trusttasks.org/spec/git-ns/activity/list/0.4",
    // The member portal's Repositories page, signed by its sign-in key
    // (`git-ns/view/0.7`, listed above, and this).
    "https://trusttasks.org/spec/git-ns/account/link-status/0.1",
];

/// Not a `Trust-Task` header, and not a document posted to `/trust-tasks`
/// either: the VTA-wallet SIOP envelope's own `{ type, payload }` body
/// discriminator (`routes::auth::SiopAuthEnvelope`), read by `auth::
/// authenticate` on the header-**exempt** `/wallet/auth/` alias
/// (`walletApiBase()`, `admin-ui/src/lib/wallet.ts`). The server checks this
/// value against its own constant (`AUTHENTICATE_TASK_URI`) independently of
/// the Trust-Task-header router, so it has no route to be "enforced" by; it
/// is unaffected by which REST mounts carry that header. It moved from `0.1`
/// to `0.3` with the rest of `auth/authenticate`.
const SIOP_BODY_DISCRIMINATOR_TYPES: &[&str] =
    &["https://trusttasks.org/spec/auth/authenticate/0.3"];

/// Named by the console but never sent by it: the task a step-up hand-off
/// names (`details.stepUpHandoff.show`, VTI-LNK-125 – 131). The console checks
/// a refusal's hand-off against it before showing the `step-up` link
/// (`admin-ui/src/lib/bound-step-up.ts`), and the subject's **wallet** is what
/// sends it, to the spine. So it is dispatched there, and the console only
/// compares against it.
const HANDOFF_NAMED_TYPES: &[&str] =
    &["https://trusttasks.org/spec/auth/step-up/requests/show/0.1"];

/// Document types the console builds only to embed in another document, never
/// to send on their own: the wallet-signed `auth/signing-key/authorize/0.1`
/// carried as `enroll/0.2`'s `authorization`. Neither a route nor the spine
/// may serve one — `authorize/0.1` item 1 forbids acting on it alone.
///
/// Also `trust-task-next-step/0.1`, which the console only ever *reads*: the
/// answer to an operation parked in the action list. Nothing serves it either.
const EMBEDDED_DOCUMENT_TYPES: &[&str] = &[
    "https://trusttasks.org/spec/auth/signing-key/authorize/0.1",
    "https://trusttasks.org/spec/trust-task-next-step/0.1",
    // A step-up approver's statement, carried inside approve-response 0.7,
    // redeem/finish, enroll or install claim/finish 0.3 — never acted on alone
    // (attest/0.1 consumer item 1).
    "https://trusttasks.org/spec/auth/step-up/approver/attest/0.1",
    // A record type, never sent and never dispatched: an acknowledge item's
    // `typeUri` for an operator's offline write, whose `payload` is the record
    // (VTI-VTC-023, trust-tasks-tf #719). The console only reads it, to pin
    // the summary template; a document of this type answers `unsupportedType`.
    "https://trusttasks.org/spec/vtc/operator/offline-write/0.2",
    // A streamed document the console receives on its live channel and never
    // sends: hints the VTC writes after the subscribe's `#response`
    // (`crate::admin_events`). A document of this type answers
    // `unsupportedType`.
    "https://trusttasks.org/spec/vtc/admin/events/event/0.5",
];

/// Document types the console sends that the spine dispatches only in a build
/// with a feature on, paired with whether this test binary was built with it.
const FEATURE_GATED_DOCUMENT_TYPES: &[(&str, bool)] = &[
    // Hidden vetting (`vetting-pcs`): turned on, and its labels and drip rate
    // changed, from a criterion's card (`HiddenVettingCard.tsx`).
    (
        "https://trusttasks.org/spec/vtc/vetting/hidden/publish/0.1",
        cfg!(feature = "vetting-pcs"),
    ),
    // Turned off, and the stored configuration and its counts read back.
    (
        "https://trusttasks.org/spec/vtc/vetting/hidden/withdraw/0.1",
        cfg!(feature = "vetting-pcs"),
    ),
    (
        "https://trusttasks.org/spec/vtc/vetting/hidden/show/0.1",
        cfg!(feature = "vetting-pcs"),
    ),
    // A vetter's hidden-vetting key binding reset after the key was lost
    // (`VettersPanel.tsx`, shown only once discovery lists it).
    (
        "https://trusttasks.org/spec/vtc/vetting/vetters/pcs-binding/reset/0.1",
        cfg!(feature = "vetting-pcs"),
    ),
    // Community elections (`voting`): the Elections page, shown only once
    // discovery lists `vtc/elections/list` (`lib/elections-api.ts`).
    (
        "https://trusttasks.org/spec/vtc/elections/create/0.5",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/list/0.6",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/show/0.7",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/close/0.1",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/cancel/0.1",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/certify/0.1",
        cfg!(feature = "voting"),
    ),
    (
        "https://trusttasks.org/spec/vtc/elections/ballot-boxes/list/0.1",
        cfg!(feature = "voting"),
    ),
];

/// Document types the console sends that the *spine* dispatches rather than
/// the git-ns family: the answer to an operation-bound step-up
/// (`trust_tasks::handle_step_up_approve_response`), which the console sends
/// when a break-glass is refused with `details.stepUpRequest`; and members'
/// step-up passkeys (`trust_tasks::step_up_passkey_tasks`) — an
/// administrator's invite, revocation and listing, and the browser's finish
/// of a redemption the member's `cnm` started; and the admin verbs whose REST
/// routes are gone.
const SPINE_DOCUMENT_TYPES: &[&str] = &[
    // An administrator's own passkeys (`trust_tasks::admin_passkey_tasks`),
    // signed by the console key (`admin-ui/src/lib/my-passkeys-api.ts`), and
    // the SIOPv2 sign-in's cookie bridge (`trust_tasks::admin_session_tasks`),
    // signed by the wallet or the console key (`lib/admin-session.ts`). Their
    // bearer routes went with #1641's last batch.
    "https://trusttasks.org/spec/auth/passkey/list/0.1",
    "https://trusttasks.org/spec/auth/passkey/enroll/start/0.2",
    "https://trusttasks.org/spec/auth/passkey/enroll/finish/0.2",
    // Revoking one is `auth/passkey/revoke/{start,finish}/0.2`, listed with the
    // step-up passkeys below: one Type URI for both purposes.
    "https://trusttasks.org/spec/vtc/auth/admin-session/0.2",
    // Session introspection, signed by the browser key a sign-in bound to the
    // session (`trust_tasks::whoami_tasks`, `admin-ui/src/lib/api.ts`).
    "https://trusttasks.org/spec/auth/whoami/0.1",
    // The member portal's wallet sign-in (`trust_tasks::oob_tasks`): the
    // starter's request, long-poll redeem and cancel, signed by the browser's
    // `K_b` (`admin-ui/src/members/oob.ts`). The console polls `redeem/0.7`;
    // `0.2` is still served for pages loaded before the move.
    "https://trusttasks.org/spec/auth/oob/request/0.2",
    "https://trusttasks.org/spec/auth/oob/redeem/0.7",
    "https://trusttasks.org/spec/auth/oob/cancel/0.1",
    // What this VTC serves (`trust_tasks::discovery`): the dashboard reads it
    // to say whether the build does hidden vetting.
    "https://trusttasks.org/spec/trust-task-discovery/0.3",
    // The administrator action list (`trust_tasks::action_tasks`): its reads
    // and withdrawal, signed by the console key, and an approver's decision,
    // signed by the approver's own DID through the wallet.
    // At 0.3 (`_shared/0.3`: a cooling-off in its own terms, `decidedAt`).
    "https://trusttasks.org/spec/vtc/admin/actions/list/0.3",
    "https://trusttasks.org/spec/vtc/admin/actions/show/0.3",
    "https://trusttasks.org/spec/vtc/admin/actions/cancel/0.3",
    // An operator's offline write, acknowledged (VTI-VTC-023).
    "https://trusttasks.org/spec/vtc/admin/actions/acknowledge/0.3",
    // The console's live channel (`trust_tasks::event_tasks`): its success is
    // a streamed response on this door (HTTPS binding 0.3 §2.1).
    "https://trusttasks.org/spec/vtc/admin/events/subscribe/0.6",
    // Custom administrative roles (`trust_tasks::role_tasks`): the Roles
    // page's reads, and the definitions it sends for approval.
    "https://trusttasks.org/spec/vtc/roles/list/0.1",
    "https://trusttasks.org/spec/vtc/roles/show/0.1",
    "https://trusttasks.org/spec/vtc/roles/define/0.1",
    "https://trusttasks.org/spec/vtc/roles/delete/0.1",
    "https://trusttasks.org/spec/task-consent/decision/0.2",
    // Direct admission (`trust_tasks::admission_tasks`): signed documents only,
    // with no REST door.
    "https://trusttasks.org/spec/vtc/members/admit/0.1",
    "https://trusttasks.org/spec/vtc/members/make-membership/0.1",
    // Their bearer routes stayed for `vtc-client`; the console already signed
    // them, and now nothing else binds them either.
    "https://trusttasks.org/spec/vtc/join-requests/decide/0.1",
    "https://trusttasks.org/spec/vtc/members/admin-remove/0.1",
    "https://trusttasks.org/spec/vtc/members/credentials/0.1",
    "https://trusttasks.org/spec/vtc/vetting/vetters/grant/0.1",
    // The member relationships list (a member's detail view): its bearer REST
    // route had no other caller and was retired once the console moved onto
    // the signed door.
    "https://trusttasks.org/spec/vtc/relationships/list/0.3",
    // Every answer to a bound step-up: the console's unsigned passkey answer,
    // a signed passkey answer or refusal, an approver's statement.
    "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    // Step-up approvers (`trust_tasks::step_up_approver_tasks`).
    "https://trusttasks.org/spec/auth/step-up/approver/list/0.1",
    "https://trusttasks.org/spec/auth/step-up/approver/revoke/0.1",
    "https://trusttasks.org/spec/auth/step-up/approver/invite/0.2",
    "https://trusttasks.org/spec/auth/step-up/approver/enroll/0.1",
    "https://trusttasks.org/spec/auth/step-up/approver/redeem/start/0.1",
    "https://trusttasks.org/spec/auth/step-up/approver/redeem/finish/0.1",
    "https://trusttasks.org/spec/auth/passkey/enroll/invite/0.3",
    "https://trusttasks.org/spec/auth/passkey/enroll/redeem/finish/0.1",
    "https://trusttasks.org/spec/auth/passkey/revoke/start/0.2",
    "https://trusttasks.org/spec/auth/passkey/revoke/finish/0.2",
    "https://trusttasks.org/spec/auth/passkey/admin-list/0.1",
    // Verbs with no REST route: the console signs them.
    "https://trusttasks.org/spec/acl/list/0.3",
    "https://trusttasks.org/spec/acl/show/0.2",
    "https://trusttasks.org/spec/acl/grant/0.2",
    "https://trusttasks.org/spec/acl/update/0.2",
    "https://trusttasks.org/spec/vtc/members/role/set/0.1",
    "https://trusttasks.org/spec/acl/revoke/0.2",
    "https://trusttasks.org/spec/vtc/community/profile/update/0.1",
    "https://trusttasks.org/spec/vtc/members/purge/0.1",
    "https://trusttasks.org/spec/vtc/endorsement-types/register/0.1",
    "https://trusttasks.org/spec/vtc/endorsement-types/delete/0.1",
    "https://trusttasks.org/spec/vtc/vetting/vetters/list/0.1",
    "https://trusttasks.org/spec/vtc/join-requests/manifest/0.4",
    // The administrator's operational verbs (`trust_tasks::admin_tasks`).
    "https://trusttasks.org/spec/vtc/registry/diagnostics/0.1",
    "https://trusttasks.org/spec/vtc/registry/sync-jobs/list/0.2",
    "https://trusttasks.org/spec/vtc/registry/sync-jobs/retry/0.2",
    "https://trusttasks.org/spec/vtc/registry/sync-jobs/discard/0.1",
    "https://trusttasks.org/spec/vtc/registry/records/list/0.2",
    "https://trusttasks.org/spec/audit/list/0.2",
    "https://trusttasks.org/spec/config/show/0.1",
    "https://trusttasks.org/spec/config/patch/0.1",
    "https://trusttasks.org/spec/config/reload/0.1",
    "https://trusttasks.org/spec/vtc/admin/invites/list/0.2",
    "https://trusttasks.org/spec/vtc/admin/invites/create/0.2",
    "https://trusttasks.org/spec/vtc/admin/invites/revoke/0.1",
    "https://trusttasks.org/spec/auth/sessions/list/0.1",
    "https://trusttasks.org/spec/auth/revoke-session/0.2",
    // The administrator's community verbs (`trust_tasks::community_tasks`).
    "https://trusttasks.org/spec/vtc/community/profile/show/0.1",
    "https://trusttasks.org/spec/vtc/ceremonies/list/0.1",
    "https://trusttasks.org/spec/vtc/endorsement-types/list/0.2",
    "https://trusttasks.org/spec/vtc/recognition/check/0.1",
    "https://trusttasks.org/spec/vtc/members/list/0.2",
    "https://trusttasks.org/spec/vtc/members/removed/0.1",
    "https://trusttasks.org/spec/vtc/members/show/0.1",
    "https://trusttasks.org/spec/vtc/members/solicit-vmc/0.1",
    "https://trusttasks.org/spec/vtc/join-requests/list/0.2",
    "https://trusttasks.org/spec/vtc/join-requests/show/0.1",
    "https://trusttasks.org/spec/vtc/relationships/graph/0.2",
    "https://trusttasks.org/spec/vtc/invitations/issue/0.1",
    "https://trusttasks.org/spec/vtc/invitations/list/0.1",
    "https://trusttasks.org/spec/vtc/invitations/revoke/0.1",
    "https://trusttasks.org/spec/vtc/invitations/deliver/0.1",
    // The policy log (`trust_tasks::policy_tasks`).
    "https://trusttasks.org/spec/policy/list/0.3",
    "https://trusttasks.org/spec/policy/active/0.1",
    "https://trusttasks.org/spec/policy/upsert/0.3",
    "https://trusttasks.org/spec/policy/activate/0.1",
    "https://trusttasks.org/spec/vtc/policies/test/0.1",
    // The administration surfaces that had only bearer REST
    // (`trust_tasks::surface_tasks`).
    "https://trusttasks.org/spec/vtc/community/branding/show/0.1",
    "https://trusttasks.org/spec/vtc/community/branding/update/0.1",
    // The community theme: show unsigned and issuer-less from every page
    // (`lib/community-theme.ts`), update signed from the Theme card.
    "https://trusttasks.org/spec/vtc/community/theme/show/0.1",
    "https://trusttasks.org/spec/vtc/community/theme/update/0.1",
    // The community logo: update signed from the Logo card
    // (`plugins/community/LogoCard.tsx`). The console reads it from the public
    // profile; `logo/show` is for clients that do not.
    "https://trusttasks.org/spec/vtc/community/logo/update/0.1",
    // The member directory's Directory page (`admin-ui/src/lib/directory.ts`):
    // the schema, every entry as an administrator reads it, and asserted values.
    "https://trusttasks.org/spec/vtc/directory/fields/list/0.1",
    "https://trusttasks.org/spec/vtc/directory/fields/define/0.1",
    "https://trusttasks.org/spec/vtc/directory/fields/update/0.1",
    "https://trusttasks.org/spec/vtc/directory/fields/retire/0.1",
    "https://trusttasks.org/spec/vtc/directory/card/assert/0.1",
    "https://trusttasks.org/spec/vtc/directory/entries/list/0.2",
    "https://trusttasks.org/spec/vtc/directory/entries/show/0.1",
    // Its "What applicants see" tab: the disclosure statement, read back.
    "https://trusttasks.org/spec/vtc/directory/disclosure/0.1",
    // The member portal's directory (`admin-ui/src/members/directory-api.ts`),
    // signed by the portal key the member delegated `vtc/directory` to.
    "https://trusttasks.org/spec/vtc/directory/card/show/0.1",
    "https://trusttasks.org/spec/vtc/directory/card/update/0.1",
    // A room's authors named as the directory shows them (`members/room-authors.ts`):
    // 0.2, which names their entry for the card's picture and link; 0.1 for a
    // community that predates it.
    "https://trusttasks.org/spec/vtc/directory/query/0.2",
    "https://trusttasks.org/spec/vtc/directory/query/0.1",
    // Its pictures: a member's own upload, and every picture read through the
    // projection.
    "https://trusttasks.org/spec/vtc/directory/images/upload/0.1",
    "https://trusttasks.org/spec/vtc/directory/images/get/0.1",
    // The console's member page (administrators' notes) and the directory export.
    "https://trusttasks.org/spec/vtc/groups/create/0.1",
    "https://trusttasks.org/spec/vtc/groups/delete/0.1",
    "https://trusttasks.org/spec/vtc/groups/join/0.1",
    "https://trusttasks.org/spec/vtc/groups/leave/0.1",
    "https://trusttasks.org/spec/vtc/groups/list/0.2",
    "https://trusttasks.org/spec/vtc/groups/managers/add/0.1",
    "https://trusttasks.org/spec/vtc/groups/managers/remove/0.1",
    "https://trusttasks.org/spec/vtc/groups/bindings/add/0.1",
    "https://trusttasks.org/spec/vtc/groups/bindings/remove/0.1",
    "https://trusttasks.org/spec/vtc/groups/bindings/list/0.1",
    // The console's Networks page (`admin-ui/src/lib/networks.ts`): the community's
    // memberships, and joining, leaving or rejecting a network (`trust_tasks::network_tasks`).
    "https://trusttasks.org/spec/vtc/networks/list/0.2",
    "https://trusttasks.org/spec/vtc/networks/show/0.2",
    "https://trusttasks.org/spec/vtc/networks/preview/0.1",
    "https://trusttasks.org/spec/vtc/networks/join/0.2",
    "https://trusttasks.org/spec/vtc/networks/leave/0.2",
    "https://trusttasks.org/spec/vtc/networks/repudiate/0.2",
    // The community's boards (VTI-BRD-*): the portal's board pages, signed by the portal
    // key the member delegated `vtc/boards` to, and the console's facilitator pages.
    "https://trusttasks.org/spec/vtc/boards/create/0.1",
    "https://trusttasks.org/spec/vtc/boards/update/0.1",
    "https://trusttasks.org/spec/vtc/boards/delete/0.1",
    "https://trusttasks.org/spec/vtc/boards/facilitators/add/0.1",
    "https://trusttasks.org/spec/vtc/boards/facilitators/remove/0.1",
    "https://trusttasks.org/spec/vtc/boards/facilitators/list/0.1",
    "https://trusttasks.org/spec/vtc/boards/list/0.1",
    "https://trusttasks.org/spec/vtc/boards/show/0.1",
    "https://trusttasks.org/spec/vtc/boards/ideas/propose/0.1",
    "https://trusttasks.org/spec/vtc/boards/ideas/update/0.1",
    "https://trusttasks.org/spec/vtc/boards/ideas/withdraw/0.1",
    "https://trusttasks.org/spec/vtc/boards/ideas/decide/0.1",
    "https://trusttasks.org/spec/vtc/boards/ideas/select/0.1",
    "https://trusttasks.org/spec/vtc/boards/notes/add/0.1",
    "https://trusttasks.org/spec/vtc/boards/notes/list/0.1",
    "https://trusttasks.org/spec/vtc/boards/notes/withdraw/0.1",
    "https://trusttasks.org/spec/vtc/boards/notes/hide/0.1",
    // Member badges (VTI-BDG-*): the portal's badge pages, signed by the portal key the
    // member delegated `vtc/badges` to, and the console's administrator and owner pages.
    "https://trusttasks.org/spec/vtc/badges/settings/show/0.1",
    "https://trusttasks.org/spec/vtc/badges/settings/update/0.1",
    "https://trusttasks.org/spec/vtc/badges/create/0.1",
    "https://trusttasks.org/spec/vtc/badges/update/0.1",
    "https://trusttasks.org/spec/vtc/badges/retire/0.1",
    "https://trusttasks.org/spec/vtc/badges/promote/0.1",
    "https://trusttasks.org/spec/vtc/badges/list/0.1",
    "https://trusttasks.org/spec/vtc/badges/show/0.1",
    "https://trusttasks.org/spec/vtc/badges/images/upload/0.1",
    "https://trusttasks.org/spec/vtc/badges/images/get/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/offer/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/withdraw/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/revoke/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/list/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/share/0.1",
    "https://trusttasks.org/spec/vtc/badges/awards/unshare/0.1",
    "https://trusttasks.org/spec/vtc/badges/claims/create/0.1",
    "https://trusttasks.org/spec/vtc/badges/claims/list/0.1",
    "https://trusttasks.org/spec/vtc/badges/claims/withdraw/0.1",
    "https://trusttasks.org/spec/vtc/badges/claims/redeem/0.1",
    "https://trusttasks.org/spec/vtc/badges/holders/list/0.1",
    "https://trusttasks.org/spec/vtc/badges/wall/show/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/list/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/accept/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/decline/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/hide/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/show/0.1",
    "https://trusttasks.org/spec/vtc/badges/mine/arrange/0.1",
    "https://trusttasks.org/spec/vtc/badges/kudos/give/0.1",
    "https://trusttasks.org/spec/vtc/badges/kudos/list/0.1",
    // The Events pages: the console's (plugins/events.tsx) and the portal's (members/Events.tsx).
    "https://trusttasks.org/spec/vtc/events/calendars/create/0.2",
    "https://trusttasks.org/spec/vtc/events/calendars/update/0.2",
    "https://trusttasks.org/spec/vtc/events/calendars/list/0.2",
    "https://trusttasks.org/spec/vtc/events/create/0.4",
    "https://trusttasks.org/spec/vtc/events/update/0.4",
    "https://trusttasks.org/spec/vtc/events/publish/0.4",
    "https://trusttasks.org/spec/vtc/events/cancel/0.4",
    "https://trusttasks.org/spec/vtc/events/delete/0.1",
    "https://trusttasks.org/spec/vtc/events/show/0.5",
    "https://trusttasks.org/spec/vtc/events/list/0.5",
    "https://trusttasks.org/spec/vtc/events/mine/list/0.3",
    "https://trusttasks.org/spec/vtc/events/access/show/0.2",
    "https://trusttasks.org/spec/vtc/events/registrations/register/0.3",
    "https://trusttasks.org/spec/vtc/events/registrations/withdraw/0.3",
    "https://trusttasks.org/spec/vtc/events/registrations/list/0.4",
    "https://trusttasks.org/spec/vtc/events/registrations/decide/0.3",
    "https://trusttasks.org/spec/vtc/events/registrations/remove/0.3",
    "https://trusttasks.org/spec/vtc/events/occurrences/update/0.1",
    "https://trusttasks.org/spec/vtc/events/series/split/0.1",
    "https://trusttasks.org/spec/vtc/events/hosts/appoint/0.1",
    "https://trusttasks.org/spec/vtc/events/hosts/remove/0.1",
    "https://trusttasks.org/spec/vtc/events/hosts/list/0.1",
    "https://trusttasks.org/spec/vtc/events/report/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/send/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/list/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/respond/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/revoke/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/links/create/0.2",
    "https://trusttasks.org/spec/vtc/events/invitations/links/revoke/0.1",
    "https://trusttasks.org/spec/vtc/events/invitations/links/redeem/0.1",
    "https://trusttasks.org/spec/vtc/events/optouts/set/0.1",
    "https://trusttasks.org/spec/vtc/events/optouts/list/0.1",
    "https://trusttasks.org/spec/vtc/events/announcements/send/0.1",
    "https://trusttasks.org/spec/vtc/events/announcements/list/0.1",
    // The door, tickets and attendance (VTI-EVT-160 – 185): the console's Door tab and the
    // portal's check-in, ticket and attendance.
    "https://trusttasks.org/spec/vtc/events/checkin/challenge/0.2",
    "https://trusttasks.org/spec/vtc/events/checkin/record/0.2",
    "https://trusttasks.org/spec/vtc/events/checkin/list/0.2",
    "https://trusttasks.org/spec/vtc/events/tickets/show/0.1",
    "https://trusttasks.org/spec/vtc/events/attendance/show/0.1",
    // Meetings, attachments, scheduling polls, public pages and booking pages: the console's
    // (plugins/eventMore.tsx) and the portal's (members/EventsMore.tsx).
    "https://trusttasks.org/spec/vtc/booking/bookings/book/0.1",
    "https://trusttasks.org/spec/vtc/booking/bookings/cancel/0.1",
    "https://trusttasks.org/spec/vtc/booking/bookings/list/0.1",
    "https://trusttasks.org/spec/vtc/booking/bookings/reschedule/0.1",
    "https://trusttasks.org/spec/vtc/booking/pages/create/0.2",
    "https://trusttasks.org/spec/vtc/booking/pages/delete/0.1",
    // Accepting and leaving a team page's hosting: the console only, signed with the member's own
    // key — the spine refuses a portal's delegated key for both (VTI-BKG-061, 066).
    "https://trusttasks.org/spec/vtc/booking/pages/hosts/accept/0.1",
    "https://trusttasks.org/spec/vtc/booking/pages/hosts/leave/0.1",
    // Bookable resources (`trust_tasks::resource_tasks`): the console's manager and event-host
    // screens and the member portal's standalone booking, as signed documents.
    "https://trusttasks.org/spec/vtc/resources/create/0.2",
    "https://trusttasks.org/spec/vtc/resources/update/0.2",
    "https://trusttasks.org/spec/vtc/resources/retire/0.1",
    "https://trusttasks.org/spec/vtc/resources/show/0.2",
    "https://trusttasks.org/spec/vtc/resources/list/0.2",
    "https://trusttasks.org/spec/vtc/resources/slots/list/0.1",
    "https://trusttasks.org/spec/vtc/resources/bookings/book/0.1",
    "https://trusttasks.org/spec/vtc/resources/bookings/decide/0.1",
    "https://trusttasks.org/spec/vtc/resources/bookings/cancel/0.1",
    "https://trusttasks.org/spec/vtc/resources/bookings/list/0.1",
    "https://trusttasks.org/spec/vtc/booking/pages/list/0.2",
    "https://trusttasks.org/spec/vtc/booking/pages/show/0.2",
    "https://trusttasks.org/spec/vtc/booking/pages/update/0.2",
    "https://trusttasks.org/spec/vtc/booking/slots/list/0.1",
    "https://trusttasks.org/spec/vtc/events/attachments/add/0.1",
    "https://trusttasks.org/spec/vtc/events/attachments/enter/0.1",
    "https://trusttasks.org/spec/vtc/events/attachments/leave/0.1",
    "https://trusttasks.org/spec/vtc/events/attachments/list/0.1",
    "https://trusttasks.org/spec/vtc/events/attachments/remove/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/actions/add/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/actions/list/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/actions/update/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/agenda/update/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/minutes/approve/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/minutes/record/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/motions/open/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/quorum/set/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/roles/appoint/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/roles/remove/0.1",
    "https://trusttasks.org/spec/vtc/events/meeting/show/0.1",
    "https://trusttasks.org/spec/vtc/events/polls/answer/0.2",
    "https://trusttasks.org/spec/vtc/events/polls/close/0.1",
    "https://trusttasks.org/spec/vtc/events/polls/create/0.1",
    "https://trusttasks.org/spec/vtc/events/polls/show/0.2",
    "https://trusttasks.org/spec/vtc/events/publication/set/0.1",
    // Feedback forms and an event's programme: the console's (plugins/eventProgramme.tsx) and the
    // portal's (members/EventsProgramme.tsx). A speaker accepts or declines from the console only,
    // signed as the identifier they were asked as — never a portal key (VTI-EVT-305).
    "https://trusttasks.org/spec/vtc/events/feedback/answer/0.1",
    "https://trusttasks.org/spec/vtc/events/feedback/close/0.1",
    "https://trusttasks.org/spec/vtc/events/feedback/create/0.1",
    "https://trusttasks.org/spec/vtc/events/feedback/results/0.1",
    "https://trusttasks.org/spec/vtc/events/feedback/show/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/create/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/list/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/remove/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/seats/release/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/seats/reserve/0.1",
    "https://trusttasks.org/spec/vtc/events/sessions/update/0.1",
    "https://trusttasks.org/spec/vtc/events/speakers/accept/0.1",
    "https://trusttasks.org/spec/vtc/events/speakers/appoint/0.1",
    "https://trusttasks.org/spec/vtc/events/speakers/decline/0.1",
    "https://trusttasks.org/spec/vtc/events/speakers/list/0.1",
    "https://trusttasks.org/spec/vtc/events/speakers/remove/0.1",
    // The Notifications page: a community's received notifications and the relay decision
    // (VTI-NTF-070 – 074).
    "https://trusttasks.org/spec/vtc/notifications/list/0.1",
    "https://trusttasks.org/spec/vtc/notifications/show/0.1",
    "https://trusttasks.org/spec/vtc/notifications/relay/0.1",
    // The hosting servers the community's VTA reports, for choosing
    // `dids.webvh_server` on the Groups page.
    "https://trusttasks.org/spec/vtc/config/did-hosting/list/0.1",
    "https://trusttasks.org/spec/vtc/groups/members/add/0.1",
    "https://trusttasks.org/spec/vtc/groups/members/list/0.2",
    "https://trusttasks.org/spec/vtc/groups/members/remove/0.1",
    "https://trusttasks.org/spec/vtc/groups/requests/decide/0.1",
    "https://trusttasks.org/spec/vtc/groups/requests/list/0.2",
    "https://trusttasks.org/spec/vtc/groups/show/0.1",
    "https://trusttasks.org/spec/vtc/groups/update/0.1",
    "https://trusttasks.org/spec/vtc/directory/notes/append/0.1",
    "https://trusttasks.org/spec/vtc/directory/notes/list/0.2",
    "https://trusttasks.org/spec/vtc/directory/notes/export/0.1",
    "https://trusttasks.org/spec/vtc/directory/export/0.2",
    "https://trusttasks.org/spec/vtc/community/join-discovery/show/0.1",
    "https://trusttasks.org/spec/vtc/community/join-discovery/update/0.1",
    "https://trusttasks.org/spec/vtc/schemas/accepts/list/0.2",
    "https://trusttasks.org/spec/vtc/schemas/accepts/register/0.2",
    "https://trusttasks.org/spec/vtc/schemas/accepts/delete/0.1",
    "https://trusttasks.org/spec/vtc/vetting/vetters/grants/list/0.1",
    "https://trusttasks.org/spec/vtc/vetting/auto-grant/show/0.1",
    "https://trusttasks.org/spec/vtc/vetting/auto-grant/update/0.1",
    "https://trusttasks.org/spec/vtc/vetting/revocations/list/0.1",
    "https://trusttasks.org/spec/vtc/join-requests/vetting/show/0.1",
    "https://trusttasks.org/spec/vtc/rooms/list/0.2",
    // A room's detail page and Room usage (`trust_tasks::room_admin_tasks`). The page's
    // migration names its target and says why it is paused.
    "https://trusttasks.org/spec/vtc/rooms/get/0.3",
    "https://trusttasks.org/spec/vtc/rooms/usage/0.1",
    "https://trusttasks.org/spec/vtc/rooms/limits/set/0.1",
    // Storage, and a room's "other storage" (`trust_tasks::storage_tasks`).
    "https://trusttasks.org/spec/vtc/storage/configs/list/0.2",
    "https://trusttasks.org/spec/vtc/storage/configs/get/0.2",
    "https://trusttasks.org/spec/vtc/storage/configs/create/0.3",
    "https://trusttasks.org/spec/vtc/storage/configs/update/0.3",
    "https://trusttasks.org/spec/vtc/storage/configs/retire/0.3",
    "https://trusttasks.org/spec/vtc/storage/configs/probe/0.1",
    "https://trusttasks.org/spec/vtc/storage/credentials/set/0.3",
    // The key the console seals a credential to, for any DID method.
    "https://trusttasks.org/spec/vtc/storage/credentials/recipient/0.4",
    "https://trusttasks.org/spec/vtc/rooms/storage/assign/0.2",
    "https://trusttasks.org/spec/vtc/rooms/storage/migrate/0.3",
    // Community rooms, the Community rooms tab (`trust_tasks::community_room_tasks`).
    // Each room with its description, tags and who last changed them; a create or update
    // also writes the label and description into the room as its profile, and states or
    // changes the room's signal delay and record members (create 0.6, update 0.5, get 0.6).
    "https://trusttasks.org/spec/vtc/rooms/community/create/0.6",
    // Each room's state in its owner's lifecycle — with the removal it is under and its
    // retirement — and archiving and removing it (`rooms::community_lifecycle`).
    "https://trusttasks.org/spec/vtc/rooms/community/get/0.7",
    "https://trusttasks.org/spec/vtc/rooms/community/list/0.5",
    "https://trusttasks.org/spec/vtc/rooms/community/update/0.5",
    "https://trusttasks.org/spec/vtc/rooms/community/members/add/0.2",
    "https://trusttasks.org/spec/vtc/rooms/community/members/list/0.2",
    "https://trusttasks.org/spec/vtc/rooms/community/members/remove/0.2",
    "https://trusttasks.org/spec/vtc/rooms/community/archive/0.1",
    "https://trusttasks.org/spec/vtc/rooms/community/unarchive/0.1",
    // Removal under the community's stated minimum (VTI-APV-025, `rooms::community_removal`).
    "https://trusttasks.org/spec/vtc/rooms/community/remove/0.2",
    "https://trusttasks.org/spec/vtc/rooms/community/removal/cancel/0.2",
    "https://trusttasks.org/spec/vtc/rooms/community/removal/settings/show/0.1",
    "https://trusttasks.org/spec/vtc/rooms/community/removal/settings/update/0.1",
    // The console's signing keys (`trust_tasks::signing_key_tasks`).
    "https://trusttasks.org/spec/auth/signing-key/enroll/0.2",
    "https://trusttasks.org/spec/auth/signing-key/list/0.1",
    "https://trusttasks.org/spec/auth/signing-key/revoke/0.1",
    // Custom-endorsement reads/revoke and the admin's vetter resend: their
    // bearer REST routes had no caller once the spine dispatched them
    // (tt-tf#689) — `member_tasks`'s endorsement handlers, and `mod.rs`'s
    // `handle_vetter_resend_v0_2`.
    "https://trusttasks.org/spec/vtc/endorsements/list/0.2",
    "https://trusttasks.org/spec/vtc/endorsements/revoke/0.1",
    "https://trusttasks.org/spec/vtc/vetting/vetters/resend/0.2",
    // The passkey install (`trust_tasks::install_tasks`): the console sends
    // these as documents pre-session (the install/setup-session token is the
    // credential, not a proof). They replaced `vtc/install/claim/{start,
    // finish}/0.2`, retired by trust-tasks-tf #976.
    "https://trusttasks.org/spec/vtc/install/claim/passkey/start/0.1",
    "https://trusttasks.org/spec/vtc/install/claim/passkey/finish/0.1",
    // The wallet founder's claim under their own DID, with an approver device
    // (`vtc-approver-step-up.md` §6b).
    "https://trusttasks.org/spec/vtc/install/claim/start/0.3",
    "https://trusttasks.org/spec/vtc/install/claim/finish/0.3",
    "https://trusttasks.org/spec/vtc/admin/bootstrap/0.1",
    // The Wallet verifier page (`trust_tasks::oid4vp_tasks`, #1988).
    "https://trusttasks.org/spec/vtc/oid4vp/identities/list/0.1",
];

#[test]
fn every_admin_ui_task_is_enforced_by_a_route() {
    const SPEC_PREFIX: &str = "https://trusttasks.org/spec/";
    let root = workspace_root();

    let mut sent = BTreeSet::new();
    collect_prefixed(
        &root.join("vtc-service/admin-ui/src"),
        SPEC_PREFIX,
        &mut sent,
    );

    // `routes/mod.rs` is the sole binding site: every `tt` / `ttl` call in the
    // crate lives there. Scanning it alone rather than `src/` keeps a task URI
    // that only appears in a test fixture from vouching for a route that
    // binds a different one.
    let mut enforced = BTreeSet::new();
    collect_prefixed_in_file(
        &root.join("vtc-service/src/routes/mod.rs"),
        SPEC_PREFIX,
        &mut enforced,
    );

    // Both scans read paths that a directory move would silently empty, and an
    // empty set on either side passes the difference below vacuously. Floors,
    // not exact counts — this is a guard against reading nothing, not a census.
    assert!(
        sent.len() >= 10,
        "found only {} Trust-Task URIs in the admin UI — the scan path is wrong",
        sent.len()
    );
    // The floor fell with this batch: pre-session auth, install claim +
    // admin bootstrap, cross-community recognition, relationships publish
    // and four website admin verbs moved their `tt`/`ttl` mounts onto the
    // signed-document spine (`trust_tasks::{auth_tasks,install_tasks,
    // recognise_tasks,website_tasks}` / `member_tasks`); `auth/challenge` and
    // `auth/authenticate/0.3` keep theirs (see `routes/mod.rs`'s comment on
    // those mounts). It fell again with #1641's last batch, which moved an
    // administrator's own passkeys and `vtc/auth/admin-session` to the
    // spine: what is left is `auth/passkey/login/{start,finish}`
    // and `auth/refresh/0.2` (`auth/whoami/0.1` went to the spine with the
    // browser key a sign-in binds).
    assert!(
        enforced.len() >= 3,
        "found only {} Trust-Task URIs in routes/mod.rs — the scan path is wrong",
        enforced.len()
    );

    // Document types the console signs and posts to `/v1/trust-tasks`, where
    // the dispatcher routes on the document's own `type` — no REST route binds
    // them, because they have no bearer door. They are not headers, so they
    // are paired with the dispatcher's registry instead of the router: each
    // must be served there, and a URI listed here stops counting as a header
    // only because it is.
    let served: BTreeSet<&str> = vtc_service::git_ns::tasks::served_uris()
        .into_iter()
        .collect();
    for uri in SIGNED_DOCUMENT_TYPES {
        assert!(
            served.contains(uri),
            "the admin console signs `{uri}` as a document type, but the git-ns dispatcher does \
             not serve it — the console would send a document nobody dispatches"
        );
        assert!(
            sent.contains(*uri),
            "`{uri}` is allowlisted as a console document type but the console no longer sends \
             it — remove it from SIGNED_DOCUMENT_TYPES"
        );
    }
    let dispatched: BTreeSet<&str> = vtc_service::test_support::served_trust_task_uris()
        .into_iter()
        .collect();
    for uri in SPINE_DOCUMENT_TYPES {
        assert!(
            dispatched.contains(uri),
            "the admin console sends `{uri}` as a document type, but the spine does not \
             dispatch it — the console would send a document nobody serves"
        );
        assert!(
            sent.contains(*uri),
            "`{uri}` is allowlisted as a console document type but the console no longer sends \
             it — remove it from SPINE_DOCUMENT_TYPES"
        );
    }
    // Document types the spine dispatches only in a build with a feature on.
    // The console sends each one only after discovery has said this build
    // serves it, so it is dispatched exactly when its feature is compiled in —
    // never missing from a build that has the feature, never present in one
    // that does not.
    for (uri, feature_on) in FEATURE_GATED_DOCUMENT_TYPES {
        assert_eq!(
            dispatched.contains(uri),
            *feature_on,
            "`{uri}` should be dispatched exactly when its feature is on (on: {feature_on})"
        );
        assert!(
            sent.contains(*uri),
            "`{uri}` is allowlisted as a feature-gated console document type but the console \
             no longer sends it — remove it from FEATURE_GATED_DOCUMENT_TYPES"
        );
    }
    for uri in EMBEDDED_DOCUMENT_TYPES {
        assert!(
            !dispatched.contains(uri) && !enforced.contains(*uri),
            "`{uri}` is only ever embedded in another document, but something serves it alone"
        );
        assert!(
            sent.contains(*uri),
            "`{uri}` is allowlisted as an embedded document type but the console no longer \
             builds it — remove it from EMBEDDED_DOCUMENT_TYPES"
        );
    }
    for uri in HANDOFF_NAMED_TYPES {
        assert!(
            dispatched.contains(uri),
            "the console names `{uri}` as the task a step-up hand-off points a wallet at, but \
             the spine does not dispatch it — the wallet would read a hand-off nobody answers"
        );
        assert!(
            sent.contains(*uri),
            "`{uri}` is allowlisted as a hand-off task the console names but it no longer \
             does — remove it from HANDOFF_NAMED_TYPES"
        );
    }
    let documents: BTreeSet<String> = SIGNED_DOCUMENT_TYPES
        .iter()
        .chain(SPINE_DOCUMENT_TYPES)
        .chain(FEATURE_GATED_DOCUMENT_TYPES.iter().map(|(uri, _)| uri))
        .chain(EMBEDDED_DOCUMENT_TYPES)
        .chain(SIOP_BODY_DISCRIMINATOR_TYPES)
        .chain(HANDOFF_NAMED_TYPES)
        .map(|u| u.to_string())
        .collect();

    let orphans: Vec<&String> = sent
        .difference(&enforced)
        .filter(|u| !documents.contains(*u))
        .collect();
    assert!(
        orphans.is_empty(),
        "the admin UI sends {} Trust-Task header(s) no route enforces — each is \
         a 415 and a dead page. Point the SPA at the URI the router binds:\n  {}",
        orphans.len(),
        orphans
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}
