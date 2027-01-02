//! The declared key layout of every VTA keyspace.
//!
//! A store keeps its values encrypted, but its keys are the index it sorts
//! and seeks by. Each table here names a keyspace's key families: a literal
//! head, then segments that are hidden (a keyed token once key hiding is on),
//! order (kept plaintext because a scan relies on their order) or a literal
//! tag (post-quantum-vta design note, §5.1.1; `vti_common::store::key_layout`).
//!
//! [`LAYOUTS`] is attached to the VTA's store
//! ([`vti_common::store::Store::with_layouts`]), so every `keyspace(name)`
//! handle carries its table. In debug builds that is a census: a key written
//! outside every declared family, or a scan prefix that ends inside a hidden
//! segment, panics with "store key census".
//!
//! # The rules the tables follow
//!
//! - Everything identifying is hidden: DIDs, context ids, key ids, session
//!   ids, room and persona ids, free text. A DID is always the last segment
//!   (`hidden_rest`) or ends at a separator a DID cannot hold (`\0`, `/` where
//!   the writer refuses it, `|`, U+001F).
//! - A segment is order only where a scan provably relies on its order: the
//!   audit chain's time, the HCP audit index, expiry-index deadlines, the
//!   outbox's terminal-entry time, the app-state change feed's version, and
//!   the persona store's creation-ordered ids and revision numbers. Each
//!   table's doc says what stays visible.
//! - Family `name`s feed every token's HMAC: renaming one re-tokenises its
//!   keys, so a name never changes once hiding ships.
//!
//! # Known exceptions and open order dependences
//!
//! - [`RELATIONSHIPS_LAYOUT`] is wholly plaintext: the keys belong to
//!   affinidi-messaging-sdk, which decodes DIDs out of them and scans by a
//!   facet byte mid-key.
//! - [`BOOTSTRAP_LAYOUT`] is declared for the census only and is never hidden
//!   (it is read before any storage key exists).
//! - Some scans page by a hidden segment's order today and must sort in memory
//!   before hiding is enabled for their keyspace: keys/list (`key:`), the
//!   vault's paged entry list (`vault:`), `vta/credentials/list` (its cursor is
//!   the storage key) and contexts/list's display order (`ctx:`).

use vti_common::store::key_layout::{Family, KeyspaceLayout, Segment};

use crate::*;

/// [`KEYS`]. Visible: the literal heads, and which `tee:` / `hardened:` / `restore:` singleton rows exist.
pub const KEYS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: KEYS,
    families: &[
        // `key:<key id>`. keys/list pages by key id in storage order: see the module docs.
        Family {
            name: "key",
            head: b"key:",
            segments: &[Segment::hidden_rest()],
        },
        // `role_binding:<key id>`: the custodian record of a key published in
        // a role of a key-role identity (CONVENTIONS §2.1 item 6), kept beside
        // its key record so a level-2 key and both its records are in the VTA's
        // own backup together (VTI-KEY-112). Scanned whole by the plan sweep.
        Family {
            name: "role_binding",
            head: b"role_binding:",
            segments: &[Segment::hidden_rest()],
        },
        // `role_revoked:<preview id>`: the keys a published revocation for
        // compromise revoked and whose holders are still to be told
        // (VTI-VTA-063), written by the activation that revokes their records
        // and removed once the holders' notice is on record. Scanned whole.
        Family {
            name: "role_revoked",
            head: b"role_revoked:",
            segments: &[Segment::hidden_rest()],
        },
        // `role_schedule:<key id>`: a key's place in a planned rotation
        // (`vta/dids/keys/rotate`, CONVENTIONS §10.2) — staged until the
        // switch, or retiring from it — beside its custodian record, so a
        // restore never brings a staged key back without what keeps it from
        // signing early. Read by the use gate, scanned whole per role.
        Family {
            name: "role_schedule",
            head: b"role_schedule:",
            segments: &[Segment::hidden_rest()],
        },
        // `retire_pending:<key id>` → the previewId of the plan whose signed
        // entry removes the key: out of force from before that entry is
        // published until the plan retires its record (R2.1, VTI-KEY-125).
        // Scanned whole when the plan is activated.
        Family {
            name: "retire_pending",
            head: b"retire_pending:",
            segments: &[Segment::hidden_rest()],
        },
        // `role_hold:<key id>`: a removed `messaging` key's decryption hold
        // (VTI-KEY-236, CONVENTIONS §8) — its `holdUntil` and the holders of
        // record it may go to, recorded by the activation that retires its
        // record, beside that record so a restore brings both back. Read by
        // exact key.
        Family {
            name: "role_hold",
            head: b"role_hold:",
            segments: &[Segment::hidden_rest()],
        },
        // `role_hold_holders:<preview id>`: a plan's holders of record and
        // validity period, snapshot before its entry is published, from which
        // its activation records the decryption holds above (VTI-KEY-236
        // item 1). Read by exact key; scanned whole by the plan sweep.
        Family {
            name: "hold_holders",
            head: b"role_hold_holders:",
            segments: &[Segment::hidden_rest()],
        },
        // `rotation_record:<did>|<rotation id>`: a planned rotation's durable
        // record (key-roles plan, step 10f), written at its activation and
        // closed by the entry that ends it — history, beside the schedules, so
        // it is in the VTA's own backup. Scanned per identity (`<did>|`, a
        // separator no DID holds).
        Family {
            name: "rotation_record",
            head: b"rotation_record:",
            segments: &[Segment::hidden(b'|'), Segment::hidden_rest()],
        },
        // `retired_path:<canonical derivation path>@<seed>:<digest>` → what a
        // record deleted with its identity or context said: the path stays
        // refused to `keys/create` (VTI-KEY-125), and the key's names and
        // contexts are read of it. One written before ends with the path.
        // Scanned whole.
        Family {
            name: "retired_path",
            head: b"retired_path:",
            segments: &[Segment::hidden_rest()],
        },
        // `retired_material:<hex of the multicodec key material>:<digest>` →
        // the same of an imported or internal key whose record
        // was deleted with its identity or context: its material stays
        // refused to `keys/import` (VTI-KEY-125). Scanned whole on an import.
        Family {
            name: "retired_material",
            head: b"retired_material:",
            segments: &[Segment::hidden_rest()],
        },
        // `ties:key:<digest>`: a key whose record a restore replaced
        // (`vta_support::ties`). Written once and never removed; scanned whole.
        Family {
            name: "ties",
            head: b"ties:",
            segments: &[Segment::hidden_rest()],
        },
        // `room_retiring:{did,key,ns,scid}:<…>` → the room: a retiring mark
        // (`rooms/owner/retire/0.1`, VTI-VTA-021). The room's keys are out of
        // force from the retirement's first write, for every use but the
        // retirement's own. Read by exact key; never removed.
        Family {
            name: "room_retiring",
            head: b"room_retiring:",
            segments: &[Segment::hidden_rest()],
        },
        // `owner_did:<did>` → handle and `owner_handle:<handle>` → DID: the
        // owner index of free-standing keys (`vta_keys::owner`, VTI-B084).
        Family {
            name: "owner_did",
            head: b"owner_did:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "owner_handle",
            head: b"owner_handle:",
            segments: &[Segment::hidden_rest()],
        },
        // Set once the boot-time owner migration has attributed every key
        // record written before owner namespaces.
        Family {
            name: "owner_migrated",
            head: b"key_owner_migrated",
            segments: &[],
        },
        Family {
            name: "seed",
            head: b"seed:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "active_seed",
            head: b"active_seed_id",
            segments: &[],
        },
        Family {
            name: "kek_salt",
            head: b"imported_kek_salt",
            segments: &[],
        },
        // `path_counter:<BIP-32 base path>`; runs to the end of the key.
        Family {
            name: "path_ctr",
            head: b"path_counter:",
            segments: &[Segment::hidden_rest()],
        },
        // `webvh:<scid>:<version id>:<hash | pre-rotation:<hash> | vm:<n>:<hash>>`;
        // scanned by `webvh:<scid>:` and `webvh:<scid>:<version id>:`.
        Family {
            name: "webvh",
            head: b"webvh:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "webvh_old",
            head: b"superseded:webvh:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "tee_did",
            head: b"tee:vta_did",
            segments: &[],
        },
        Family {
            name: "tee_log",
            head: b"tee:did_log",
            segments: &[],
        },
        Family {
            name: "tee_carve",
            head: b"tee:bootstrap-carveout-closed",
            segments: &[],
        },
        // The first-boot admin enrolment's audit event, queued until the
        // server's audit sink records it (`vta_tee::admin_bootstrap`).
        Family {
            name: "tee_boot_audit",
            head: b"tee:boot-audit-pending",
            segments: &[],
        },
        // Legacy: migrated away at boot.
        Family {
            name: "tee_admin",
            head: b"tee:admin_credential",
            segments: &[],
        },
        Family {
            name: "hard_jwt",
            head: b"hardened:jwt_key",
            segments: &[],
        },
        Family {
            name: "rst_prov",
            head: b"restore:provenance",
            segments: &[],
        },
        Family {
            name: "rst_rebase",
            head: b"restore:rebaseline",
            segments: &[],
        },
        // Legacy: refused at boot.
        Family {
            name: "bk_import",
            head: b"backup:import_in_progress",
            segments: &[],
        },
    ],
};

/// [`SESSIONS`]. Visible: the literal heads.
pub const SESSIONS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: SESSIONS,
    families: &[
        // `session:<session id or DID>`.
        Family {
            name: "session",
            head: b"session:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "refresh",
            head: b"refresh:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "refresh_cur",
            head: b"refresh-current:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "rotated",
            head: b"rotated:",
            segments: &[Segment::hidden_rest()],
        },
        // `pending-challenge:<sha256-hex(did)>:<session id>`, scanned per DID digest.
        Family {
            name: "pend_chal",
            head: b"pending-challenge:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "stepup",
            head: b"stepup:",
            segments: &[Segment::hidden_rest()],
        },
        // Set once the sessions that a passkey raised before a passkey's method
        // was asked for are ended.
        Family {
            name: "passkey_end",
            head: b"earlier_passkey_sessions_ended",
            segments: &[],
        },
        // Legacy: swept, no longer written.
        Family {
            name: "nonce",
            head: b"nonce:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`ACL`]. Visible: the literal heads.
pub const ACL_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ACL,
    families: &[
        // `uv-key-change-spent:<device DID>` — the taken-once marker of a
        // remote UV-key change decision (#3059).
        Family {
            name: "uv_change_spent",
            head: b"uv-key-change-spent:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl:<DID>`.
        Family {
            name: "acl",
            head: b"acl:",
            segments: &[Segment::hidden_rest()],
        },
        // `moved-at:<DID>` — when the entry under a DID last moved; beside the
        // entry, so that it moves and goes in the entry's own batch.
        Family {
            name: "acl_moved_at",
            head: b"moved-at:",
            segments: &[Segment::hidden_rest()],
        },
        // `moved-to:<DID>` — where the entry that was under a DID went.
        Family {
            name: "acl_moved_to",
            head: b"moved-to:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl-revoked:<DID>` — a revoked subject's revocation record
        // (VTI-ACL-083).
        Family {
            name: "acl_revoked",
            head: b"acl-revoked:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl-secrets-holder:<entryId>\0<DID>`: a holder of record of the
        // DID, by the entry that took delivery under `context-secrets-release`
        // (VTI-CTX-035, VTI-KEY-227). Beside the entries so that every entry
        // write removes an entry's rows in its own batch (VTI-CTX-032); scanned
        // by entry, and whole for the guard and the backstop.
        Family {
            name: "acl_holder",
            head: b"acl-secrets-holder:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        // `acl-holder-gen:<entryId>`: changed by every holder-of-record row a
        // delivery writes, and required as read by an entry write removing
        // the entry's rows, so the two cannot interleave (VTI-CTX-032).
        Family {
            name: "acl_holder_gen",
            head: b"acl-holder-gen:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl-csr-removal:<uuid>`: a removal of `context-secrets-release`,
        // written by the entry write that made it and deleted once the node
        // has audited it (VTI-CTX-032). Scanned whole.
        Family {
            name: "acl_csr_removal",
            head: b"acl-csr-removal:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl-departure:<uuid>`: a transfer, suspension, re-establishment or
        // withdrawal of a departed entry's dependant, written in the batch
        // that made it and deleted once the node has audited it
        // (VTI-ACL-079). Scanned whole.
        Family {
            name: "acl_departure",
            head: b"acl-departure:",
            segments: &[Segment::hidden_rest()],
        },
        // `acl-ctx-creator:<context id>`: which entry created a context under
        // `context-create` (VTI-CTX-029). Beside the entries so that a
        // departure transfers or suspends it in its own batch (VTI-ACL-075);
        // scanned whole for an entry's dependants.
        Family {
            name: "acl_ctx_creator",
            head: b"acl-ctx-creator:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "sealed",
            head: b"vta:sealed",
            segments: &[],
        },
        Family {
            name: "scid_floor",
            head: b"scid_floor:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "uv_pin",
            head: b"uv-pin:",
            segments: &[Segment::hidden_rest()],
        },
        // `uv-pin-salt:<hex SHA-256 of the salt>` — the device that enrolled a
        // PIN salt, so no other enrolment uses it (decision/0.3 consumer
        // item 7).
        Family {
            name: "uv_pin_salt",
            head: b"uv-pin-salt:",
            segments: &[Segment::hidden_rest()],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`CONTEXTS`]. Visible: the literal heads, and whether a counter is the top-level one or a parent's.
pub const CONTEXTS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: CONTEXTS,
    families: &[
        // `ctx:<context id>`. contexts/list returns storage order (display only).
        Family {
            name: "ctx",
            head: b"ctx:",
            segments: &[Segment::hidden_rest()],
        },
        // `ctx_provisioner:<context id>` → a DID: the creator record as written
        // before it named an entry. Read only by the boot migration, which
        // moves it to the ACL keyspace's `acl-ctx-creator:` and removes it.
        Family {
            name: "ctx_prov",
            head: b"ctx_provisioner:",
            segments: &[Segment::hidden_rest()],
        },
        // `ctx_counter` (top level) and `ctx_counter:<parent context id>` are one family,
        // so the integrity manifest's `ctx_counter` scan ends on its head and covers both.
        Family {
            name: "ctx_ctr",
            head: b"ctx_counter",
            segments: &[Segment::literal(b"", b':'), Segment::hidden_rest()],
        },
        // `ctx-bundle:<DID>`: a context DID's `bundleVersion` and the key state
        // it was raised for (`vta/contexts/secrets/2.0`).
        Family {
            name: "ctx_bundle",
            head: b"ctx-bundle:",
            segments: &[Segment::hidden_rest()],
        },
        // `quota:<context id>:<op class>:<UTC day>`, purged by `quota:<context id>:`.
        Family {
            name: "quota",
            head: b"quota:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
    ],
};

/// [`DID_TEMPLATES`]. Visible: the literal heads, and whether a template is global or a context's.
pub const DID_TEMPLATES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: DID_TEMPLATES,
    families: &[
        Family {
            name: "tpl_global",
            head: b"tpl:global:",
            segments: &[Segment::hidden_rest()],
        },
        // `tpl:ctx:<context id>:<name>`, scanned per context.
        Family {
            name: "tpl_ctx",
            head: b"tpl:ctx:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
    ],
};

/// [`AUDIT`]. Visible: the literal heads and every `log:` key whole. The seconds and nanoseconds are order (retention cutoff, chain order, newest-first listing); the tail is a random event id, kept plaintext because the legacy unchained rows (`log:<secs>:<id>`, still written by the CLIs' unchained sink and v1 restore) have no nanosecond segment, so the tail cannot be split.
pub const AUDIT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: AUDIT,
    families: &[
        // `log:<secs:020>:<nanos:09>:<event id>` or legacy `log:<secs:020>:<id>`.
        Family {
            name: "log",
            head: b"log:",
            segments: &[Segment::order(b':'), Segment::order_rest()],
        },
        Family {
            name: "prune_wm",
            head: b"prune:watermark",
            segments: &[],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`AUDIT_KEY`]. Visible: the literal head. The active marker `audit_key:active` is a row of the same family (its segment hidden like a key id).
pub const AUDIT_KEY_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: AUDIT_KEY,
    families: &[Family {
        name: "audit_key",
        head: b"audit_key:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`AUDIT_CHECKPOINT`]. Visible: every key whole (a timestamp and a random checkpoint id). Keys have no literal head, so the family is declared once per leading digit of the RFC 3339 timestamp.
pub const AUDIT_CHECKPOINT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: AUDIT_CHECKPOINT,
    families: &[
        // `<RFC3339 checkpoint_at>:<checkpoint id>`, one order segment: the keyspace is
        // read in key order as the chain's order.
        Family {
            name: "cp0",
            head: b"0",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp1",
            head: b"1",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp2",
            head: b"2",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp3",
            head: b"3",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp4",
            head: b"4",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp5",
            head: b"5",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp6",
            head: b"6",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp7",
            head: b"7",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp8",
            head: b"8",
            segments: &[Segment::order_rest()],
        },
        Family {
            name: "cp9",
            head: b"9",
            segments: &[Segment::order_rest()],
        },
    ],
};

/// [`IMPORTED_SECRETS`]. Visible: the literal head.
pub const IMPORTED_SECRETS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: IMPORTED_SECRETS,
    families: &[
        // `secret:<key id>`.
        Family {
            name: "secret",
            head: b"secret:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`INTERNAL_KEYS`]. Visible: the literal head.
pub const INTERNAL_KEYS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: INTERNAL_KEYS,
    families: &[Family {
        name: "internal",
        head: b"internal:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`VAULT`]. Visible: the literal heads, and which index field (`type`, `issuer`, …) an index row is under (hidden like any other segment, but one of five).
pub const VAULT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: VAULT,
    families: &[
        // `vault:<entry id>`. `list_vault_entries_page` pages by entry id in storage
        // order: see the module docs.
        Family {
            name: "vault",
            head: b"vault:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "cred",
            head: b"cred:",
            segments: &[Segment::hidden_rest()],
        },
        // `idx:<field>:<value>\0<credential id>`, scanned by `idx:<field>:<value>\0`.
        Family {
            name: "idx",
            head: b"idx:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        // `joined:<community DID>\0<applicant DID>`, only ever read whole.
        Family {
            name: "joined",
            head: b"joined:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "consent",
            head: b"consent:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "pend_present",
            head: b"pending-present:",
            segments: &[Segment::hidden_rest()],
        },
        // The thread a deferred presentation answers on, by the same id.
        Family {
            name: "pend_thread",
            head: b"pending-present-thread:",
            segments: &[Segment::hidden_rest()],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`SERVICE_STATE`]. Visible: every key but the identity of a `proof_set_peer:` row (fixed names).
pub const SERVICE_STATE_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: SERVICE_STATE,
    families: &[
        Family {
            name: "rt_rest",
            head: b"runtime-state:service:rest",
            segments: &[],
        },
        Family {
            name: "rt_didcomm",
            head: b"runtime-state:service:didcomm",
            segments: &[],
        },
        Family {
            name: "rt_tsp",
            head: b"runtime-state:service:tsp",
            segments: &[],
        },
        Family {
            name: "hosting_acct",
            head: b"hosting_account",
            segments: &[],
        },
        // `proof_set_peer:<SCID, or a DID without one>`: an identity known to
        // accept a proof set.
        Family {
            name: "proof_peer",
            head: b"proof_set_peer:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`SEALED_NONCES`]. Visible: the literal head.
pub const SEALED_NONCES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: SEALED_NONCES,
    families: &[
        Family {
            name: "nonce",
            head: b"sealed-nonce:",
            segments: &[Segment::hidden_rest()],
        },
        // `sealing-key:<SHA-256 of the key>`: the document `id` a request's
        // single-use `sealingKey` was first presented with
        // (`vta/contexts/secrets/2.0` Conformance items 1 and 9).
        Family {
            name: "sealing_key",
            head: b"sealing-key:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`BACKUP_BUNDLES`]. Visible: the literal heads.
pub const BACKUP_BUNDLES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: BACKUP_BUNDLES,
    families: &[
        Family {
            name: "bundle",
            head: b"bundle:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "chunks",
            head: b"chunks:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "chunks_done",
            head: b"chunks-done:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`WEBVH`]. Visible: the literal heads.
pub const WEBVH_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: WEBVH,
    families: &[
        Family {
            name: "server",
            head: b"server:",
            segments: &[Segment::hidden_rest()],
        },
        // `did:<DID>`: the key reads `did:did:webvh:…`.
        Family {
            name: "did",
            head: b"did:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "log",
            head: b"log:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "published",
            head: b"published:",
            segments: &[Segment::hidden_rest()],
        },
        // `imported:<DID>`: the DID's log was brought in with an import, not
        // made here. Goes with the DID's record.
        Family {
            name: "imported",
            head: b"imported:",
            segments: &[Segment::hidden_rest()],
        },
        // `witness:<name>`: a did:webvh witness service this VTA may use.
        Family {
            name: "witness",
            head: b"witness:",
            segments: &[Segment::hidden_rest()],
        },
        // `witness-proofs:<log DID>`: the witnesses' proofs for the DID's log,
        // as its did-witness.json. Goes with the DID's record.
        Family {
            name: "witness_proofs",
            head: b"witness-proofs:",
            segments: &[Segment::hidden_rest()],
        },
        // `ties:<identity>:<digest>`: what a DID stated that its log no longer says
        // (`vta_support::ties`). Written once and never removed; scanned whole.
        Family {
            name: "ties",
            head: b"ties:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "scid",
            head: b"scid:",
            segments: &[Segment::hidden_rest()],
        },
        // `own_raised:<log DID>`: this VTA's own identity was raised to key
        // roles (`vta/dids/upgrade`, VTI-KEY-147). Written before the raise
        // is published and never removed: once it exists, the VTA reads its
        // own document strictly at boot and never falls back to the level-1
        // convention (`#key-0`, `#key-1`).
        Family {
            name: "own_raised",
            head: b"own_raised:",
            segments: &[Segment::hidden_rest()],
        },
        // `secrets_exported:<DID>`: the DID's private keys were released to
        // a holder outside this VTA (`vta/contexts/secrets`, an offline
        // reprovision), first over the channel stored. Evidence for the
        // held-key guard (VTI-KEY-227, VTI-KEY-233). Never removed; an
        // operator's offline correction is kept in `holder:`.
        Family {
            name: "secrets_exported",
            head: b"secrets_exported:",
            segments: &[Segment::hidden_rest()],
        },
        // `holder:<log DID>`: the DID's holder record (VTI-KEY-227) — who owns
        // its key changes (VTI-KEY-226), which credentials took its keys, and
        // the operator's corrections. Holders under `context-secrets-release`
        // are kept beside their ACL entries (`acl-secrets-holder:`).
        Family {
            name: "holder",
            head: b"holder:",
            segments: &[Segment::hidden_rest()],
        },
        // `restored:gap`: when the backup this store was restored from was
        // made (`vta_support::restore_gap`). Backed up with the rest: a backup
        // made after a restore does not know those DIDs either.
        Family {
            name: "restored",
            head: b"restored:",
            segments: &[Segment::hidden_rest()],
        },
        // `held-changes:<log DID>`: the DID's key changes that wait for the
        // services holding its keys, open and recently ended
        // (VTI-KEY-228, VTI-KEY-229).
        Family {
            name: "held_changes",
            head: b"held-changes:",
            segments: &[Segment::hidden_rest()],
        },
        // `held-bundles:<log DID>\0<entryId>`: the last bundles of the DID's
        // keys released to that ACL entry, by digest, with the state of each
        // key: what a holder's answer is checked against. No key material.
        Family {
            name: "held_bundles",
            head: b"held-bundles:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`WEBS`]. Visible: the literal head.
pub const WEBS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: WEBS,
    families: &[
        Family {
            name: "did",
            head: b"did:",
            segments: &[Segment::hidden_rest()],
        },
        // `ties:<identity>:<digest>`: what a DID's document has stated
        // (`vta_support::ties`). Written once and never removed; scanned whole.
        Family {
            name: "ties",
            head: b"ties:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`PASSKEY_VMS`]. Visible: the literal heads (and the fixed MDS cache key).
pub const PASSKEY_VMS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: PASSKEY_VMS,
    families: &[
        Family {
            name: "ceremony",
            head: b"ceremony:",
            segments: &[Segment::hidden_rest()],
        },
        // A passkey VM's recorded FIDO attestation, keyed by VM id.
        Family {
            name: "attestation",
            head: b"attestation:",
            segments: &[Segment::hidden_rest()],
        },
        // The cached FIDO MDS3 BLOB (`vti_passkey::attestation::MDS_CACHE_KEY`).
        Family {
            name: "fido_mds",
            head: b"fido_mds:blob",
            segments: &[],
        },
    ],
};

/// [`DRAINS`]. Visible: the literal head.
pub const DRAINS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: DRAINS,
    families: &[Family {
        name: "drain",
        head: b"drain:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`SNAPSHOT`]. Visible: every key (fixed names).
pub const SNAPSHOT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: SNAPSHOT,
    families: &[
        Family {
            name: "rest",
            head: b"rest",
            segments: &[],
        },
        Family {
            name: "didcomm",
            head: b"didcomm",
            segments: &[],
        },
        Family {
            name: "webauthn",
            head: b"webauthn",
            segments: &[],
        },
        Family {
            name: "tsp",
            head: b"tsp",
            segments: &[],
        },
    ],
};

/// [`BOOTSTRAP`]. Never hidden: these rows are read before any storage key exists (the KMS ciphertexts are how the VTA gets one), the enclave's parent proxy reads `tee:did_log` by name, and a restore carries them across a storage-key change. Declared for the census only.
pub const BOOTSTRAP_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: BOOTSTRAP,
    families: &[
        Family {
            name: "data_key",
            head: b"bootstrap:data_key_ciphertext",
            segments: &[],
        },
        Family {
            name: "seed",
            head: b"bootstrap:seed_ciphertext",
            segments: &[],
        },
        Family {
            name: "jwt",
            head: b"bootstrap:jwt_ciphertext",
            segments: &[],
        },
        Family {
            name: "jwt_fp",
            head: b"bootstrap:jwt_fingerprint",
            segments: &[],
        },
        Family {
            name: "manifest",
            head: b"tee:integrity-manifest",
            segments: &[],
        },
        // The store's on-disk format (`vta_support::store_format`).
        Family {
            name: "store_format",
            head: b"store:format",
            segments: &[],
        },
        Family {
            name: "did_log",
            head: b"tee:did_log",
            segments: &[],
        },
        // vta-hcp's erased-marker carry across a restore (#3051).
        Family {
            name: "hcp_erased_carry",
            head: b"hcp:erased-marker-carry",
            segments: &[],
        },
        // Legacy: removed at boot.
        Family {
            name: "admin_cred",
            head: b"tee:admin_credential",
            segments: &[],
        },
        // Legacy: migrated at boot.
        Family {
            name: "hard_jwt",
            head: b"hardened:jwt_ciphertext",
            segments: &[],
        },
        // Legacy: removed at boot.
        Family {
            name: "hard_jwt_fp",
            head: b"hardened:jwt_fingerprint",
            segments: &[],
        },
        // `restore:stage` and `restore:stage-chunk:<restore id>:<index>` are one family
        // (one head is a prefix of the other).
        Family {
            name: "stage",
            head: b"restore:stage",
            segments: &[
                Segment::literal(b"-chunk", b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "tee_secrets",
            head: b"restore:tee-secrets",
            segments: &[],
        },
        Family {
            name: "hcp_carry",
            head: b"hcp:erased-carry",
            segments: &[],
        },
    ],
};

/// [`CONSENT`]. Visible: the literal heads. `grant:` keys are separated by U+001F; the writers refuse it inside the platform and conversation reference.
pub const CONSENT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: CONSENT,
    families: &[
        // `grant:<platform>\x1f<conversation ref>\x1f<agent DID>`.
        Family {
            name: "grant",
            head: b"grant:",
            segments: &[
                Segment::hidden(0x1f),
                Segment::hidden(0x1f),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "pending",
            head: b"consent_pending:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`CONSENT_APPROVERS`]. Visible: the literal head.
pub const CONSENT_APPROVERS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: CONSENT_APPROVERS,
    families: &[
        // `approver:<platform>\x1f<context id>`.
        Family {
            name: "approver",
            head: b"approver:",
            segments: &[Segment::hidden(0x1f), Segment::hidden_rest()],
        },
    ],
};

/// [`ISSUED_CREDENTIALS`]. Visible: the literal head.
pub const ISSUED_CREDENTIALS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ISSUED_CREDENTIALS,
    families: &[
        // `cred:<credential id>`. `vta/credentials/list` hands out the storage key as its
        // cursor: see the module docs.
        Family {
            name: "cred",
            head: b"cred:",
            segments: &[Segment::hidden_rest()],
        },
        // `attest:<record id>`: the record of one `vta/dids/attest` signing
        // (VTI-VTA-006, VTI-VTA-009), never the artefact itself.
        Family {
            name: "attest",
            head: b"attest:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`MEMORY`]. Visible: the literal heads and each change-feed version.
pub const MEMORY_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: MEMORY,
    families: &[
        // `app:<context id>:<namespace>:<key>`, scanned by `app:<context id>:` and
        // `app:<context id>:<namespace>:`.
        Family {
            name: "app",
            head: b"app:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
        // `appv:<context id>:<namespace>:<version:020>`: the change feed seeks and reads
        // in version order.
        Family {
            name: "appv",
            head: b"appv:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::order_rest(),
            ],
        },
        Family {
            name: "appc",
            head: b"appc:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "appt",
            head: b"appt:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // Legacy (memory 0.1): `mem:<context id>:<key>`, migrated at boot.
        Family {
            name: "mem",
            head: b"mem:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // HCP one-store rows (vta-hcp, #3051). `\0` separates; `<ctx>` is the
        // context-source id, `<id>` the entry id.
        // `hcpmeta:<ctx>\0<id>`, scanned by `hcpmeta:<ctx>\0` and whole.
        Family {
            name: "hcpmeta",
            head: b"hcpmeta:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        // `hcpver:<ctx>\0<id>\0<version:020>`, scanned by `hcpver:<ctx>\0<id>\0`;
        // the reader sorts, so the version is hidden.
        Family {
            name: "hcpver",
            head: b"hcpver:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        // `hcpkey:<ctx>\0<memory key>`: point reads and whole-family scans.
        Family {
            name: "hcpkey",
            head: b"hcpkey:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "hcpid",
            head: b"hcpid:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "hcperased",
            head: b"hcperased:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "hcpmig",
            head: b"hcpmig:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "hcpdone",
            head: b"hcpdone:migration",
            segments: &[],
        },
        // `hcpcnt:<ctx>\0<client DID>`: a Context Client's live entries in a
        // context (the per-client cap). Point reads, and scans by
        // `hcpcnt:<ctx>\0` and whole; the DID is the last segment.
        Family {
            name: "hcpcnt",
            head: b"hcpcnt:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`ROOM_GROUPS`]. Visible: the literal heads (which kind of per-member row).
pub const ROOM_GROUPS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ROOM_GROUPS,
    families: &[
        // `<kind>/<room id>/<persona DID>`: `Member::new` refuses a `/` in either id.
        Family {
            name: "group",
            head: b"room-group/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "kp",
            head: b"room-kp/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "advance",
            head: b"room-advance/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "roots",
            head: b"room-roots/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "removed",
            head: b"room-removed/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "prior",
            head: b"room-prior/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "joined",
            head: b"room-joined/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "epoch_floor",
            head: b"room-epoch-floor/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "admitted",
            head: b"room-admitted/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "label",
            head: b"room-label/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "read_marker",
            head: b"room-read-marker/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        Family {
            name: "revocations",
            head: b"room-revocations/",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "tier",
            head: b"room-tier/",
            segments: &[Segment::hidden_rest()],
        },
        // `room-sealed/<room id>`: that a room is of a sealed tier, kept past its keys.
        Family {
            name: "sealed",
            head: b"room-sealed/",
            segments: &[Segment::hidden_rest()],
        },
        // `room-sealed-for/<room id>/<persona DID>`: the same, for that member alone.
        Family {
            name: "sealed_for",
            head: b"room-sealed-for/",
            segments: &[Segment::hidden(b'/'), Segment::hidden_rest()],
        },
        // `room-retired/<room id>`: a room's retirement record (`rooms/owner/retire/0.1`).
        Family {
            name: "retired",
            head: b"room-retired/",
            segments: &[Segment::hidden_rest()],
        },
        // `room-revocation-delivery/<room id>|<host>`.
        Family {
            name: "revoc_dlv",
            head: b"room-revocation-delivery/",
            segments: &[Segment::hidden(b'|'), Segment::hidden_rest()],
        },
        // Legacy per-room rows, migrated per member.
        Family {
            name: "group_v0",
            head: b"room-group:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "kp_v0",
            head: b"room-kp:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "advance_v0",
            head: b"room-advance:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "add_v0",
            head: b"room-add:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "roots_v0",
            head: b"room-roots:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`ROOM_INVITATIONS`]. Visible: the literal head.
pub const ROOM_INVITATIONS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ROOM_INVITATIONS,
    families: &[Family {
        name: "vic",
        head: b"room-vic:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`PERSONA`]. Visible: the literal heads; attribute, profile and world ids (ULIDs: their creation time), the version of a retained attribute version, the event ids of a face's timeline and contact revision numbers, which their scans return in key order.
pub const PERSONA_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: PERSONA,
    families: &[
        // `pa:<attribute ULID>`: listed in creation (key) order.
        Family {
            name: "attr",
            head: b"pa:",
            segments: &[Segment::order_rest()],
        },
        // `pav:<attribute id>:<version:020>`: retained versions in version order.
        Family {
            name: "attr_ver",
            head: b"pav:",
            segments: &[Segment::hidden(b':'), Segment::order_rest()],
        },
        // `pp:<profile ULID>`: listed in creation order.
        Family {
            name: "profile",
            head: b"pp:",
            segments: &[Segment::order_rest()],
        },
        // `pf:<world ULID>`: listed in creation order.
        Family {
            name: "world",
            head: b"pf:",
            segments: &[Segment::order_rest()],
        },
        // `pft:<profile id>:<event ULID>`: a face's history in key order.
        Family {
            name: "timeline",
            head: b"pft:",
            segments: &[Segment::hidden(b':'), Segment::order_rest()],
        },
        Family {
            name: "corr_idx",
            head: b"pxi:",
            segments: &[Segment::hidden_rest()],
        },
        // `pxf:<blind>:p:<profile id>` or `pxf:<blind>:l:<context id>:<profile id>`,
        // scanned by `pxf:<blind>:`.
        Family {
            name: "face_idx",
            head: b"pxf:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "face_built",
            head: b"pxfv",
            segments: &[],
        },
        // `pxr:<attribute id>:<profile id>`, scanned per attribute.
        Family {
            name: "referrers",
            head: b"pxr:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "version",
            head: b"pver",
            segments: &[],
        },
        // `pb:<context id>:<persona DID>`.
        Family {
            name: "binding",
            head: b"pb:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "contact",
            head: b"pc:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // `pcr:<context id>:<contact id>:<rev:020>`: history in revision order.
        Family {
            name: "contact_rev",
            head: b"pcr:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::order_rest(),
            ],
        },
        Family {
            name: "annotations",
            head: b"pca:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "lists",
            head: b"pcl:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // `pd:<context id>:<seq>`: re-sorted by value, so the sequence is hidden.
        Family {
            name: "disclosure",
            head: b"pd:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // `pdx:<context id>:<digest>`: the disclosure-reach index (VTI-B046).
        Family {
            name: "disc_reach",
            head: b"pdx:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "disc_reach_built",
            head: b"pdxv",
            segments: &[],
        },
        Family {
            name: "local_prof",
            head: b"plp:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "local_bind",
            head: b"plb:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "preview",
            head: b"ppv:",
            segments: &[Segment::hidden_rest()],
        },
        // Dead constant; declared so an old store's row still parses.
        Family {
            name: "corr_key",
            head: b"pxkey",
            segments: &[],
        },
    ],
};

/// [`APP_STATE`]. Visible: the literal heads and each change-feed version.
pub const APP_STATE_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: APP_STATE,
    families: &[
        // `app:<context id>:<namespace>:<key>`, scanned by `app:<context id>:` and
        // `app:<context id>:<namespace>:`.
        Family {
            name: "app",
            head: b"app:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::hidden_rest(),
            ],
        },
        // `appv:<context id>:<namespace>:<version:020>`: the change feed seeks and reads
        // in version order.
        Family {
            name: "appv",
            head: b"appv:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b':'),
                Segment::order_rest(),
            ],
        },
        Family {
            name: "appc",
            head: b"appc:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "appt",
            head: b"appt:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`POLICY`]. Visible: the literal head.
pub const POLICY_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: POLICY,
    families: &[
        Family {
            name: "policy",
            head: b"policy:",
            segments: &[Segment::hidden_rest()],
        },
        // The list-cursor signing key (`vti_common::pagination::CursorKey`).
        Family {
            name: "pag_key",
            head: b"pagination:cursor_key/v1",
            segments: &[],
        },
    ],
};

/// [`TASK_CONSENT`]. Visible: the literal heads.
pub const TASK_CONSENT_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: TASK_CONSENT,
    families: &[
        Family {
            name: "pending",
            head: b"pending:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "wire",
            head: b"wire:",
            segments: &[Segment::hidden_rest()],
        },
        // `grant:<digest>:<requester DID>`.
        Family {
            name: "grant",
            head: b"grant:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "bound",
            head: b"bound:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // `bdecision:<digest>:<requester DID>` — an approver's own decision
        // on a bound request, taken single-use (#3059).
        Family {
            name: "bound_decision",
            head: b"bdecision:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "oob_grant",
            head: b"oob-grant:",
            segments: &[Segment::hidden_rest()],
        },
        // `uv-decision:<hex SHA-256 of the decision id>` — a user-verification
        // decision spent on a `vault/sign-trust-task/0.4` signature (item 7a).
        Family {
            name: "uv_decision",
            head: b"uv-decision:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "sk_auth",
            head: b"signing-key-authorization:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`OUTBOX`]. Visible: the literal heads and when each terminal entry was created (its sweep walks them oldest first and stops at the cutoff).
pub const OUTBOX_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: OUTBOX,
    families: &[
        Family {
            name: "outbox",
            head: b"outbox:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "live",
            head: b"outbox-live:",
            segments: &[Segment::hidden_rest()],
        },
        // `outbox-done:<created ms:020>:<idempotency key>`.
        Family {
            name: "done",
            head: b"outbox-done:",
            segments: &[Segment::order(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "index_v1",
            head: b"outbox-index:v1",
            segments: &[],
        },
    ],
};

/// [`TRUST_TASK_PUSHES`]. Visible: the literal heads.
pub const TRUST_TASK_PUSHES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: TRUST_TASK_PUSHES,
    families: &[
        Family {
            name: "push",
            head: b"push:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "reach",
            head: b"reach:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`IDEMPOTENCY`]. Visible: the literal heads and each record's expiry deadline (the sweep walks the index in deadline order).
pub const IDEMPOTENCY_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: IDEMPOTENCY,
    families: &[
        // `idem:<sha256-hex(principal)>:<idempotency key>`.
        Family {
            name: "idem",
            head: b"idem:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        // `idem-exp:<deadline:020>:<record key>`.
        Family {
            name: "idem_exp",
            head: b"idem-exp:",
            segments: &[Segment::order(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "exp_marker",
            head: b"meta:idem-exp-index",
            segments: &[],
        },
    ],
};

/// [`ACCEPTED_IDS`]. Visible: the literal heads and each record's expiry deadline.
pub const ACCEPTED_IDS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ACCEPTED_IDS,
    families: &[
        Family {
            name: "accepted",
            head: b"accepted:",
            segments: &[Segment::hidden_rest()],
        },
        // `accepted-exp:<deadline:020>:<record key>`.
        Family {
            name: "acc_exp",
            head: b"accepted-exp:",
            segments: &[Segment::order(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "exp_marker",
            head: b"meta:accepted-exp-index",
            segments: &[],
        },
    ],
};

/// [`RELATIONSHIPS`]. Visible: every key whole. KNOWN EXCEPTION, see the table.
pub const RELATIONSHIPS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: RELATIONSHIPS,
    families: &[
        // KNOWN EXCEPTION: the keys are built and read by affinidi-messaging-sdk (`tsp-
        // rel/v1/<facet byte><u32 len><our VID><their VID>`), which decodes both DIDs out
        // of the key and scans by the facet byte, mid-key. One order segment keeps the
        // whole key plaintext; hiding it needs an SDK change.
        Family {
            name: "tsp_rel",
            head: b"tsp-rel/v1/",
            segments: &[Segment::order_rest()],
        },
    ],
};

/// [`EXTERNAL_ACCOUNTS`]. Visible: the literal heads.
pub const EXTERNAL_ACCOUNTS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: EXTERNAL_ACCOUNTS,
    families: &[
        // `acct:<context id>:<account id>`, scanned per context.
        Family {
            name: "acct",
            head: b"acct:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "retired",
            head: b"retired:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
    ],
};

/// [`EXTERNAL_SECRETS`]. Visible: the literal heads (which kind of secret).
pub const EXTERNAL_SECRETS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: EXTERNAL_SECRETS,
    families: &[
        // `secret:external:<context id>:<account id>`, scanned per context.
        Family {
            name: "ext",
            head: b"secret:external:",
            segments: &[Segment::hidden(b':'), Segment::hidden_rest()],
        },
        Family {
            name: "cconn",
            head: b"secret:cconn:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "cconn_auth",
            head: b"secret:cconn-auth:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "cconn_dev",
            head: b"secret:cconn-device:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "fp_key",
            head: b"fingerprint-key",
            segments: &[],
        },
    ],
};

/// [`PCS_ENGINE`]. Visible: the literal heads (which engine a record belongs to).
pub const PCS_ENGINE_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: PCS_ENGINE,
    families: &[
        Family {
            name: "vetter",
            head: b"vetter:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "app",
            head: b"app:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "voter",
            head: b"voter:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "trustee",
            head: b"trustee:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "member",
            head: b"member:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_vetter",
            head: b"secret:vetter:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_app",
            head: b"secret:app:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_voter",
            head: b"secret:voter:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_casts",
            head: b"secret:voter-casts:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_trustee",
            head: b"secret:trustee:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "s_member",
            head: b"secret:member:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`DIDS_PLANS`]. Visible: the literal heads.
pub const DIDS_PLANS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: DIDS_PLANS,
    families: &[
        Family {
            name: "plan",
            head: b"plan:",
            segments: &[Segment::hidden_rest()],
        },
        // `open:<subject>\0<caller>\0<role>`.
        Family {
            name: "open",
            head: b"open:",
            segments: &[Segment::hidden_rest()],
        },
        // `obs:<previewId>`: what was recorded of a claimed identity plan's
        // publication (`key_role_reconcile`).
        Family {
            name: "obs",
            head: b"obs:",
            segments: &[Segment::hidden_rest()],
        },
        // `quarantine:<previewId>`: a discarded plan kept with its keys until
        // its identity has moved on (`key_role_reconcile`).
        Family {
            name: "quarantine",
            head: b"quarantine:",
            segments: &[Segment::hidden_rest()],
        },
        // `aside:<previewId>`: a quarantined plan set aside for a revocation
        // for compromise whose entry is not yet held, owed an undo
        // (`key_role_reconcile`).
        Family {
            name: "aside",
            head: b"aside:",
            segments: &[Segment::hidden_rest()],
        },
        // `raised:<did>\0<public key>`: a level-1 update key admitted, once,
        // to sign its identity's raise (`vta/dids/upgrade`).
        Family {
            name: "raised",
            head: b"raised:",
            segments: &[Segment::hidden_rest()],
        },
        // `provision:<holder>\0<request id>`: the creation a key-role
        // provisioning started (its plan's `previewId` and the identity), so
        // a resubmission of the same request resumes it
        // (`did_webvh::key_roles::create_provisioned_identity`).
        Family {
            name: "provision",
            head: b"provision:",
            segments: &[Segment::hidden_rest()],
        },
        // `absent:<previewId>`: a creation's host read serving nothing at its
        // slot, and whether a second read the grace later confirmed it
        // (`dids::plans::PlanStore::record_absent`).
        Family {
            name: "absent",
            head: b"absent:",
            segments: &[Segment::hidden_rest()],
        },
        // `hbrk:<previewId>`: the acknowledged break of its identity's holder
        // that a plan is applying, until its outcome is recorded
        // (`dids::plans::PlanStore::keep_holder_break`).
        Family {
            name: "hbrk",
            head: b"hbrk:",
            segments: &[Segment::hidden_rest()],
        },
        // `rollover:<holder>\0<request id>`: a key-role provisioning's admin
        // rollover owed once its answer is recorded
        // (`provision_integration::rollover`).
        Family {
            name: "rollover",
            head: b"rollover:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`WITNESS_SESSIONS`]. Visible: the literal head.
pub const WITNESS_SESSIONS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: WITNESS_SESSIONS,
    families: &[Family {
        name: "session",
        head: b"session:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`NOTIFICATIONS`]. Visible: the literal heads.
pub const NOTIFICATIONS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: NOTIFICATIONS,
    families: &[
        // `held:<context id>\0<record id>`, scanned per context.
        Family {
            name: "held",
            head: b"held:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "dedup",
            head: b"dedup:",
            segments: &[Segment::hidden_rest()],
        },
        // `orig:<digest>:<context id>\0<record id>`, counted per digest.
        Family {
            name: "orig",
            head: b"orig:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "dlv",
            head: b"dlv:",
            segments: &[
                Segment::hidden(b':'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
    ],
};

/// [`COLLECTION`]. Visible: the literal heads and the fixed-name rows.
pub const COLLECTION_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: COLLECTION,
    families: &[
        // `claim:<context id>\0<log DID>`.
        Family {
            name: "claim",
            head: b"claim:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "conflict",
            head: b"conflict:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "provisioned",
            head: b"provisioned:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "ctx_setting",
            head: b"context-setting:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "suspension",
            head: b"suspension",
            segments: &[],
        },
        Family {
            name: "backfill",
            head: b"backfill:provisioned",
            segments: &[],
        },
        // Legacy (VTI-NTF-093), removed when read.
        Family {
            name: "setting_v0",
            head: b"setting",
            segments: &[],
        },
    ],
};

/// [`CALENDAR`]. Visible: the literal heads. Segments end at NUL; every list sorts by value, so nothing is order.
pub const CALENDAR_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: CALENDAR,
    families: &[
        Family {
            name: "set",
            head: b"set:",
            segments: &[Segment::hidden_rest()],
        },
        // `ent:<context id>\0<community or host DID>\0<event id>`; every context-scoped
        // family is scanned by `<head><context id>\0`.
        Family {
            name: "ent",
            head: b"ent:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "hfired",
            head: b"hfired:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "act",
            head: b"act:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "mark",
            head: b"mark:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "alert",
            head: b"alert:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "feed",
            head: b"feed:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "feeddig",
            head: b"feeddig:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "rcpt",
            head: b"rcpt:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "rcptdig",
            head: b"rcptdig:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "busy",
            head: b"busy:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "pread",
            head: b"pread:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "inv_open",
            head: b"invited:open:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "inv_out",
            head: b"invited:out:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "agenda",
            head: b"agenda:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "pollans",
            head: b"pollans:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "pollrun",
            head: b"pollrun:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "ftreq",
            head: b"ftreq:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "ftgone",
            head: b"ftgone:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "ftset",
            head: b"ftset:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "ftrun",
            head: b"ftrun:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "ftout",
            head: b"ftout:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "pev",
            head: b"pev:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "pevid",
            head: b"pevid:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "pevinv",
            head: b"pevinv:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "pevreg",
            head: b"pevreg:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "cconn",
            head: b"cconn:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "cconnb",
            head: b"cconnb:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "cconnc",
            head: b"cconnc:",
            segments: &[
                Segment::hidden(b'\0'),
                Segment::hidden(b'\0'),
                Segment::hidden_rest(),
            ],
        },
        Family {
            name: "cconnw",
            head: b"cconnw:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
    ],
};

/// [`ROOM_KEY_WATCHES`]. Visible: the literal head.
pub const ROOM_KEY_WATCHES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: ROOM_KEY_WATCHES,
    families: &[
        // `w:<sha256 hex>` or `w:<sha256 hex>:retiring`, never scanned below the head.
        Family {
            name: "watch",
            head: b"w:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_GRANTS`]. Visible: the literal heads.
pub const HCP_GRANTS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_GRANTS,
    families: &[
        Family {
            name: "grant",
            head: b"grant:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "issued",
            head: b"issued:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_CLIENTS`]. Visible: the literal head.
pub const HCP_CLIENTS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_CLIENTS,
    families: &[Family {
        name: "client",
        head: b"client:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`HCP_TOKENS`]. Visible: the literal heads.
pub const HCP_TOKENS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_TOKENS,
    families: &[
        Family {
            name: "token",
            head: b"token:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "mgmt",
            head: b"mgmt:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_TOMBSTONES`]. Visible: the literal head.
pub const HCP_TOMBSTONES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_TOMBSTONES,
    families: &[Family {
        name: "tomb",
        head: b"tomb:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`HCP_HOLDS`]. Visible: the literal heads. A thread id never holds NUL or another control character: vta-hcp refuses one at the boundary (`vta_hcp::model::is_key_segment`), so `\0` always ends the thread segment.
pub const HCP_HOLDS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_HOLDS,
    families: &[
        // `hold:<thread id>\0<issuer>`, scanned per thread.
        Family {
            name: "hold",
            head: b"hold:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "consent",
            head: b"consent:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "fetched",
            head: b"fetched:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        // `mcnotice:<thread id>`: one removal notice's delivery to one key.
        Family {
            name: "mcnotice",
            head: b"mcnotice:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_ENTRIES`]. Visible: the literal heads.
pub const HCP_ENTRIES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_ENTRIES,
    families: &[
        Family {
            name: "entry",
            head: b"entry:",
            segments: &[Segment::hidden_rest()],
        },
        // `version:<entry id>\0<version:020>`: every reader re-sorts by value.
        Family {
            name: "version",
            head: b"version:",
            segments: &[Segment::hidden(b'\0'), Segment::hidden_rest()],
        },
        Family {
            name: "erased",
            head: b"erased:",
            segments: &[Segment::hidden_rest()],
        },
        // Set once the withdrawals recorded before were carried through.
        Family {
            name: "withdrawals_done",
            head: b"done:withdrawals",
            segments: &[],
        },
    ],
};

/// [`HCP_DIRECTIVES`]. Visible: the literal heads.
pub const HCP_DIRECTIVES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_DIRECTIVES,
    families: &[
        Family {
            name: "directive",
            head: b"directive:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "rule",
            head: b"rule:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "ctxsrc",
            head: b"ctxsrc:setting",
            segments: &[],
        },
    ],
};

/// [`HCP_NOTICES`]. Visible: the literal head.
pub const HCP_NOTICES_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_NOTICES,
    families: &[Family {
        name: "notice",
        head: b"notice:",
        segments: &[Segment::hidden_rest()],
    }],
};

/// [`HCP_AUDIT_INDEX`]. Visible: the literal heads and every `ev:` key whole: the time and the event id are both order (paging compares keys).
pub const HCP_AUDIT_INDEX_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_AUDIT_INDEX,
    families: &[
        // `ev:<micros:020>:<event id>`.
        Family {
            name: "ev",
            head: b"ev:",
            segments: &[Segment::order(b':'), Segment::order_rest()],
        },
        Family {
            name: "cursor",
            head: b"cur:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_TRANSFERS`]. Visible: the literal heads.
pub const HCP_TRANSFERS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_TRANSFERS,
    families: &[
        Family {
            name: "bundle",
            head: b"bundle:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "chunks",
            head: b"chunks:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "chunks_done",
            head: b"chunks-done:",
            segments: &[Segment::hidden_rest()],
        },
        Family {
            name: "transfer",
            head: b"hcp-transfer:",
            segments: &[Segment::hidden_rest()],
        },
    ],
};

/// [`HCP_SETTINGS`]. Visible: the fixed name.
pub const HCP_SETTINGS_LAYOUT: KeyspaceLayout = KeyspaceLayout {
    keyspace: HCP_SETTINGS,
    families: &[Family {
        name: "mgmt_client",
        head: b"management-client",
        segments: &[],
    }],
};

/// Every keyspace's layout, for [`vti_common::store::Store::with_layouts`].
pub static LAYOUTS: &[KeyspaceLayout] = &[
    KEYS_LAYOUT,
    SESSIONS_LAYOUT,
    ACL_LAYOUT,
    CONTEXTS_LAYOUT,
    DID_TEMPLATES_LAYOUT,
    AUDIT_LAYOUT,
    AUDIT_KEY_LAYOUT,
    AUDIT_CHECKPOINT_LAYOUT,
    IMPORTED_SECRETS_LAYOUT,
    INTERNAL_KEYS_LAYOUT,
    VAULT_LAYOUT,
    SERVICE_STATE_LAYOUT,
    SEALED_NONCES_LAYOUT,
    BACKUP_BUNDLES_LAYOUT,
    WEBVH_LAYOUT,
    WEBS_LAYOUT,
    PASSKEY_VMS_LAYOUT,
    DRAINS_LAYOUT,
    SNAPSHOT_LAYOUT,
    BOOTSTRAP_LAYOUT,
    CONSENT_LAYOUT,
    CONSENT_APPROVERS_LAYOUT,
    ISSUED_CREDENTIALS_LAYOUT,
    MEMORY_LAYOUT,
    ROOM_GROUPS_LAYOUT,
    ROOM_INVITATIONS_LAYOUT,
    PERSONA_LAYOUT,
    APP_STATE_LAYOUT,
    POLICY_LAYOUT,
    TASK_CONSENT_LAYOUT,
    OUTBOX_LAYOUT,
    TRUST_TASK_PUSHES_LAYOUT,
    IDEMPOTENCY_LAYOUT,
    ACCEPTED_IDS_LAYOUT,
    RELATIONSHIPS_LAYOUT,
    EXTERNAL_ACCOUNTS_LAYOUT,
    EXTERNAL_SECRETS_LAYOUT,
    PCS_ENGINE_LAYOUT,
    WITNESS_SESSIONS_LAYOUT,
    DIDS_PLANS_LAYOUT,
    NOTIFICATIONS_LAYOUT,
    COLLECTION_LAYOUT,
    CALENDAR_LAYOUT,
    ROOM_KEY_WATCHES_LAYOUT,
    HCP_GRANTS_LAYOUT,
    HCP_CLIENTS_LAYOUT,
    HCP_TOKENS_LAYOUT,
    HCP_TOMBSTONES_LAYOUT,
    HCP_HOLDS_LAYOUT,
    HCP_ENTRIES_LAYOUT,
    HCP_DIRECTIVES_LAYOUT,
    HCP_NOTICES_LAYOUT,
    HCP_AUDIT_INDEX_LAYOUT,
    HCP_TRANSFERS_LAYOUT,
    HCP_SETTINGS_LAYOUT,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_keyspace_has_exactly_one_layout() {
        let mut seen = BTreeSet::new();
        for layout in LAYOUTS {
            assert!(
                ALL.contains(&layout.keyspace),
                "layout for unknown keyspace `{}`",
                layout.keyspace
            );
            assert!(
                seen.insert(layout.keyspace),
                "keyspace `{}` has two layouts",
                layout.keyspace
            );
        }
        let missing: Vec<&str> = ALL
            .iter()
            .copied()
            .filter(|ks| !seen.contains(ks))
            .collect();
        assert!(missing.is_empty(), "keyspaces with no layout: {missing:?}");
    }

    #[test]
    fn every_layout_validates() {
        for layout in LAYOUTS {
            layout
                .validate()
                .unwrap_or_else(|e| panic!("{}: {e}", layout.keyspace));
            assert!(
                !layout.families.is_empty(),
                "`{}` declares no family",
                layout.keyspace
            );
        }
    }

    #[test]
    fn family_names_are_short() {
        for layout in LAYOUTS {
            for f in layout.families {
                assert!(
                    !f.name.is_empty() && f.name.len() <= 16,
                    "`{}` family `{}`: a name is short and stable",
                    layout.keyspace,
                    f.name
                );
            }
        }
    }

    /// The order segments named in the module docs stay plaintext. A table
    /// edit that hides one breaks the scan relying on it, silently once keys
    /// are hidden; this pins them.
    #[test]
    fn order_segments_stay_plaintext() {
        use vti_common::store::key_layout::Kind;
        let order_count = |layout: &KeyspaceLayout, head: &[u8]| {
            layout
                .families
                .iter()
                .find(|f| f.head == head)
                .unwrap_or_else(|| panic!("{}: no family {head:?}", layout.keyspace))
                .segments
                .iter()
                .filter(|s| s.kind == Kind::Order)
                .count()
        };
        assert_eq!(order_count(&AUDIT_LAYOUT, b"log:"), 2);
        assert_eq!(order_count(&HCP_AUDIT_INDEX_LAYOUT, b"ev:"), 2);
        assert_eq!(order_count(&IDEMPOTENCY_LAYOUT, b"idem-exp:"), 1);
        assert_eq!(order_count(&ACCEPTED_IDS_LAYOUT, b"accepted-exp:"), 1);
        assert_eq!(order_count(&OUTBOX_LAYOUT, b"outbox-done:"), 1);
        assert_eq!(order_count(&APP_STATE_LAYOUT, b"appv:"), 1);
        assert_eq!(order_count(&MEMORY_LAYOUT, b"appv:"), 1);
        assert_eq!(order_count(&PERSONA_LAYOUT, b"pcr:"), 1);
        assert_eq!(order_count(&RELATIONSHIPS_LAYOUT, b"tsp-rel/v1/"), 1);
    }

    /// The tokeniser keeps an audit key's order and hides a DID.
    #[test]
    fn audit_order_survives_and_an_acl_did_does_not() {
        use vti_common::store::key_layout::{KeyIndexKey, tokenise_key};
        let k = KeyIndexKey::derive(&[9; 32]);
        let a = tokenise_key(&k, &AUDIT_LAYOUT, b"log:00000000000000000001:000000002:u-b");
        let b = tokenise_key(&k, &AUDIT_LAYOUT, b"log:00000000000000000001:000000010:u-a");
        assert!(a < b);
        let did = b"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let mut key = b"acl:".to_vec();
        key.extend_from_slice(did);
        let disk = tokenise_key(&k, &ACL_LAYOUT, &key);
        assert!(!disk.windows(did.len()).any(|w| w == did));
    }
}
