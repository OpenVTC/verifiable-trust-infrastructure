//! Declared key layouts and the tokeniser that hides store keys.
//!
//! A store encrypts its values, but its *keys* are the index fjall sorts and
//! seeks by, so they are written in clear: `acl:did:key:z6Mk…`, `session:…`,
//! every DID and context id the service knows. This module hides them without
//! giving up prefix scans or ordered scans (post-quantum-vta design note,
//! §5.1.1).
//!
//! # Layouts
//!
//! Each keyspace declares its **key families**: a literal head (`acl:`,
//! `log:`, `tsp-rel/v1/`) followed by segments. Each segment ends at a
//! separator byte or at the end of the key, and is one of three kinds:
//!
//! - [`Kind::Hidden`] — written as a 16-byte token,
//!   `HMAC-SHA-384(k_idx, keyspace ‖ family ‖ output-so-far ‖ segment)`
//!   truncated. Chaining through everything before it means equal segments
//!   under different parents neither collide nor link.
//! - [`Kind::Order`] — kept as plaintext, because a scan relies on its order
//!   (zero-padded numbers, timestamps, the audit chain's UUID tie-break).
//! - [`Kind::Literal`] — a fixed tag, kept.
//!
//! A key that matches no family is **hidden whole**: one token behind a
//! `0xFF` byte that no declared head starts with. Exact gets work and scans
//! do not, so a family that needs scanning must be declared. The census tests
//! fail on a key family a crate writes that has no layout.
//!
//! # What stays visible
//!
//! Keyspace names, literal heads and tags, the shape of a family (its segment
//! count), equality of hidden segments under the same parent within one
//! keyspace and family, and the order segments themselves. None of those is a
//! DID, a context id, a key id or a session id.
//!
//! # Prefixes
//!
//! A scan prefix is tokenised by the same layout, so it must end on a segment
//! boundary: after a family's head, or after a segment's separator. One that
//! ends inside a segment cannot be tokenised and is refused with
//! [`LayoutError::MidSegmentPrefix`]. The empty prefix (the whole keyspace)
//! is always allowed.

use hmac::{Hmac, Mac};
use sha2::Sha384;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Width of a hidden segment's token on disk.
pub const TOKEN_LEN: usize = 16;

/// The byte an undeclared (wholly hidden) key starts with. No declared head
/// may start with it ([`KeyspaceLayout::validate`]).
pub const UNDECLARED_MARK: u8 = 0xFF;

/// HKDF `info` deriving the key-index key from the storage key.
pub const KEY_INDEX_INFO: &[u8] = b"vti-store-key-index/v1";

/// Where a segment ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum End {
    /// At the next occurrence of this byte, which is consumed with it.
    Byte(u8),
    /// At the end of the key. Only the last segment of a family may say so.
    Rest,
}

/// What becomes of a segment on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// Replaced by a [`TOKEN_LEN`]-byte token.
    Hidden,
    /// Kept as plaintext: a scan relies on its order.
    Order,
    /// A fixed tag, kept. A key whose segment differs does not match.
    Literal(&'static [u8]),
}

/// One segment of a key family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub kind: Kind,
    pub end: End,
}

impl Segment {
    /// A hidden segment ending at `sep`.
    pub const fn hidden(sep: u8) -> Self {
        Self {
            kind: Kind::Hidden,
            end: End::Byte(sep),
        }
    }
    /// A hidden segment running to the end of the key (a DID, say).
    pub const fn hidden_rest() -> Self {
        Self {
            kind: Kind::Hidden,
            end: End::Rest,
        }
    }
    /// An order segment ending at `sep`.
    pub const fn order(sep: u8) -> Self {
        Self {
            kind: Kind::Order,
            end: End::Byte(sep),
        }
    }
    /// An order segment running to the end of the key.
    pub const fn order_rest() -> Self {
        Self {
            kind: Kind::Order,
            end: End::Rest,
        }
    }
    /// A literal tag ending at `sep`.
    pub const fn literal(tag: &'static [u8], sep: u8) -> Self {
        Self {
            kind: Kind::Literal(tag),
            end: End::Byte(sep),
        }
    }
}

/// A key family: a literal head and its segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Family {
    /// A short stable name, part of every token's HMAC input. Renaming one
    /// re-tokenises its keys, so it never changes once shipped.
    pub name: &'static str,
    /// The literal head every key of the family starts with.
    pub head: &'static [u8],
    /// The segments after the head. A key may stop after any complete
    /// segment (a shorter key of the same family).
    pub segments: &'static [Segment],
}

/// Every key family of one keyspace.
#[derive(Debug, Clone, Copy)]
pub struct KeyspaceLayout {
    pub keyspace: &'static str,
    pub families: &'static [Family],
}

/// Why a key or prefix could not be tokenised, or a layout is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LayoutError {
    #[error("scan prefix ends inside a segment of family `{family}` in keyspace `{keyspace}`")]
    MidSegmentPrefix {
        keyspace: &'static str,
        family: &'static str,
    },
    #[error("scan prefix in keyspace `{keyspace}` matches no declared key family")]
    UndeclaredPrefix { keyspace: &'static str },
    #[error("keyspace `{keyspace}` layout is malformed: {reason}")]
    Malformed {
        keyspace: &'static str,
        reason: String,
    },
}

impl KeyspaceLayout {
    /// Refuse a malformed table: an empty head, a head starting with
    /// [`UNDECLARED_MARK`], a head that is a prefix of another (a scan of the
    /// shorter would then miss the longer's keys), a duplicate family name,
    /// or a rest-of-key segment that is not last.
    pub fn validate(&self) -> Result<(), LayoutError> {
        let bad = |reason: String| LayoutError::Malformed {
            keyspace: self.keyspace,
            reason,
        };
        for (i, f) in self.families.iter().enumerate() {
            if f.head.is_empty() {
                return Err(bad(format!("family `{}` has an empty head", f.name)));
            }
            if f.head[0] == UNDECLARED_MARK {
                return Err(bad(format!(
                    "family `{}` head starts with the undeclared mark",
                    f.name
                )));
            }
            for (j, seg) in f.segments.iter().enumerate() {
                if seg.end == End::Rest && j + 1 != f.segments.len() {
                    return Err(bad(format!(
                        "family `{}`: a rest-of-key segment must be last",
                        f.name
                    )));
                }
                if let Kind::Literal(tag) = seg.kind
                    && let End::Byte(sep) = seg.end
                    && tag.contains(&sep)
                {
                    return Err(bad(format!(
                        "family `{}`: a literal tag contains its own separator",
                        f.name
                    )));
                }
            }
            for g in &self.families[i + 1..] {
                if f.name == g.name {
                    return Err(bad(format!("family name `{}` is declared twice", f.name)));
                }
                if f.head.starts_with(g.head) || g.head.starts_with(f.head) {
                    return Err(bad(format!(
                        "heads of `{}` and `{}` overlap: one is a prefix of the other",
                        f.name, g.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// The family a key (or prefix) belongs to: the one whose head it starts
    /// with. Heads are prefix-free ([`Self::validate`]), so there is at most
    /// one.
    pub fn family_of(&self, key: &[u8]) -> Option<&'static Family> {
        self.families.iter().find(|f| key.starts_with(f.head))
    }
}

/// The key-index key, derived once from the storage key and held for the
/// process lifetime. Not `Clone` or `Debug`, zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyIndexKey([u8; 48]);

impl KeyIndexKey {
    /// `HKDF-SHA-384(storage key, info = "vti-store-key-index/v1")`: its own
    /// key, never the value key.
    pub fn derive(storage_key: &[u8; 32]) -> Self {
        let mut out = [0u8; 48];
        hkdf::Hkdf::<Sha384>::new(None, storage_key)
            .expand(KEY_INDEX_INFO, &mut out)
            .expect("48 bytes is a valid HKDF-SHA-384 output length");
        Self(out)
    }

    /// Constant-time equality, so a second enable can be told from a
    /// conflicting one without a timing side channel on the key.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.ct_eq(&other.0).into()
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }

    fn token(
        &self,
        keyspace: &str,
        family: &str,
        before: &[u8],
        segment: &[u8],
    ) -> [u8; TOKEN_LEN] {
        let mut mac = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts a key of any length");
        // Length-prefix every variable field so no two distinct inputs share
        // an encoding.
        for part in [keyspace.as_bytes(), family.as_bytes(), before, segment] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        let full = mac.finalize().into_bytes();
        let mut token = [0u8; TOKEN_LEN];
        token.copy_from_slice(&full[..TOKEN_LEN]);
        token
    }
}

/// The parse of a key against its family: each complete segment's bytes, and
/// whether the input stopped exactly on a boundary.
struct Parsed<'k> {
    segments: Vec<&'k [u8]>,
    /// Bytes left over after the last complete segment (an incomplete one).
    remainder: &'k [u8],
}

fn parse<'k>(family: &Family, key: &'k [u8]) -> Option<Parsed<'k>> {
    let mut rest = key.strip_prefix(family.head)?;
    let mut segments = Vec::with_capacity(family.segments.len());
    for seg in family.segments {
        if rest.is_empty() {
            break;
        }
        let taken = match seg.end {
            End::Rest => {
                let all = rest;
                rest = &[];
                all
            }
            End::Byte(sep) => match rest.iter().position(|&b| b == sep) {
                Some(at) => {
                    let s = &rest[..at];
                    rest = &rest[at + 1..];
                    s
                }
                None => break,
            },
        };
        if let Kind::Literal(tag) = seg.kind
            && taken != tag
        {
            return None;
        }
        segments.push(taken);
    }
    Some(Parsed {
        segments,
        remainder: rest,
    })
}

/// Encode parsed segments: head, then each segment as its kind says,
/// followed by its separator.
fn encode(k_idx: &KeyIndexKey, keyspace: &str, family: &Family, segments: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(family.head.len() + segments.len() * (TOKEN_LEN + 1));
    out.extend_from_slice(family.head);
    for (seg, bytes) in family.segments.iter().zip(segments) {
        match seg.kind {
            Kind::Hidden => {
                let token = k_idx.token(keyspace, family.name, &out, bytes);
                out.extend_from_slice(&token);
            }
            Kind::Order | Kind::Literal(_) => out.extend_from_slice(bytes),
        }
        if let End::Byte(sep) = seg.end {
            out.push(sep);
        }
    }
    out
}

fn undeclared(k_idx: &KeyIndexKey, keyspace: &str, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + TOKEN_LEN);
    out.push(UNDECLARED_MARK);
    out.extend_from_slice(&k_idx.token(keyspace, "", &[], key));
    out
}

/// Whether `key` parses to whole segments of `family` (the census check).
pub fn parses_whole(family: &Family, key: &[u8]) -> bool {
    parse(family, key).is_some_and(|p| p.remainder.is_empty())
}

/// Whether `prefix` could be tokenised under `layout`, without a key: the
/// census check a store runs on scan prefixes before it hides its keys.
pub fn check_prefix(layout: &KeyspaceLayout, prefix: &[u8]) -> Result<(), LayoutError> {
    tokenise_prefix(&KeyIndexKey([0u8; 48]), layout, prefix).map(|_| ())
}

/// The on-disk key for a logical key. Total: a key that matches no family,
/// or that does not parse to whole segments of the one it names, is hidden
/// whole.
pub fn tokenise_key(k_idx: &KeyIndexKey, layout: &KeyspaceLayout, key: &[u8]) -> Vec<u8> {
    if let Some(family) = layout.family_of(key)
        && let Some(parsed) = parse(family, key)
        && parsed.remainder.is_empty()
    {
        return encode(k_idx, layout.keyspace, family, &parsed.segments);
    }
    undeclared(k_idx, layout.keyspace, key)
}

/// The on-disk prefix for a logical scan prefix.
///
/// The empty prefix stays empty (the whole keyspace). Any other prefix must
/// name a declared family and end on one of its segment boundaries.
pub fn tokenise_prefix(
    k_idx: &KeyIndexKey,
    layout: &KeyspaceLayout,
    prefix: &[u8],
) -> Result<Vec<u8>, LayoutError> {
    if prefix.is_empty() {
        return Ok(Vec::new());
    }
    let Some(family) = layout.family_of(prefix) else {
        return Err(LayoutError::UndeclaredPrefix {
            keyspace: layout.keyspace,
        });
    };
    let parsed = parse(family, prefix).ok_or(LayoutError::MidSegmentPrefix {
        keyspace: layout.keyspace,
        family: family.name,
    })?;
    let mid_segment = LayoutError::MidSegmentPrefix {
        keyspace: layout.keyspace,
        family: family.name,
    };
    let taken = parsed.segments.len();
    let mut out = encode(k_idx, layout.keyspace, family, &parsed.segments);
    // A prefix reaching into a hidden rest-of-key segment cannot be
    // tokenised: the token of part of a value says nothing about the token of
    // the whole. An order segment is plaintext, so a prefix may end anywhere
    // inside one (a date prefix of a timestamp, say).
    if taken > 0 && taken == family.segments.len() {
        let last = family.segments[taken - 1];
        if last.end == End::Rest && last.kind != Kind::Order {
            return Err(mid_segment);
        }
        return Ok(out);
    }
    if !parsed.remainder.is_empty() {
        if family.segments[taken].kind != Kind::Order {
            return Err(mid_segment);
        }
        out.extend_from_slice(parsed.remainder);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAYOUT: KeyspaceLayout = KeyspaceLayout {
        keyspace: "test",
        families: &[
            Family {
                name: "acl",
                head: b"acl:",
                segments: &[Segment::hidden_rest()],
            },
            Family {
                name: "log",
                head: b"log:",
                segments: &[Segment::order(b':'), Segment::order_rest()],
            },
            Family {
                name: "app",
                head: b"app:",
                segments: &[
                    Segment::hidden(b':'),
                    Segment::hidden(b':'),
                    Segment::hidden_rest(),
                ],
            },
            Family {
                name: "idx",
                head: b"idx:",
                segments: &[
                    Segment::hidden(b':'),
                    Segment::literal(b"v", b':'),
                    Segment::order_rest(),
                ],
            },
        ],
    };

    fn k() -> KeyIndexKey {
        KeyIndexKey::from_bytes([7u8; 48])
    }

    #[test]
    fn the_test_layout_is_valid() {
        LAYOUT.validate().unwrap();
    }

    #[test]
    fn a_did_is_one_hidden_segment_and_never_appears_on_disk() {
        let key = b"acl:did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let disk = tokenise_key(&k(), &LAYOUT, key);
        assert_eq!(&disk[..4], b"acl:");
        assert_eq!(disk.len(), 4 + TOKEN_LEN);
        assert!(!disk.windows(8).any(|w| w == b"did:key:"));
    }

    #[test]
    fn tokenising_is_deterministic_and_keyed() {
        let key = b"acl:did:key:z6Mk";
        assert_eq!(
            tokenise_key(&k(), &LAYOUT, key),
            tokenise_key(&k(), &LAYOUT, key)
        );
        let other = KeyIndexKey::from_bytes([8u8; 48]);
        assert_ne!(
            tokenise_key(&k(), &LAYOUT, key),
            tokenise_key(&other, &LAYOUT, key)
        );
    }

    #[test]
    fn order_segments_keep_their_order() {
        let a = tokenise_key(&k(), &LAYOUT, b"log:00000000000000000001:0189-uuid-a");
        let b = tokenise_key(&k(), &LAYOUT, b"log:00000000000000000001:0189-uuid-b");
        let c = tokenise_key(&k(), &LAYOUT, b"log:00000000000000000002:0000-uuid-a");
        assert!(a < b && b < c);
        // Wholly plaintext family: on disk exactly as written.
        assert_eq!(a, b"log:00000000000000000001:0189-uuid-a");
    }

    #[test]
    fn a_prefix_on_a_boundary_matches_every_key_under_it() {
        let prefix = tokenise_prefix(&k(), &LAYOUT, b"app:ctx-1:").unwrap();
        for key in [
            &b"app:ctx-1:ns:a"[..],
            b"app:ctx-1:ns:b",
            b"app:ctx-1:other:x",
        ] {
            assert!(
                tokenise_key(&k(), &LAYOUT, key).starts_with(&prefix),
                "{key:?}"
            );
        }
        assert!(!tokenise_key(&k(), &LAYOUT, b"app:ctx-2:ns:a").starts_with(&prefix));
        let ns = tokenise_prefix(&k(), &LAYOUT, b"app:ctx-1:ns:").unwrap();
        assert!(tokenise_key(&k(), &LAYOUT, b"app:ctx-1:ns:a").starts_with(&ns));
        assert!(!tokenise_key(&k(), &LAYOUT, b"app:ctx-1:other:a").starts_with(&ns));
    }

    #[test]
    fn equal_segments_under_different_parents_do_not_link() {
        let a = tokenise_key(&k(), &LAYOUT, b"app:ctx-1:shared:x");
        let b = tokenise_key(&k(), &LAYOUT, b"app:ctx-2:shared:x");
        let seg = 4 + TOKEN_LEN + 1;
        assert_ne!(a[seg..seg + TOKEN_LEN], b[seg..seg + TOKEN_LEN]);
    }

    #[test]
    fn the_same_value_in_two_keyspaces_or_families_does_not_link() {
        let mut other = LAYOUT;
        other.keyspace = "other";
        let a = tokenise_key(&k(), &LAYOUT, b"acl:did:key:z6Mk");
        let b = tokenise_key(&k(), &other, b"acl:did:key:z6Mk");
        assert_ne!(a, b);
    }

    #[test]
    fn a_prefix_ending_mid_segment_is_refused() {
        for p in [
            &b"acl:did:key:"[..],
            b"app:ctx",
            b"app:ctx-1:ns:a",
            b"idx:ctx:v",
        ] {
            assert!(
                matches!(
                    tokenise_prefix(&k(), &LAYOUT, p),
                    Err(LayoutError::MidSegmentPrefix { .. })
                ),
                "{}",
                String::from_utf8_lossy(p)
            );
        }
    }

    #[test]
    fn a_prefix_may_end_inside_an_order_segment() {
        let prefix = tokenise_prefix(&k(), &LAYOUT, b"log:0000").unwrap();
        assert_eq!(prefix, b"log:0000");
        let rest = tokenise_prefix(&k(), &LAYOUT, b"log:00000000000000000001:0189").unwrap();
        assert!(
            tokenise_key(&k(), &LAYOUT, b"log:00000000000000000001:0189-uuid").starts_with(&rest)
        );
    }

    #[test]
    fn a_prefix_of_no_family_is_refused_and_the_empty_prefix_is_everything() {
        assert!(matches!(
            tokenise_prefix(&k(), &LAYOUT, b"ac"),
            Err(LayoutError::UndeclaredPrefix { .. })
        ));
        assert_eq!(tokenise_prefix(&k(), &LAYOUT, b"").unwrap(), b"");
        assert_eq!(tokenise_prefix(&k(), &LAYOUT, b"acl:").unwrap(), b"acl:");
    }

    #[test]
    fn literal_segments_stay_and_a_wrong_literal_is_undeclared() {
        let key = tokenise_key(&k(), &LAYOUT, b"idx:ctx:v:00000042");
        assert!(key.ends_with(b":v:00000042"));
        let wrong = tokenise_key(&k(), &LAYOUT, b"idx:ctx:w:00000042");
        assert_eq!(wrong[0], UNDECLARED_MARK);
    }

    #[test]
    fn an_undeclared_key_is_hidden_whole() {
        let disk = tokenise_key(&k(), &LAYOUT, b"session:abc");
        assert_eq!(disk[0], UNDECLARED_MARK);
        assert_eq!(disk.len(), 1 + TOKEN_LEN);
        // A key of a declared family that does not parse whole is too.
        let partial = tokenise_key(&k(), &LAYOUT, b"app:ctx-1:ns");
        assert_eq!(partial[0], UNDECLARED_MARK);
    }

    #[test]
    fn malformed_layouts_are_refused() {
        const OVERLAPPING: &[Family] = &[
            Family {
                name: "a",
                head: b"refresh:",
                segments: &[],
            },
            Family {
                name: "b",
                head: b"refresh:current:",
                segments: &[],
            },
        ];
        const REST_NOT_LAST: &[Family] = &[Family {
            name: "a",
            head: b"a:",
            segments: &[Segment::hidden_rest(), Segment::hidden(b':')],
        }];
        let overlapping = KeyspaceLayout {
            keyspace: "bad",
            families: OVERLAPPING,
        };
        assert!(overlapping.validate().is_err());
        let rest_not_last = KeyspaceLayout {
            keyspace: "bad",
            families: REST_NOT_LAST,
        };
        assert!(rest_not_last.validate().is_err());
    }
}
