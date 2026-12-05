//! Bounded CBOR reading for authenticator output.
//!
//! Authenticator output is untrusted input, and a CBOR header can declare a
//! length of 2^64 in nine bytes. Before any item is handed to `ciborium`,
//! [`item_len`] walks it and checks that every length it declares fits in the
//! bytes actually present and that nesting stays shallow. Only the bytes of
//! that one item are then decoded, so the decoder can neither over-allocate
//! nor recurse deeply, and the caller learns exactly where the item ends —
//! which is how the attested credential data's COSE key and the extensions
//! map that may follow it are told apart (WebAuthn L3 §6.5.1).
//!
//! Indefinite-length items are refused: CTAP2 requires authenticators to emit
//! definite lengths ("CTAP2 canonical CBOR encoding form").

use ciborium::Value;

/// Deepest nesting accepted. A COSE key is one map deep and an attestation
/// object three (its `attStmt` holds an array of certificates).
pub(crate) const MAX_DEPTH: usize = 8;

/// Most entries a map may have. The largest map an authenticator sends here
/// is an RSA `COSE_Key` or an attestation statement — a handful of entries;
/// the cap keeps the duplicate-key check ([`map_entries`]) cheap whatever
/// the input.
pub(crate) const MAX_MAP_ENTRIES: usize = 32;

/// Why a CBOR item could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CborError {
    /// Ran out of bytes inside an item.
    Truncated,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// An indefinite length, a reserved additional-information value, or a
    /// map of more than [`MAX_MAP_ENTRIES`] entries.
    Unsupported,
    /// `ciborium` refused bytes the scan accepted.
    Decode,
}

fn header(bytes: &[u8], at: usize) -> Result<(u8, u64, usize), CborError> {
    let b = *bytes.get(at).ok_or(CborError::Truncated)?;
    let major = b >> 5;
    let info = b & 0x1f;
    let (arg, n) = match info {
        0..=23 => (u64::from(info), 0usize),
        24 => (
            u64::from(*bytes.get(at + 1).ok_or(CborError::Truncated)?),
            1,
        ),
        25..=27 => {
            let n = 1usize << (info - 24);
            let end = at.checked_add(1 + n).ok_or(CborError::Truncated)?;
            let s = bytes.get(at + 1..end).ok_or(CborError::Truncated)?;
            (s.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)), n)
        }
        // 28–30 reserved; 31 indefinite length (or `break`).
        _ => return Err(CborError::Unsupported),
    };
    Ok((major, arg, 1 + n))
}

/// The length in bytes of the CBOR item that starts `bytes`.
pub(crate) fn item_len(bytes: &[u8]) -> Result<usize, CborError> {
    scan(bytes, 0, 0)
}

fn scan(bytes: &[u8], at: usize, depth: usize) -> Result<usize, CborError> {
    if depth > MAX_DEPTH {
        return Err(CborError::TooDeep);
    }
    let (major, arg, hlen) = header(bytes, at)?;
    let mut pos = at.checked_add(hlen).ok_or(CborError::Truncated)?;
    match major {
        // Unsigned, negative integer; simple values and floats carry their
        // payload in the header argument bytes already counted.
        0 | 1 | 7 => {}
        // Byte and text strings: the declared length must be present.
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
            let end = pos.checked_add(len).ok_or(CborError::Truncated)?;
            if end > bytes.len() {
                return Err(CborError::Truncated);
            }
            pos = end;
        }
        // Arrays and maps: each element needs at least one byte, so a count
        // larger than what is left is refused before looping over it.
        4 | 5 => {
            let per = if major == 5 { 2 } else { 1 };
            let count = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
            if major == 5 && count > MAX_MAP_ENTRIES {
                return Err(CborError::Unsupported);
            }
            let items = count.checked_mul(per).ok_or(CborError::Truncated)?;
            if items > bytes.len().saturating_sub(pos) {
                return Err(CborError::Truncated);
            }
            for _ in 0..items {
                pos = scan(bytes, pos, depth + 1)?;
            }
        }
        // Tag: one item follows.
        6 => pos = scan(bytes, pos, depth + 1)?,
        _ => return Err(CborError::Unsupported),
    }
    Ok(pos)
}

/// Decode the single CBOR item at the start of `bytes`, returning it and the
/// number of bytes it took.
pub(crate) fn read_item(bytes: &[u8]) -> Result<(Value, usize), CborError> {
    let len = item_len(bytes)?;
    let item = bytes.get(..len).ok_or(CborError::Truncated)?;
    let value: Value = ciborium::from_reader(item).map_err(|_| CborError::Decode)?;
    Ok((value, len))
}

/// Decode `bytes` as exactly one CBOR item, with nothing after it.
pub(crate) fn read_exact(bytes: &[u8]) -> Result<Value, CborError> {
    let (value, len) = read_item(bytes)?;
    if len != bytes.len() {
        return Err(CborError::Decode);
    }
    Ok(value)
}

/// An integer CBOR value as `i64`, if it is one that fits.
pub(crate) fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i64::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

/// The entries of a map, refusing duplicate keys (RFC 8949 §5.6: a map with
/// duplicate keys is not valid, and two readers may pick different values).
pub(crate) fn map_entries(v: &Value) -> Option<&[(Value, Value)]> {
    let Value::Map(entries) = v else {
        return None;
    };
    if entries.len() > MAX_MAP_ENTRIES {
        return None;
    }
    for (i, (k, _)) in entries.iter().enumerate() {
        if entries[..i].iter().any(|(k2, _)| k2 == k) {
            return None;
        }
    }
    Some(entries)
}

/// The value under the text key `key` in a map's entries.
pub(crate) fn get_text<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
        .map(|(_, v)| v)
}

/// The value under the integer key `key` in a map's entries.
pub(crate) fn get_int(entries: &[(Value, Value)], key: i64) -> Option<&Value> {
    entries
        .iter()
        .find(|(k, _)| as_i64(k) == Some(key))
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    #[test]
    fn measures_an_item_and_ignores_what_follows() {
        let mut b = enc(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Bytes(vec![7; 40]),
        )]));
        let n = b.len();
        b.extend_from_slice(&[0xa0, 0xff]);
        assert_eq!(item_len(&b).unwrap(), n);
        let (_, len) = read_item(&b).unwrap();
        assert_eq!(len, n);
        assert!(read_exact(&b).is_err());
    }

    #[test]
    fn refuses_a_declared_length_beyond_the_input() {
        // Byte string claiming 2^63 bytes.
        let b = [0x5b, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2];
        assert_eq!(item_len(&b), Err(CborError::Truncated));
        // Array claiming u64::MAX elements.
        let b = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(item_len(&b), Err(CborError::Truncated));
        // Map claiming 2^62 entries: refused (over the entry cap) without
        // count * 2 overflowing into success.
        let b = [0xbb, 0x40, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(item_len(&b), Err(CborError::Unsupported));
        // A map within the cap claiming more entries than there are bytes.
        let b = [0xb8, 0x20, 0x01];
        assert_eq!(item_len(&b), Err(CborError::Truncated));
    }

    #[test]
    fn refuses_deep_nesting_and_indefinite_lengths() {
        let deep = [vec![0x81u8; 64], vec![0x00]].concat();
        assert_eq!(item_len(&deep), Err(CborError::TooDeep));
        assert_eq!(item_len(&[0x9f, 0x01, 0xff]), Err(CborError::Unsupported));
        assert_eq!(
            item_len(&[0x5f, 0x41, 0x00, 0xff]),
            Err(CborError::Unsupported)
        );
        assert_eq!(item_len(&[0x1c]), Err(CborError::Unsupported));
    }

    #[test]
    fn refuses_empty_and_truncated_input() {
        assert_eq!(item_len(&[]), Err(CborError::Truncated));
        assert_eq!(item_len(&[0x19, 0x01]), Err(CborError::Truncated));
        assert_eq!(item_len(&[0xa1, 0x01]), Err(CborError::Truncated));
    }

    #[test]
    fn duplicate_map_keys_are_refused() {
        let v = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer(1.into()), Value::Integer(2.into())),
        ]);
        assert!(map_entries(&v).is_none());
    }

    /// Every prefix and every single-byte corruption of a real item is
    /// either read or refused — never a panic.
    #[test]
    fn never_panics_on_mutations() {
        let b = enc(&Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (
                Value::Text("attStmt".into()),
                Value::Array(vec![Value::Bytes(vec![1; 20])]),
            ),
            (Value::Text("authData".into()), Value::Bytes(vec![2; 60])),
        ]));
        for i in 0..b.len() {
            let _ = read_item(&b[..i]);
            for x in [0x00u8, 0x1b, 0x5b, 0x7f, 0x9f, 0xbb, 0xff] {
                let mut m = b.clone();
                m[i] = x;
                let _ = read_item(&m);
            }
        }
    }

    /// A map is capped, so a large one costs a scan of its header, not a
    /// quadratic duplicate-key check.
    #[test]
    fn a_map_over_the_cap_is_refused_quickly() {
        let at_cap = Value::Map(
            (0..MAX_MAP_ENTRIES as i64)
                .map(|i| (Value::Integer(i.into()), Value::Null))
                .collect(),
        );
        assert!(read_exact(&enc(&at_cap)).is_ok());
        assert!(map_entries(&at_cap).is_some());

        let big = Value::Map(
            (0..20_000i64)
                .map(|i| (Value::Integer(i.into()), Value::Null))
                .collect(),
        );
        let bytes = enc(&big);
        let started = std::time::Instant::now();
        assert_eq!(item_len(&bytes), Err(CborError::Unsupported));
        assert!(map_entries(&big).is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(50));
    }
}
