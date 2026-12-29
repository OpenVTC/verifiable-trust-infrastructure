//! A minimal, bounded DER reader for the extension values attestation
//! certificates carry (the FIDO AAGUID extension, Android's key description,
//! Apple's nonce) and the TPM subject alternative name.
//!
//! Certificates themselves are parsed by `x509-parser`; this reads only the
//! small structures inside extension values, which that crate leaves as
//! bytes. It accepts DER's definite lengths only (an indefinite length is
//! refused), lengths of up to four bytes, and tag numbers of up to four
//! base-128 bytes — and never reads past the slice it is given.

/// A tag's class (X.690 §8.1.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// One TLV: its tag and its content octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
    pub value: &'a [u8],
}

/// Universal tag numbers used here.
pub(crate) const INTEGER: u32 = 2;
pub(crate) const OCTET_STRING: u32 = 4;
pub(crate) const OID: u32 = 6;
pub(crate) const ENUMERATED: u32 = 10;
pub(crate) const SEQUENCE: u32 = 16;
pub(crate) const SET: u32 = 17;

/// Read one TLV from the front of `input`; returns it and what follows.
pub(crate) fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&first, mut rest) = input.split_first()?;
    let class = match first >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::Context,
        _ => Class::Private,
    };
    let constructed = first & 0x20 != 0;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        // High tag number form: base-128, at most four bytes, minimal.
        number = 0;
        for i in 0..4 {
            let (&b, r) = rest.split_first()?;
            rest = r;
            if i == 0 && b == 0x80 {
                return None;
            }
            number = (number << 7) | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
            if i == 3 {
                return None;
            }
        }
        if number < 0x1f {
            return None;
        }
    }
    let (&lb, mut rest) = rest.split_first()?;
    let len = if lb < 0x80 {
        usize::from(lb)
    } else {
        let n = usize::from(lb & 0x7f);
        // 0x80 is the indefinite length, which DER forbids.
        if n == 0 || n > 4 {
            return None;
        }
        let (bytes, r) = (rest.get(..n)?, rest.get(n..)?);
        rest = r;
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        if len < 0x80 {
            return None;
        }
        len
    };
    let value = rest.get(..len)?;
    Some((
        Tlv {
            class,
            constructed,
            number,
            value,
        },
        rest.get(len..)?,
    ))
}

/// Read exactly one TLV filling `input`.
pub(crate) fn read_exact(input: &[u8]) -> Option<Tlv<'_>> {
    match read(input)? {
        (tlv, []) => Some(tlv),
        _ => None,
    }
}

/// The elements of a constructed value, in order. At most `max` are read.
pub(crate) fn elements(mut value: &[u8], max: usize) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !value.is_empty() {
        if out.len() == max {
            return None;
        }
        let (tlv, rest) = read(value)?;
        out.push(tlv);
        value = rest;
    }
    Some(out)
}

impl Tlv<'_> {
    /// Whether this is the universal tag `number`.
    pub fn is_universal(&self, number: u32) -> bool {
        self.class == Class::Universal && self.number == number
    }

    /// A small non-negative INTEGER or ENUMERATED value.
    pub fn small_uint(&self) -> Option<u64> {
        if !(self.is_universal(INTEGER) || self.is_universal(ENUMERATED)) {
            return None;
        }
        let v = self.value;
        if v.is_empty() || v.len() > 9 || v[0] & 0x80 != 0 {
            return None;
        }
        let v = if v.len() == 9 {
            if v[0] != 0 {
                return None;
            }
            &v[1..]
        } else {
            v
        };
        Some(v.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }
}

/// The DER content octets of an OBJECT IDENTIFIER given as arcs (for
/// comparison with a parsed [`Tlv::value`]).
pub(crate) fn oid_bytes(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    if arcs.len() < 2 {
        return out;
    }
    let mut push = |mut n: u64| {
        let mut tmp = vec![(n & 0x7f) as u8];
        n >>= 7;
        while n > 0 {
            tmp.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_forms() {
        let (t, rest) = read(&[0x04, 0x02, 0xaa, 0xbb, 0x05, 0x00]).unwrap();
        assert!(t.is_universal(OCTET_STRING));
        assert_eq!(t.value, &[0xaa, 0xbb]);
        assert_eq!(rest, &[0x05, 0x00]);
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend(std::iter::repeat_n(7u8, 0x80));
        assert_eq!(read_exact(&long).unwrap().value.len(), 0x80);
    }

    #[test]
    fn refuses_non_der_lengths_and_overruns() {
        // Indefinite length.
        assert!(read(&[0x30, 0x80, 0x00, 0x00]).is_none());
        // Long form for a short length.
        assert!(read(&[0x04, 0x81, 0x01, 0x00]).is_none());
        // Leading zero in a long length.
        assert!(read(&[0x04, 0x82, 0x00, 0x81]).is_none());
        // Length beyond the input.
        assert!(read(&[0x04, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x00]).is_none());
        // Five length bytes.
        assert!(read(&[0x04, 0x85, 1, 0, 0, 0, 0]).is_none());
        assert!(read(&[]).is_none());
    }

    #[test]
    fn reads_high_tag_numbers() {
        // [600] EXPLICIT NULL: 0xbf 0x84 0x58 …
        let b = [0xbf, 0x84, 0x58, 0x02, 0x05, 0x00];
        let t = read_exact(&b).unwrap();
        assert_eq!(
            (t.class, t.constructed, t.number),
            (Class::Context, true, 600)
        );
        // A high-tag form for a low number is not DER.
        assert!(read(&[0x9f, 0x05, 0x00]).is_none());
        // Five tag-number bytes.
        assert!(read(&[0x9f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00]).is_none());
    }

    #[test]
    fn small_uints() {
        assert_eq!(
            read_exact(&[0x02, 0x01, 0x05]).unwrap().small_uint(),
            Some(5)
        );
        assert_eq!(read_exact(&[0x02, 0x01, 0x85]).unwrap().small_uint(), None);
        assert_eq!(
            read_exact(&[0x0a, 0x02, 0x00, 0x85]).unwrap().small_uint(),
            Some(0x85)
        );
    }

    #[test]
    fn encodes_oids() {
        assert_eq!(
            oid_bytes(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4]),
            [0x2b, 6, 1, 4, 1, 0x82, 0xe5, 0x1c, 1, 1, 4]
        );
    }

    #[test]
    fn element_cap() {
        let b = [0x05, 0x00, 0x05, 0x00, 0x05, 0x00];
        assert_eq!(elements(&b, 3).unwrap().len(), 3);
        assert!(elements(&b, 2).is_none());
    }

    #[test]
    fn never_panics() {
        let seeds: [&[u8]; 3] = [
            &[0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0x00],
            &[0xbf, 0x84, 0x58, 0x02, 0x05, 0x00],
            &[0x04, 0x81, 0x80],
        ];
        for s in seeds {
            for i in 0..=s.len() {
                let _ = read(&s[..i]);
                for x in [0u8, 0x1f, 0x80, 0x84, 0xff] {
                    let mut m = s.to_vec();
                    if i < m.len() {
                        m[i] = x;
                    }
                    let _ = read(&m);
                    let _ = elements(&m, 8);
                }
            }
        }
    }
}
