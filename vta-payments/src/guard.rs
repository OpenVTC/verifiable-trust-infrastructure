//! The card-number guard.
//!
//! No VTI component holds a card number (payments.md §1). This is the check
//! that holds the rule at the boundary: everything an adapter returns, and
//! every error string a provider sends, is read here before it is stored,
//! logged or passed on. A hit refuses the value; it is never redacted and
//! kept.
//!
//! A card number is a run of 13 to 19 digits, optionally separated by single
//! spaces or dashes, whose length and leading digits match a card network and
//! which passes the Luhn check. Requiring the network's prefix and length is
//! what keeps a millisecond timestamp or an order number from tripping it one
//! time in ten.

use serde_json::Value;

/// A card number was found.
///
/// Carries where, never what: the value itself is not kept, so the error can
/// be logged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("card data found at {location}")]
pub struct CardDataFound {
    /// A JSON pointer to the value, or `text` for a bare string.
    pub location: String,
}

/// Refuses `text` if it contains a card number.
pub fn check_text(text: &str) -> Result<(), CardDataFound> {
    if contains_card_number(text) {
        Err(CardDataFound {
            location: "text".to_owned(),
        })
    } else {
        Ok(())
    }
}

/// Refuses `value` if any string, number or object key in it contains a card
/// number.
pub fn check_json(value: &Value) -> Result<(), CardDataFound> {
    walk(value, &mut String::new())
}

fn walk(value: &Value, path: &mut String) -> Result<(), CardDataFound> {
    let found = |path: &str| CardDataFound {
        location: if path.is_empty() {
            "/".to_owned()
        } else {
            path.to_owned()
        },
    };
    match value {
        Value::String(text) => {
            if contains_card_number(text) {
                return Err(found(path));
            }
        }
        Value::Number(number) => {
            if contains_card_number(&number.to_string()) {
                return Err(found(path));
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let len = path.len();
                path.push('/');
                path.push_str(&index.to_string());
                walk(item, path)?;
                path.truncate(len);
            }
        }
        Value::Object(fields) => {
            for (key, item) in fields {
                let len = path.len();
                path.push('/');
                // The pointer names the position, not the key: a key could be
                // the card number.
                if contains_card_number(key) {
                    path.push_str("(key)");
                    return Err(found(path));
                }
                path.push_str(key);
                walk(item, path)?;
                path.truncate(len);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
    Ok(())
}

/// Whether `text` contains a card number.
pub fn contains_card_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut digits: Vec<u8> = Vec::with_capacity(19);
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        // One maximal run: digits, with a single space or dash allowed
        // between two digits.
        digits.clear();
        while index < bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_digit() {
                digits.push(byte - b'0');
                index += 1;
            } else if (byte == b' ' || byte == b'-')
                && bytes.get(index + 1).is_some_and(u8::is_ascii_digit)
            {
                index += 1;
            } else {
                break;
            }
        }
        if is_card_number(&digits) {
            return true;
        }
    }
    false
}

fn is_card_number(digits: &[u8]) -> bool {
    network_matches(digits) && luhn(digits)
}

/// Whether the leading digits and the length are a card network's.
fn network_matches(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let prefix = |count: usize| {
        digits[..count]
            .iter()
            .fold(0u32, |acc, digit| acc * 10 + u32::from(*digit))
    };
    let two = prefix(2);
    let four = prefix(4);
    match digits[0] {
        // Visa.
        4 => matches!(len, 13 | 16 | 19),
        // Mastercard 51–55.
        5 if (51..=55).contains(&two) => len == 16,
        // Mastercard 2221–2720.
        2 if (2221..=2720).contains(&four) => len == 16,
        // American Express.
        3 if two == 34 || two == 37 => len == 15,
        // Diners Club.
        3 if two == 30 || two == 36 || two == 38 || two == 39 => (14..=19).contains(&len),
        // JCB.
        3 if (3528..=3589).contains(&four) => (16..=19).contains(&len),
        // Discover, UnionPay and the other 6-series networks.
        6 => (16..=19).contains(&len),
        _ => false,
    }
}

fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(position, digit)| {
            let digit = u32::from(*digit);
            if position % 2 == 1 {
                let doubled = digit * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                digit
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // The networks' published test numbers; none is a real card.
    const VISA: &str = "4242424242424242";
    const MASTERCARD: &str = "5555555555554444";
    const MASTERCARD_2: &str = "2223003122003222";
    const AMEX: &str = "378282246310005";
    const DISCOVER: &str = "6011111111111117";
    const DINERS: &str = "36227206271667";
    const JCB: &str = "3566002020360505";

    #[test]
    fn each_network_test_number_is_found() {
        for number in [VISA, MASTERCARD, MASTERCARD_2, AMEX, DISCOVER, DINERS, JCB] {
            assert!(contains_card_number(number), "{number}");
        }
    }

    #[test]
    fn a_number_is_found_with_spaces_or_dashes_and_inside_other_text() {
        assert!(contains_card_number("4242 4242 4242 4242"));
        assert!(contains_card_number("4242-4242-4242-4242"));
        assert!(contains_card_number("card=4242424242424242; declined"));
        assert!(contains_card_number("paid with 3782 822463 10005 today"));
    }

    #[test]
    fn identifiers_that_are_not_card_numbers_pass() {
        // A millisecond timestamp, a Luhn-valid number with no network
        // prefix, a number that fails Luhn, a long order number, a last-four.
        for text in [
            "1797247173000",
            "1234567812345670",
            "4242424242424241",
            "42424242424242424242424242",
            "4242",
            "pi_3Nq8aL2eZvKYlo2C1x9A7b",
            "spt_1Nq8aL2eZvKYlo2C",
            "2026-12-15T10:00:00Z",
            "+1 415 555 0100",
        ] {
            assert!(!contains_card_number(text), "{text}");
        }
    }

    #[test]
    fn check_text_names_no_value() {
        let error = check_text("number 4242424242424242").unwrap_err();
        assert_eq!(error.location, "text");
        assert!(!error.to_string().contains("4242"));
    }

    #[test]
    fn check_json_finds_a_number_in_a_string_a_number_and_a_key() {
        let in_string = json!({"error": {"message": ["ok", "bad 4242 4242 4242 4242"]}});
        assert_eq!(
            check_json(&in_string).unwrap_err().location,
            "/error/message/1"
        );

        let as_number = json!({"ref": 4242424242424242u64});
        assert_eq!(check_json(&as_number).unwrap_err().location, "/ref");

        let as_key = json!({"outer": {"4242424242424242": true}});
        let error = check_json(&as_key).unwrap_err();
        assert_eq!(error.location, "/outer/(key)");
        assert!(!error.to_string().contains("4242"));
    }

    #[test]
    fn check_json_passes_an_ordinary_provider_answer() {
        let answer = json!({
            "id": "spt_1Nq8aL2eZvKYlo2C",
            "created": 1797247173u64,
            "card": {"brand": "visa", "last4": "4242"},
            "usage_limits": {"max_amount": 1250, "currency": "usd"}
        });
        assert_eq!(check_json(&answer), Ok(()));
    }
}
