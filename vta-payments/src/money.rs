//! Amounts of money: minor units, checked arithmetic, one currency at a time.

use serde::{Deserialize, Serialize};

/// Why a [`Money`] or [`Currency`] could not be made or combined.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MoneyError {
    /// The code is not 3 to 8 upper-case letters and digits starting with a
    /// letter.
    #[error("not a currency code")]
    InvalidCurrency,
    /// Two amounts in different currencies were combined.
    #[error("amounts are in different currencies")]
    CurrencyMismatch,
    /// The result does not fit.
    #[error("amount out of range")]
    Overflow,
}

/// A currency or asset code: an ISO 4217 code (`USD`) or a stablecoin's
/// symbol (`USDC`).
///
/// Three to eight upper-case ASCII letters and digits, starting with a
/// letter. Compared exactly; there is no conversion between currencies.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency(String);

impl Currency {
    /// Checks and wraps a code.
    pub fn new(code: &str) -> Result<Self, MoneyError> {
        let bytes = code.as_bytes();
        let shape = (3..=8).contains(&bytes.len())
            && bytes[0].is_ascii_uppercase()
            && bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if shape {
            Ok(Self(code.to_owned()))
        } else {
            Err(MoneyError::InvalidCurrency)
        }
    }

    /// The code.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Currency {
    type Error = MoneyError;
    fn try_from(code: String) -> Result<Self, Self::Error> {
        Self::new(&code)
    }
}

impl From<Currency> for String {
    fn from(currency: Currency) -> Self {
        currency.0
    }
}

/// An amount in a currency's smallest unit (cents for `USD`).
///
/// Never a float, never negative. Arithmetic is checked and refuses to mix
/// currencies.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Money {
    /// The amount in minor units.
    pub amount: u64,
    /// The currency.
    pub currency: Currency,
}

/// Currencies whose smallest unit is a hundredth, among those ISO 4217 lists.
const TWO_DECIMALS: &[&str] = &[
    "AED", "AUD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP", "HKD", "IDR", "ILS",
    "INR", "MXN", "MYR", "NOK", "NZD", "PHP", "PLN", "SAR", "SEK", "SGD", "THB", "TRY", "TWD",
    "USD", "ZAR",
];
/// Currencies with no smaller unit.
const NO_DECIMALS: &[&str] = &[
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF",
    "XOF", "XPF",
];
/// Currencies whose smallest unit is a thousandth.
const THREE_DECIMALS: &[&str] = &["BHD", "JOD", "KWD", "OMR", "TND"];

impl Money {
    /// An amount in minor units.
    pub fn new(amount: u64, currency: Currency) -> Self {
        Self { amount, currency }
    }

    /// The amount for a person to read: `12.50 USD`.
    ///
    /// Only a currency whose smallest unit this crate knows is shown with a
    /// decimal point. Any other is shown as a count of its smallest units,
    /// said as such: a guessed decimal place would show the wrong amount.
    pub fn shown(&self) -> String {
        let code = self.currency.as_str();
        let places = if TWO_DECIMALS.contains(&code) {
            2
        } else if THREE_DECIMALS.contains(&code) {
            3
        } else if NO_DECIMALS.contains(&code) {
            return format!("{} {code}", self.amount);
        } else {
            return format!("{} of the smallest unit of {code}", self.amount);
        };
        let unit = 10u64.pow(places);
        format!(
            "{}.{:0width$} {code}",
            self.amount / unit,
            self.amount % unit,
            width = places as usize
        )
    }

    /// The sum, in the same currency.
    pub fn checked_add(&self, other: &Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let amount = self
            .amount
            .checked_add(other.amount)
            .ok_or(MoneyError::Overflow)?;
        Ok(Money::new(amount, self.currency.clone()))
    }

    /// The difference, in the same currency; refuses to go below zero.
    pub fn checked_sub(&self, other: &Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let amount = self
            .amount
            .checked_sub(other.amount)
            .ok_or(MoneyError::Overflow)?;
        Ok(Money::new(amount, self.currency.clone()))
    }

    fn same_currency(&self, other: &Money) -> Result<(), MoneyError> {
        if self.currency == other.currency {
            Ok(())
        } else {
            Err(MoneyError::CurrencyMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usd(amount: u64) -> Money {
        Money::new(amount, Currency::new("USD").unwrap())
    }

    #[test]
    fn an_amount_is_shown_with_a_decimal_point_only_where_the_unit_is_known() {
        let of = |amount, code: &str| Money::new(amount, Currency::new(code).unwrap()).shown();
        assert_eq!(of(1_250, "USD"), "12.50 USD");
        assert_eq!(of(5, "EUR"), "0.05 EUR");
        assert_eq!(of(1_250, "JPY"), "1250 JPY");
        assert_eq!(of(1_250, "KWD"), "1.250 KWD");
        assert_eq!(of(1_250, "USDC"), "1250 of the smallest unit of USDC");
    }

    #[test]
    fn a_currency_code_is_upper_case_letters_and_digits_starting_with_a_letter() {
        assert!(Currency::new("USD").is_ok());
        assert!(Currency::new("USDC").is_ok());
        for bad in ["", "US", "usd", "1SD", "US D", "TOOLONGCODE", "US$"] {
            assert_eq!(
                Currency::new(bad),
                Err(MoneyError::InvalidCurrency),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_currency_that_is_not_a_code_does_not_deserialize() {
        assert!(serde_json::from_str::<Currency>("\"usd\"").is_err());
        assert_eq!(
            serde_json::from_str::<Currency>("\"EUR\"").unwrap(),
            Currency::new("EUR").unwrap()
        );
    }

    #[test]
    fn amounts_in_different_currencies_do_not_combine() {
        let eur = Money::new(1, Currency::new("EUR").unwrap());
        assert_eq!(usd(1).checked_add(&eur), Err(MoneyError::CurrencyMismatch));
        assert_eq!(usd(1).checked_sub(&eur), Err(MoneyError::CurrencyMismatch));
    }

    #[test]
    fn arithmetic_refuses_to_wrap_or_go_below_zero() {
        assert_eq!(
            usd(u64::MAX).checked_add(&usd(1)),
            Err(MoneyError::Overflow)
        );
        assert_eq!(usd(1).checked_sub(&usd(2)), Err(MoneyError::Overflow));
        assert_eq!(usd(5).checked_sub(&usd(2)), Ok(usd(3)));
    }
}
