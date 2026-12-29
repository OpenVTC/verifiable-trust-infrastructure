//! A test relying party that links an incoming identity to an existing account
//! by email: the account-takeover shape the provider must never feed (note
//! §3.5 "Why no verified email"). It is deliberately careless.

use std::collections::HashMap;

use serde_json::Value;

/// What a sign-in did.
#[derive(Debug, PartialEq, Eq)]
pub enum Entered {
    /// An existing account, matched by a recorded (issuer, `sub`) link.
    ByLink(u32),
    /// An existing account, matched by email: the takeover.
    ByEmail(u32),
    /// A new account, made on first sign-in.
    Created(u32),
}

/// The app: accounts with an email each, and (issuer, `sub`) links an
/// administrator added.
pub struct RelyingParty {
    /// Match on an address only when `email_verified` is `true` (an app that is
    /// careful about it). Otherwise match on any `email` claim.
    pub require_verified: bool,
    accounts: Vec<(u32, String)>,
    links: HashMap<(String, String), u32>,
}

impl RelyingParty {
    pub fn new(require_verified: bool) -> Self {
        Self {
            require_verified,
            accounts: Vec::new(),
            links: HashMap::new(),
        }
    }

    /// An existing account with `email`.
    pub fn add_account(&mut self, email: &str) -> u32 {
        let id = self.accounts.len() as u32 + 1;
        self.accounts.push((id, email.to_string()));
        id
    }

    /// The administrator's action: connect (`iss`, `sub`) to `account`.
    pub fn link(&mut self, iss: &str, sub: &str, account: u32) {
        self.links.insert((iss.into(), sub.into()), account);
    }

    /// How many accounts exist.
    pub fn accounts(&self) -> usize {
        self.accounts.len()
    }

    /// Sign in from an ID token's claims.
    pub fn sign_in(&mut self, claims: &Value) -> Entered {
        let iss = claims["iss"].as_str().unwrap_or_default();
        let sub = claims["sub"].as_str().unwrap_or_default();
        if let Some(id) = self.links.get(&(iss.to_string(), sub.to_string())) {
            return Entered::ByLink(*id);
        }
        let email = claims.get("email").and_then(Value::as_str);
        let verified = claims.get("email_verified") == Some(&Value::Bool(true));
        if let Some(email) = email
            && (verified || !self.require_verified)
            && let Some((id, _)) = self
                .accounts
                .iter()
                .find(|(_, e)| e.eq_ignore_ascii_case(email))
        {
            return Entered::ByEmail(*id);
        }
        let id = self.accounts.len() as u32 + 1;
        self.accounts
            .push((id, email.unwrap_or("(no email)").to_string()));
        self.links.insert((iss.into(), sub.into()), id);
        Entered::Created(id)
    }
}
