# OpenVTC's OAuth clients for calendar connectors

The VTA ships built-in OAuth clients for Google Calendar and Microsoft Graph so a principal can
connect a calendar by signing in, with nothing for an operator to register
([Calendar connectors](../02-vta/calendar.md#built-in-clients-signing-in-with-nothing-to-register)).
This page is the **maintainers' checklist** for registering those clients, getting them verified,
and putting their ids into the VTA. Operators who register their own clients follow
[Operator setup](../02-vta/calendar.md#operator-setup) instead.

Until this is done the built-in table is empty and Google and Microsoft are offered only through
an operator's own clients.

## What the VTA asks for

| Provider | Scopes | What the VTA does with them |
|---|---|---|
| Google | `https://www.googleapis.com/auth/calendar.app.created` | Creates one calendar of its own and writes the principal's events into it: busy blocks or titles and times, per community. It sees only calendars it created. |
| Google | `https://www.googleapis.com/auth/calendar.freebusy` | Reads free/busy intervals from the calendars the principal names. No titles, places or attendees. |
| Microsoft | `Calendars.ReadWrite`, `offline_access` (delegated) | Creates and writes its own calendar; reads start, end and free/busy status of the principal's other calendars. Microsoft has no narrower calendar scope — the connect flow says so. |

What the VTA **never** writes or keeps: access details, registrants, answers, receipts,
descriptions, places, attendees, identifiers. Credentials stay encrypted in the VTA, are never
logged, and are left out of backups. The privacy policy (below) must say exactly this.

## Google Cloud

1. **Project.** Create a Google Cloud project owned by an OpenVTC organisation account (not a
   personal one), with at least two owners.
2. **API.** Enable the *Google Calendar API*.
3. **Consent screen** (*Google Auth Platform → Branding / Audience / Data access*):
   - User type **External**.
   - App name, support email, logo, **homepage** and **privacy policy** URLs on a domain OpenVTC
     has verified in Google Search Console.
   - Scopes: `calendar.app.created` and `calendar.freebusy` only.
4. **Clients** (*Clients → Create client*):
   - **Desktop app** — for `pnm`'s loopback redirect (`http://127.0.0.1:<port>/…`, any port).
     Google issues a client secret with it; for an installed application it is not confidential
     (RFC 8252 §8.5) and ships in the VTA's source.
   - **Web application** — for the browser extension, authorised redirect URI
     `https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors` (check the id against
     the Chrome Web Store item id first). **Decide before shipping it:** Google treats a Web
     client's secret as confidential, and the VTA redeems the code with it, so a built-in Web
     client publishes that secret in open source. If that is not acceptable, do not add it — the
     extension then signs in to Google through an operator's own Web client, while `pnm` uses the
     built-in Desktop client.
5. **Publish** the app (*Audience → Publish app*). Do not leave it in *Testing*: Google expires
   refresh tokens after 7 days for an app in testing.
6. **Verification** (required for sensitive scopes before the 100-user cap is lifted and the
   "unverified app" screen goes away):
   - verified domain for the homepage and privacy-policy URLs;
   - a privacy policy describing exactly what the table above says the VTA reads, writes and keeps;
   - a justification for each scope (why `calendar.app.created` rather than `calendar`, why
     `calendar.freebusy`);
   - a demo video showing the consent screen, a connect from `pnm` (and from the extension, if its
     Web client ships), the VTA's own calendar appearing, and removal.

## Microsoft Entra ID

1. **Registration** (*Entra ID → App registrations → New registration*) in an OpenVTC tenant:
   supported account types **Accounts in any organisational directory and personal Microsoft
   accounts** (multi-tenant + personal, for `tenant = "common"`).
2. **Platforms** (*Authentication*):
   - *Mobile and desktop applications* with redirect `http://localhost` (loopback ports are
     matched loosely) — for `pnm`;
   - *Single-page application* with redirect
     `https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors` — for the extension.
   - **Allow public client flows: Yes.** No client secret is created: both are public clients
     using PKCE.
3. **API permissions:** Microsoft Graph, *Delegated*: `Calendars.ReadWrite` and `offline_access`.
   No admin consent is required for these.
4. **Branding & properties:** name, logo, homepage, terms and privacy-policy URLs.
5. **Publisher verification:** link the app to OpenVTC's verified Microsoft Partner Network ID so
   the consent screen shows a verified publisher (unverified multi-tenant apps are blocked from
   user consent in many tenants).

## Putting the ids in the VTA

One reviewed change to [`vta-config/src/builtin_oauth_clients.rs`](../../vta-config/src/builtin_oauth_clients.rs):
replace the empty `OPENVTC` table at the bottom of the file with the entries its doc comment
shows —

```rust
pub const OPENVTC: BuiltinClients = BuiltinClients {
    google: &[
        BuiltinClient::new("<desktop-client-id>.apps.googleusercontent.com", &[LOOPBACK_REDIRECT])
            .with_secret("<installed-application secret>"),
        // Only if the Web client's secret may be published (Google step 4):
        // BuiltinClient::new("<web-client-id>.apps.googleusercontent.com", &[EXTENSION_REDIRECT])
        //     .with_secret("<web client secret>"),
    ],
    microsoft: &[
        BuiltinClient::new("<application-id>", &[LOOPBACK_REDIRECT, EXTENSION_REDIRECT])
            .with_tenant("common"),
    ],
};
```

Nothing else changes: the merge, the redirect selection, the switch and the attestation view are
already wired. The test `built_in_clients_follow_the_operators_and_can_be_turned_off` asserts the
shipped table is empty — update that assertion in the same change.

## Ownership and rotation

- **Owners:** at least two OpenVTC maintainers own the Google project and the Entra registration;
  record them in the change that fills the table.
- **Rotating a client:** add the new client to the table **beside** the old one and release it;
  connectors record the client they were made with, so they keep refreshing with the old one until
  they reconnect. Remove the old entry (and delete it at the provider) only after a deprecation
  release, since a removed client strands the connectors still using it.
- **A compromised Web-client secret** (if one ships): rotate it at Google at once and release; a
  Desktop client's secret is not confidential and needs no emergency rotation.
- **Verification** is re-done by Google when scopes, branding or the privacy policy change.
