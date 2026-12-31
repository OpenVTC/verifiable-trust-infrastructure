//! `pnm messaging console` — operate an Affinidi messaging mediator as a DID
//! this VTA manages.
//!
//! The console (`affinidi-messaging-mediator-tui`) authenticates to the
//! mediator, signs Trust Tasks and decrypts the mediator's replies, so it needs
//! the DID's private keys for the length of the session. The VTA has no remote
//! key-agreement operation, so the keys are **exported** — and per
//! VTI-VTA-003 that export is gated by `KeyExport` (a capability distinct
//! from using the key) and audited: each key goes through
//! `keys/export-secret`, never the context secrets bundle. Only the keys that
//! are verification methods of the DID are exported, the secrets live in this
//! process's memory only (zeroised on drop, never logged or written), and they
//! are gone when the console closes.
//!
//! The pnm session's own `did:key` is also offered: its key is already this
//! client's (VTI-CLT-002), so using it exports nothing.
//!
//! The VTA is needed only until the console has its identity and the names for
//! its address book. pnm's own mediator session is closed then, before the
//! console connects ([`connect`]): a mediator keeps one live session per DID,
//! so a console left open for hours would otherwise fight every other `pnm`
//! command for it. Only a console opened *as* the pnm session still does.

use affinidi_messaging_mediator_admin::{
    AddressBook, ConsoleError, Identity, IdentityChoice, IdentitySource, MediatorConsole,
};
use affinidi_messaging_mediator_tui::{App, default_address_book_path};
use affinidi_secrets_resolver::secrets::Secret;
use async_trait::async_trait;
use ratatui::DefaultTerminal;
use vta_cli_common::render::shown;
use vta_sdk::client::VtaClient;
use vta_sdk::did_secrets::select_secret_kid;

use affinidi_messaging_mediator_admin::account_hash;
use affinidi_messaging_mediator_admin::specs::account::{self, update::v0_2::AccountType};

use crate::cli::{GrantRole, MessagingCommands};

/// The `IdentitySource` id for pnm's own session identity.
const SESSION_CHOICE: &str = "pnm-session";

pub(crate) async fn run(
    client: &VtaClient,
    keyring_key: &str,
    mediator_hint: Option<&str>,
    command: MessagingCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        MessagingCommands::Grant {
            target,
            role,
            context,
            did,
            mediator,
            as_session,
        } => {
            if !target.starts_with("did:") {
                return Err(format!("{target} is not a DID").into());
            }
            let source = VtaIdentitySource {
                client,
                keyring_key: keyring_key.to_string(),
            };
            let choices = source.list().await?;
            let choice = choose(
                &choices,
                context.as_deref(),
                did.as_deref(),
                as_session,
                mediator.as_deref().or(mediator_hint),
                &mut Star::none(),
                None,
            )?;
            eprintln!("connecting to the mediator as {} …", choice_line(&choice));
            let console = connect(&source, &choice, mediator.as_deref(), mediator_hint).await?;
            if !console.capabilities().mediator_wide {
                return Err(format!(
                    "{} is a {:?} account at {}, and only an administrator can give an \
                     account a role. Act as the mediator's administrator (its admin_did).",
                    console.did(),
                    console.mode(),
                    console.mediator_did()
                )
                .into());
            }
            let hash = account_hash(&target);
            let updated = console
                .update_account(Some(hash.clone()), Some(account_type(role)), None, None)
                .await?;
            // Report what the mediator recorded, not what was asked: a
            // mediator that ignored the role would otherwise read as success.
            let recorded = serde_json::to_value(updated.account_type)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "unknown".into());
            println!("{target}");
            println!("  account {hash}");
            println!("  at      {}", shown(console.mediator_did()));
            println!("  is now  {recorded}");
            if recorded != grant_role_wire(role) {
                return Err(format!(
                    "the mediator recorded {recorded}, not {} — nothing else was changed",
                    grant_role_wire(role)
                )
                .into());
            }
            Ok(())
        }
        MessagingCommands::Admit {
            target,
            context,
            did,
            mediator,
        } => {
            let target = match target {
                Some(did) if did.starts_with("did:") => did,
                Some(other) => return Err(format!("{other} is not a DID").into()),
                None => crate::auth::parked_upgrade_did(keyring_key).ok_or(
                    "no `pnm auth upgrade-pq` is waiting for its identity to be registered; \
                     name the DID to register",
                )?,
            };
            let own = crate::auth::loaded_session(keyring_key)
                .ok_or("this pnm has no session")?
                .client_did;
            let source = VtaIdentitySource {
                client,
                keyring_key: keyring_key.to_string(),
            };
            // Two different identities: pnm's own DID (`own`, what the upgrade
            // replaces) and the mediator's administrator, which only acts
            // here. pnm's own is never offered as the administrator.
            let choices = without_session(source.list().await?, &own);
            let choice = choose(
                &choices,
                context.as_deref(),
                did.as_deref(),
                false,
                mediator.as_deref().or(mediator_hint),
                &mut Star::none(),
                None,
            )?;
            eprintln!("connecting to the mediator as {} …", choice_line(&choice));
            let console = connect(&source, &choice, mediator.as_deref(), mediator_hint).await?;
            if !console.capabilities().mediator_wide {
                return Err(format!(
                    "{} is a {:?} account at {}, and only an administrator can register an \
                     account. Act as the mediator's administrator (its admin_did).",
                    console.did(),
                    console.mode(),
                    console.mediator_did()
                )
                .into());
            }
            let current = console
                .account_of(Some(account_hash(&own)))
                .await
                .map_err(|e| format!("reading this pnm's current account: {e}"))?;
            let hash = account_hash(&target);
            let added = console
                .add_account(
                    hash.clone(),
                    account::add::v0_2::AccountType::Standard,
                    Some(same_acl(&current.acl)?),
                )
                .await;
            let already = match added {
                Ok(_) => false,
                Err(ConsoleError::Refused { code, .. }) if code.ends_with(":alreadyExists") => true,
                Err(e) => return Err(e.into()),
            };
            println!("account {hash}");
            println!("  at {}", shown(console.mediator_did()));
            if already {
                println!("  was already registered; its permissions were not changed");
            } else {
                println!("  registered, with the permissions of this pnm's current account");
            }
            Ok(())
        }
        MessagingCommands::Console {
            context,
            did,
            mediator,
            as_session,
        } => {
            let source = VtaIdentitySource {
                client,
                keyring_key: keyring_key.to_string(),
            };
            // One full screen from the identity list to the console: the
            // picker, the "connecting" line and the console share it, so the
            // shell never shows through between them.
            let mut screen = ConsoleScreen::open()?;
            screen.status("loading the identities this VTA holds …");
            // The star is read beside the identity list, so it costs no
            // extra round trip; failing to read it only means no default.
            let (choices, mut star) = tokio::join!(source.list(), Star::read(client, keyring_key));
            let choices = choices?;
            let chosen = choose(
                &choices,
                context.as_deref(),
                did.as_deref(),
                as_session,
                mediator.as_deref().or(mediator_hint),
                &mut star,
                Some(&mut screen.terminal),
            );
            // Saved whatever the choice: a star set before Esc still counts.
            // Logged rather than printed: the screen is the console's.
            if let Err(e) = star.save(client).await {
                tracing::warn!("could not save the starred identity: {e}");
            }
            let choice = chosen?;
            screen.status(&format!(
                "connecting to the mediator as {} …",
                choice_line(&choice)
            ));

            // The console's address book, with every DID this VTA can name
            // filled in (not saved: the VTA stays the source of those names,
            // and a name saved by hand wins).
            let book_path = default_address_book_path();
            let mut book = match &book_path {
                Some(path) => AddressBook::load(path)
                    .map_err(|e| format!("address book {}: {e}", path.display()))?,
                None => AddressBook::new(),
            };
            seed_address_book(client, &choices, &mut book).await;

            // The VTA is not used past this point: `connect` closes pnm's
            // session with it.
            let console = connect(&source, &choice, mediator.as_deref(), mediator_hint).await?;

            let result = App::new(console)
                .with_address_book(book, book_path)
                .with_logs(crate::LOGS.clone())
                .run(&mut screen.terminal)
                .await;
            drop(screen);
            Ok(result?)
        }
    }
}

/// The terminal `pnm messaging console` holds from its identity list to the
/// console's exit: raw mode, the alternate screen, bracketed paste (a pasted
/// DID arrives whole) and log lines kept for the console's log view rather
/// than drawn over the screen. Dropping it gives the terminal back, however
/// the command ends.
struct ConsoleScreen {
    terminal: DefaultTerminal,
    _logs: affinidi_messaging_mediator_tui::logs::CaptureGuard,
}

impl ConsoleScreen {
    fn open() -> Result<Self, Box<dyn std::error::Error>> {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Err(crate::picker::PickError::NotATerminal.into());
        }
        let mut screen = Self {
            _logs: crate::LOGS.hold(),
            terminal: ratatui::init(),
        };
        let _ = ratatui::crossterm::execute!(
            std::io::stdout(),
            ratatui::crossterm::event::EnableBracketedPaste
        );
        crate::picker::clear_screen(&mut screen.terminal)?;
        Ok(screen)
    }

    fn status(&mut self, message: &str) {
        crate::picker::show_status(&mut self.terminal, "pnm messaging console", message);
    }
}

impl Drop for ConsoleScreen {
    fn drop(&mut self) {
        let _ = ratatui::crossterm::execute!(
            std::io::stdout(),
            ratatui::crossterm::event::DisableBracketedPaste
        );
        ratatui::restore();
    }
}

/// Connect to the mediator as `choice`: to `mediator` when given, else the
/// one in the DID's document, else the mediator this pnm is configured with.
///
/// Loads the identity from the VTA, then **closes the VTA client's session**
/// before connecting (module docs), so nothing after this may use the client.
/// Closing it first also keeps a console opened as the pnm session from
/// competing with this process's own session for that DID.
async fn connect(
    source: &VtaIdentitySource<'_>,
    choice: &IdentityChoice,
    mediator: Option<&str>,
    mediator_hint: Option<&str>,
) -> Result<MediatorConsole, Box<dyn std::error::Error>> {
    let mut identity = source.load(choice).await?;
    identity.mediator_did = mediator.map(str::to_string);
    source.client.shutdown().await;
    match MediatorConsole::connect(identity.clone()).await {
        // No mediator given and none in the DID document: fall back to the
        // mediator this pnm is configured with.
        Err(ConsoleError::NoMediator(_)) if mediator.is_none() && mediator_hint.is_some() => {
            identity.mediator_did = mediator_hint.map(str::to_string);
            Ok(MediatorConsole::connect(identity).await?)
        }
        other => Ok(other?),
    }
}

/// The identities that may act as a mediator's administrator: `choices` less
/// pnm's own session and any entry holding its DID.
fn without_session(choices: Vec<IdentityChoice>, own: &str) -> Vec<IdentityChoice> {
    choices
        .into_iter()
        .filter(|c| c.id != SESSION_CHOICE && c.did.as_deref() != Some(own))
        .collect()
}

/// The permissions of an existing account, as `messaging/account/add` takes
/// them. The two tasks generate the same ACL shape as separate types.
fn same_acl(
    acl: &account::get::v0_2::MediatorAcl,
) -> Result<account::add::v0_2::MediatorAcl, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(acl)?)
}

fn account_type(role: GrantRole) -> AccountType {
    match role {
        GrantRole::Admin => AccountType::Admin,
        GrantRole::Standard => AccountType::Standard,
    }
}

/// The wire spelling the mediator reports a role in.
fn grant_role_wire(role: GrantRole) -> &'static str {
    match role {
        GrantRole::Admin => "admin",
        GrantRole::Standard => "standard",
    }
}

/// Pick the identity: `--as-session`; else the DIDs `--context` and `--did`
/// narrow to; else every context DID. One candidate is taken, several are
/// asked about, in the order [`arrange`] gives them for `mediator` (the DID
/// the console will connect to, when known).
fn choose(
    choices: &[IdentityChoice],
    context: Option<&str>,
    did: Option<&str>,
    as_session: bool,
    mediator: Option<&str>,
    star: &mut Star,
    terminal: Option<&mut DefaultTerminal>,
) -> Result<IdentityChoice, Box<dyn std::error::Error>> {
    let choices = choices.to_vec();
    if as_session {
        return first(
            narrow(&choices, Some(SESSION_CHOICE), None),
            SESSION_CHOICE,
            None,
        );
    }
    let candidates = narrow(&choices, context, did);
    match candidates.len() {
        0 => first(candidates, context.unwrap_or("any context"), did),
        1 => Ok(candidates[0].clone()),
        // Asked about only when nothing narrowed the choice: the whole list,
        // pnm's own session included.
        _ if context.is_none() && did.is_none() => ask(&choices, mediator, star, terminal),
        _ => ask(
            &candidates.into_iter().cloned().collect::<Vec<_>>(),
            mediator,
            star,
            terminal,
        ),
    }
}

/// The choices in `context` (or any, the session aside) that are `did` (or
/// any DID).
fn narrow<'a>(
    choices: &'a [IdentityChoice],
    context: Option<&str>,
    did: Option<&str>,
) -> Vec<&'a IdentityChoice> {
    choices
        .iter()
        .filter(|c| match context {
            Some(context) => c.id == context,
            None => c.id != SESSION_CHOICE,
        })
        .filter(|c| did.is_none() || c.did.as_deref() == did)
        .collect()
}

fn first(
    candidates: Vec<&IdentityChoice>,
    context: &str,
    did: Option<&str>,
) -> Result<IdentityChoice, Box<dyn std::error::Error>> {
    candidates.first().map(|c| (*c).clone()).ok_or_else(|| {
        let what = match did {
            Some(did) => format!("{did} in {context}"),
            None => format!("'{context}'"),
        };
        format!(
            "no usable identity {what}: it must be a DID whose keys are in a context you may \
             act in, or --as-session"
        )
        .into()
    })
}

/// Where a choice is listed, in this order. Which DID is the mediator's
/// administrator (its `admin_did`) is in the mediator's own configuration and
/// nothing pnm can read says it, so [`Group::Admin`] is a guess, kept simple:
///
/// - **likely mediator admins**: a DID whose last path segment is `admin`
///   (`did:webvh:…:example.com:admin`), or any DID in the mediator's context —
///   the context holding the mediator's own DID (`--mediator`, else pnm's
///   configured mediator) — since a VTA that runs a mediator keeps its admin
///   there;
/// - **contexts**: every other context DID, each context's own DID first;
/// - **this pnm session**: pnm's own DID;
/// - **rooms and groups**: per-resource DIDs — those with a `room-dids` or
///   `group-dids` path segment, or in a context whose id ends `/rooms` or
///   `/groups`. Last whatever else they match: there are many, and they are
///   rarely what a console is opened as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    Admin,
    Context,
    Session,
    Resource,
}

impl Group {
    fn of(c: &IdentityChoice, mediator_context: Option<&str>) -> Self {
        let did = c.did.as_deref().unwrap_or_default();
        let segments = || did.split(':').skip(3);
        if c.id == SESSION_CHOICE {
            Group::Session
        } else if segments().any(|s| s == "room-dids" || s == "group-dids")
            || c.id.ends_with("/rooms")
            || c.id.ends_with("/groups")
        {
            Group::Resource
        } else if segments().last() == Some("admin") || mediator_context == Some(c.id.as_str()) {
            Group::Admin
        } else {
            Group::Context
        }
    }

    fn title(self) -> &'static str {
        match self {
            Group::Admin => "likely mediator admins",
            Group::Context => "contexts",
            Group::Session => "this pnm session (interrupts other pnm commands while open)",
            Group::Resource => "rooms and groups (per-resource DIDs)",
        }
    }
}

/// `choices` in the order they are offered, each with its [`Group`]: by
/// group, and in their own order within one. `mediator` is the mediator's DID
/// when known; the context holding it is the mediator's.
fn arrange(choices: &[IdentityChoice], mediator: Option<&str>) -> Vec<(IdentityChoice, Group)> {
    let mediator_context = mediator.and_then(|m| {
        choices
            .iter()
            .find(|c| c.id != SESSION_CHOICE && c.did.as_deref() == Some(m))
            .map(|c| c.id.as_str())
    });
    let mut arranged: Vec<(IdentityChoice, Group)> = choices
        .iter()
        .map(|c| (c.clone(), Group::of(c, mediator_context)))
        .collect();
    // Stable: the order within a group is the list's own.
    arranged.sort_by_key(|(_, g)| *g);
    arranged
}

/// What the context column shows for a choice.
fn context_column(c: &IdentityChoice) -> &str {
    if c.id == SESSION_CHOICE {
        "pnm's own key"
    } else {
        &c.id
    }
}

/// The longest DID a row shows whole; a longer one keeps its start (the
/// method) and its end (the host and path that tell DIDs apart).
const DID_COLUMN: usize = 48;

/// `did` cut to [`DID_COLUMN`] characters with `…` in the middle.
fn short_did(did: &str) -> String {
    let len = did.chars().count();
    if len <= DID_COLUMN {
        return did.to_string();
    }
    let head = (DID_COLUMN - 1) / 2;
    let tail = DID_COLUMN - 1 - head;
    let start: String = did.chars().take(head).collect();
    let end: String = did.chars().skip(len - tail).collect();
    format!("{start}…{end}")
}

/// One choice as one line: `label · context · DID`, the DID shortened. Used
/// where a choice is named in passing, such as "connecting as …".
fn choice_line(c: &IdentityChoice) -> String {
    let did = c.did.as_deref().map(short_did).unwrap_or_default();
    format!("{} · {} · {did}", c.label, context_column(c))
}

/// The picker's rows for `arranged`: every row `label · context · DID`, the
/// first two padded to a common width (up to a cap, so one long name does not
/// push every DID off screen), the DID shortened; the full DID is still
/// searched. Each row is in its group's section.
fn choice_items(arranged: &[(IdentityChoice, Group)]) -> Vec<crate::picker::Item> {
    const CAP: usize = 32;
    let width = |f: &dyn Fn(&IdentityChoice) -> usize| {
        arranged
            .iter()
            .map(|(c, _)| f(c))
            .max()
            .unwrap_or(0)
            .min(CAP)
    };
    let label_w = width(&|c| c.label.chars().count());
    let context_w = width(&|c| context_column(c).chars().count());
    arranged
        .iter()
        .map(|(c, group)| {
            let did = c.did.as_deref().unwrap_or_default();
            crate::picker::Item {
                text: format!(
                    "{:<label_w$} · {:<context_w$} · {}",
                    c.label,
                    context_column(c),
                    short_did(did)
                ),
                hidden: did.to_string(),
                section: Some(group.title().to_string()),
            }
        })
        .collect()
}

fn ask(
    choices: &[IdentityChoice],
    mediator: Option<&str>,
    star: &mut Star,
    terminal: Option<&mut DefaultTerminal>,
) -> Result<IdentityChoice, Box<dyn std::error::Error>> {
    const PROMPT: &str = "Open the mediator console as";
    let arranged = arrange(choices, mediator);
    let items = choice_items(&arranged);
    let choices: Vec<IdentityChoice> = arranged.into_iter().map(|(c, _)| c).collect();
    let starred = star.position_in(&choices);
    let picked = match terminal {
        Some(terminal) => crate::picker::pick_on(terminal, PROMPT, &items, 0, starred),
        None => crate::picker::pick(PROMPT, &items, 0, starred),
    };
    star.set(picked.starred.and_then(|i| choices[i].did.clone()));
    Ok(choices[picked.choice?].clone())
}

/// The app-state namespace pnm keeps its console settings in.
const STAR_NAMESPACE: &str = "pnm-console";

/// The identity a user starred in the picker: the default the next time the
/// console opens. Kept on the VTA in app-state, under
/// `pnm-console` / `star/<the pnm session's DID>`, so two operators sharing a
/// context each keep their own. Never stops the console opening: a read that
/// fails is no star, and a write that fails is a warning.
struct Star {
    /// Where it is kept: `None` when there is nowhere to keep it.
    at: Option<(String, String)>,
    /// The starred DID as read.
    read: Option<String>,
    /// The record version read (`Some(0)`: none yet), for the write's
    /// precondition. `None` when the read failed, so nothing is written.
    version: Option<u64>,
    /// The starred DID now.
    now: Option<String>,
}

impl Star {
    /// No star, and nowhere to keep one.
    fn none() -> Self {
        Star {
            at: None,
            read: None,
            version: None,
            now: None,
        }
    }

    /// Read the session's star. It is kept in the context with the
    /// lexicographically first id among those this session may act in: one
    /// the session can always reach, chosen the same way every time.
    async fn read(client: &VtaClient, keyring_key: &str) -> Self {
        let Some(session) = crate::auth::loaded_session(keyring_key) else {
            return Star::none();
        };
        let Ok(contexts) = client.list_contexts().await else {
            return Star::none();
        };
        let Some(context) = star_context(contexts.contexts.iter().map(|c| c.id.as_str())) else {
            return Star::none();
        };
        let key = format!("star/{}", session.client_did);
        let (read, version) = match client
            .app_state_get(&context, STAR_NAMESPACE, &key, false)
            .await
        {
            Ok(reply) => {
                let record = &reply["record"];
                (
                    record["value"]["did"].as_str().map(str::to_string),
                    record["version"].as_u64(),
                )
            }
            Err(vta_sdk::error::VtaError::Rejected { code, .. }) if code.ends_with(":notFound") => {
                (None, Some(0))
            }
            Err(_) => (None, None),
        };
        Star {
            at: Some((context, key)),
            now: read.clone(),
            read,
            version,
        }
    }

    /// Where the starred DID is among `choices`; `None` when it is not there
    /// (removed, or out of reach), which is ignored.
    fn position_in(&self, choices: &[IdentityChoice]) -> Option<usize> {
        let did = self.now.as_deref()?;
        choices.iter().position(|c| c.did.as_deref() == Some(did))
    }

    fn set(&mut self, did: Option<String>) {
        self.now = did;
    }

    /// Write the star back if it changed. A version conflict means another
    /// pnm changed it meanwhile: theirs is newer, so it stands, unretried.
    async fn save(&self, client: &VtaClient) -> Result<(), String> {
        if self.now == self.read {
            return Ok(());
        }
        let (Some((context, key)), Some(version)) = (&self.at, self.version) else {
            return Err("the star could not be read, so it was not overwritten".into());
        };
        let value = serde_json::json!({ "did": self.now });
        match client
            .app_state_put(context, STAR_NAMESPACE, key, value, Some(version))
            .await
        {
            Ok(_) => Ok(()),
            Err(vta_sdk::error::VtaError::Rejected { code, .. })
                if code.ends_with(":versionConflict") =>
            {
                Err("another pnm changed it meanwhile; theirs was kept".into())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The context the star is kept in: the first context id in byte order.
fn star_context<'a>(ids: impl Iterator<Item = &'a str>) -> Option<String> {
    ids.min().map(str::to_string)
}

/// Name every DID this VTA can tell us about, for the console's address book.
/// Later sources override earlier ones for the same DID, so they go from the
/// least specific to the most:
///
/// 1. ACL entries: who may use this VTA, by their label (or role);
/// 2. webvh DIDs the VTA hosts, as `context · mnemonic`;
/// 3. the DIDs of this session's contexts (the console's identity choices), by
///    context name;
/// 4. the VTA itself and this pnm session.
///
/// A source this session may not read (ACLs need an admin) is skipped: naming
/// is a convenience and must never stop the console opening.
async fn seed_address_book(client: &VtaClient, choices: &[IdentityChoice], book: &mut AddressBook) {
    if let Ok(acl) = client.list_acl(None).await {
        for entry in acl.entries {
            let name = entry
                .label
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| format!("{} (VTA access)", entry.role));
            book.know(&entry.did, &name);
        }
    }

    let context_names: std::collections::HashMap<String, String> = client
        .list_contexts()
        .await
        .map(|r| r.contexts.into_iter().map(|c| (c.id, c.name)).collect())
        .unwrap_or_default();
    // Every method's identities, named by their context — and told apart by the
    // VTA's own label, or a did:webvh's hosting path, where it has one.
    if let Ok(dids) = client
        .list_dids(&vta_sdk::client::DidListFilter::default())
        .await
    {
        for summary in dids {
            let v = serde_json::to_value(&summary).unwrap_or_default();
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let ctx = s("contextId");
            let context = context_names.get(&ctx).cloned().unwrap_or(ctx);
            let tag = Some(s("label"))
                .filter(|l| !l.trim().is_empty())
                .or_else(|| {
                    v.pointer("/methodDetails/webvh/mnemonic")
                        .and_then(|m| m.as_str())
                        .filter(|m| !m.trim().is_empty())
                        .map(str::to_string)
                });
            let name = match tag {
                Some(tag) => format!("{context} · {tag}"),
                None => context,
            };
            book.know(&s("did"), &name);
        }
    }

    for (did, name) in choice_names(choices) {
        book.know(&did, &name);
    }
    if let Some(vta) = client.vta_did() {
        book.know(vta, "VTA");
    }
}

/// A name for each identity choice's DID: its context's name, told apart by
/// the DID's last segment when a context holds several; `pnm session` for the
/// session's own `did:key`.
fn choice_names(choices: &[IdentityChoice]) -> Vec<(String, String)> {
    let mut per_label: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for c in choices {
        *per_label.entry(c.label.as_str()).or_default() += 1;
    }
    choices
        .iter()
        .filter_map(|c| {
            let did = c.did.clone()?;
            let name = if c.id == SESSION_CHOICE {
                "pnm session".to_string()
            } else if per_label.get(c.label.as_str()).copied().unwrap_or(0) > 1 {
                let tail = did.rsplit(':').next().unwrap_or(&did);
                let tail: String = tail.chars().take(16).collect();
                format!("{} · {tail}", c.label)
            } else {
                c.label.clone()
            };
            Some((did, name))
        })
        .collect()
}

/// The DIDs this pnm session may act as: every DID whose keys are in a
/// context it can see (a context's own DID first), and the session's own
/// `did:key`. Each choice's `id` is its context.
struct VtaIdentitySource<'a> {
    client: &'a VtaClient,
    keyring_key: String,
}

#[async_trait]
impl IdentitySource for VtaIdentitySource<'_> {
    async fn list(&self) -> affinidi_messaging_mediator_admin::Result<Vec<IdentityChoice>> {
        let contexts = self
            .client
            .list_contexts()
            .await
            .map_err(|e| ConsoleError::Identity(format!("listing contexts: {e}")))?;
        let mut choices = Vec::new();
        for c in contexts.contexts {
            for did in self.context_dids(&c.id, c.did.as_deref()).await? {
                choices.push(IdentityChoice {
                    id: c.id.clone(),
                    label: c.name.clone(),
                    // The DID is its own field: the picker shows it beside
                    // the context, the same way for every choice.
                    detail: Some(format!("context {}", c.id)),
                    did: Some(did),
                });
            }
        }
        if let Some(session) = crate::auth::loaded_session(&self.keyring_key) {
            choices.push(IdentityChoice {
                id: SESSION_CHOICE.into(),
                label: "this pnm session".into(),
                detail: Some(session.client_did.clone()),
                did: Some(session.client_did),
            });
        }
        Ok(choices)
    }

    async fn load(
        &self,
        choice: &IdentityChoice,
    ) -> affinidi_messaging_mediator_admin::Result<Identity> {
        if choice.id == SESSION_CHOICE {
            return self.session_identity();
        }
        let did = choice
            .did
            .clone()
            .ok_or_else(|| ConsoleError::Identity(format!("context {} has no DID", choice.id)))?;
        let secrets = self.export_did_keys(&choice.id, &did).await?;
        Ok(Identity {
            alias: choice.label.clone(),
            did,
            secrets,
            mediator_did: None,
        })
    }
}

impl VtaIdentitySource<'_> {
    /// The DIDs whose keys are in `context_id`, read from the key records
    /// alone (nothing is exported): `primary`, the context's own DID, first
    /// when its keys are there, then the rest in order.
    async fn context_dids(
        &self,
        context_id: &str,
        primary: Option<&str>,
    ) -> affinidi_messaging_mediator_admin::Result<Vec<String>> {
        let mut dids = std::collections::BTreeSet::new();
        for key in self.active_keys(context_id).await? {
            if let Some(did) = key_did(&key.key_id, key.label.as_deref()) {
                dids.insert(did);
            }
        }
        Ok(order_dids(dids, primary))
    }

    /// Export the DID's verification-method keys one at a time through
    /// `keys/export-secret` (KeyExport-gated, audited — VTI-VTA-003). Keys in
    /// the context that are not verification methods of the DID are never
    /// exported, nor are its update keys (`#pre-rotation-<n>`): the console
    /// signs messages, not the DID's log.
    async fn export_did_keys(
        &self,
        context_id: &str,
        did: &str,
    ) -> affinidi_messaging_mediator_admin::Result<Vec<Secret>> {
        let mut secrets = Vec::new();
        let keys = self.active_keys(context_id).await?;
        for key in &keys {
            if key.effective_purpose() == Some(vta_sdk::keys::KeyPurpose::DidUpdate) {
                continue;
            }
            // Decided from the key record alone, before anything is exported.
            let Some(kid) = select_secret_kid(did, &key.key_id, key.label.as_deref()) else {
                continue;
            };
            if key.exportable == Some(false) {
                return Err(ConsoleError::Identity(format!(
                    "{kid} is marked non-exportable; the console needs this DID's keys to \
                     sign and decrypt, and the VTA has no remote key agreement"
                )));
            }
            let exported = self
                .client
                .get_key_secret(vta_sdk::keys::KeyRef::with_owner(
                    &key.key_id,
                    key.owner.as_deref(),
                ))
                .await
                .map_err(|e| {
                    ConsoleError::Identity(format!(
                        "exporting {kid} (needs the KeyExport capability): {e}"
                    ))
                })?;
            // By the exported key's type, so the `mlkem768x25519` TSP key of a
            // `hybrid` DID — a bare seed, no multicodec — loads too.
            let mut secret = vta_sdk::did_key::secret_from_key_response(&exported)
                .map_err(|e| ConsoleError::Identity(format!("{kid}: {e}")))?;
            secret.id = kid;
            secrets.push(secret);
        }
        if secrets.is_empty() {
            return Err(ConsoleError::Identity(format!(
                "no keys of {did} were found in context {context_id}"
            )));
        }
        Ok(secrets)
    }

    /// Every active key record in `context_id`, paged to the end.
    async fn active_keys(
        &self,
        context_id: &str,
    ) -> affinidi_messaging_mediator_admin::Result<Vec<vta_sdk::keys::KeyRecord>> {
        self.client
            .list_all_keys(Some("active"), Some(context_id))
            .await
            .map_err(|e| ConsoleError::Identity(format!("listing keys of {context_id}: {e}")))
    }

    /// pnm's own identity, from the keyring — a `did:key`, or the
    /// post-quantum did:peer `pnm auth upgrade-pq` moved it to. Nothing leaves
    /// the VTA.
    fn session_identity(&self) -> affinidi_messaging_mediator_admin::Result<Identity> {
        let session = crate::auth::loaded_session(&self.keyring_key)
            .ok_or_else(|| ConsoleError::Identity("no pnm session — run `pnm setup`".into()))?;
        let secrets = crate::auth::store()
            .messaging_secrets(&self.keyring_key)
            .ok_or_else(|| ConsoleError::Identity("no pnm session — run `pnm setup`".into()))?
            .map_err(|e| ConsoleError::Identity(e.to_string()))?;
        Ok(Identity {
            alias: "this pnm session".into(),
            did: session.client_did,
            secrets,
            mediator_did: None,
        })
    }
}

/// The DID a key record belongs to: the part of its verification-method id
/// before `#`, by the same rule [`select_secret_kid`] uses to pick the kid.
fn key_did(key_id: &str, label: Option<&str>) -> Option<String> {
    let vm_id =
        |s: &str| s.starts_with("did:") && s.contains('#') && !s.chars().any(char::is_whitespace);
    let id = if vm_id(key_id) {
        key_id
    } else {
        label.filter(|l| vm_id(l))?
    };
    let did = id.split('#').next()?;
    select_secret_kid(did, key_id, label).map(|_| did.to_string())
}

/// `primary` first when present, then the others in order.
fn order_dids(mut dids: std::collections::BTreeSet<String>, primary: Option<&str>) -> Vec<String> {
    let mut ordered = Vec::with_capacity(dids.len());
    if let Some(primary) = primary
        && dids.remove(primary)
    {
        ordered.push(primary.to_string());
    }
    ordered.extend(dids);
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `admit` gives the new account what the current one has, refusals
    /// included: a dropped `false` would fall back to the mediator's default.
    #[test]
    fn an_admitted_account_gets_the_current_accounts_permissions() {
        let wire = serde_json::json!({
            "accessListMode": "explicitDeny",
            "local": true,
            "sendMessages": true,
            "receiveMessages": true,
            "sendForwarded": true,
            "receiveForwarded": true,
            "anonReceive": false,
            "blocked": false,
        });
        let current = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(same_acl(&current).unwrap()).unwrap(),
            wire
        );
    }

    fn choice(id: &str) -> IdentityChoice {
        IdentityChoice {
            id: id.into(),
            label: id.into(),
            did: Some(format!("did:example:{id}")),
            detail: None,
        }
    }

    fn in_context(id: &str, did: &str) -> IdentityChoice {
        IdentityChoice {
            did: Some(did.into()),
            ..choice(id)
        }
    }

    /// pnm's own DID and the mediator's administrator are two identities:
    /// `admit` registers the first and never acts as it.
    #[test]
    fn admit_never_offers_pnms_own_identity_as_the_administrator() {
        let own = "did:key:z6MkPnm";
        let left = without_session(
            vec![
                in_context(SESSION_CHOICE, own),
                in_context("elsewhere", own),
                in_context("mediator", "did:webvh:QmS:example.com:admin"),
            ],
            own,
        );
        assert_eq!(left.len(), 1);
        assert_eq!(
            left[0].did.as_deref(),
            Some("did:webvh:QmS:example.com:admin")
        );
    }

    const ROOM: &str =
        "did:webvh:QmScidScidScidScidScidScidScid:rooms.example.com:room-dids:0f3a9c";

    #[test]
    fn every_row_has_one_layout() {
        let arranged = vec![
            (
                IdentityChoice {
                    label: "Admin".into(),
                    detail: Some("context admin".into()),
                    ..in_context("admin", "did:webvh:Qm:ex.com:admin")
                },
                Group::Admin,
            ),
            (
                IdentityChoice {
                    label: "Verifiable Data Rooms".into(),
                    // A detail that carries the DID changes nothing.
                    detail: Some(format!("{ROOM} — context vdr/rooms")),
                    ..in_context("vdr/rooms", ROOM)
                },
                Group::Resource,
            ),
            (choice(SESSION_CHOICE), Group::Session),
        ];
        let items = choice_items(&arranged);
        let texts: Vec<&str> = items.iter().map(|i| i.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Admin                 · admin         · did:webvh:Qm:ex.com:admin",
                "Verifiable Data Rooms · vdr/rooms     · did:webvh:QmScidScidSci…ple.com:room-dids:0f3a9c",
                "pnm-session           · pnm's own key · did:example:pnm-session",
            ]
        );
        // Every row is three columns, its DID last, shown once.
        for (item, (c, _)) in items.iter().zip(&arranged) {
            assert_eq!(item.text.matches(" · ").count(), 2, "{}", item.text);
            assert_eq!(item.hidden, c.did.clone().unwrap());
        }
        assert_eq!(items[0].section.as_deref(), Some(Group::Admin.title()));
    }

    #[test]
    fn a_long_did_is_shortened_in_the_middle_and_still_found_whole() {
        assert_eq!(short_did("did:key:z6Mkshort"), "did:key:z6Mkshort");
        let short = short_did(ROOM);
        assert_eq!(short.chars().count(), DID_COLUMN);
        assert!(short.starts_with("did:webvh:QmScid") && short.ends_with("room-dids:0f3a9c"));
        assert!(!short.contains(ROOM));
        let items = choice_items(&[(in_context("vdr/rooms", ROOM), Group::Resource)]);
        // The middle of the DID is not shown, yet the search finds it, and the
        // whole DID too.
        let middle = "scidscidscidscidscidscid:rooms";
        assert!(!items[0].text.to_lowercase().contains(middle));
        assert_eq!(crate::picker::filter(&items, middle), [0]);
        assert_eq!(crate::picker::filter(&items, ROOM), [0]);
        assert!(crate::picker::filter(&items, "not-there").is_empty());
        assert_eq!(
            choice_line(&in_context("vdr/rooms", ROOM)),
            format!("vdr/rooms · vdr/rooms · {short}")
        );
    }

    #[test]
    fn admins_come_first_and_rooms_and_groups_last() {
        let choices = vec![
            in_context("vdr/rooms", ROOM),
            in_context("prohuman/groups", "did:webvh:Qm:ex.com:groups:7"),
            in_context("prohuman", "did:webvh:Qm:ex.com:group-dids:8"),
            choice(SESSION_CHOICE),
            in_context("billing", "did:webvh:Qm:ex.com:billing"),
            in_context("ops", "did:webvh:Qm:ex.com:admin"),
            in_context("mediator", "did:webvh:Qm:med.example.com"),
            in_context("mediator", "did:webvh:Qm:med.example.com:operator"),
            in_context("payments", "did:webvh:Qm:ex.com:payments"),
        ];
        let order = |mediator| {
            arrange(&choices, mediator)
                .into_iter()
                .map(|(c, g)| (c.did.unwrap(), g))
                .collect::<Vec<_>>()
        };
        let session = format!("did:example:{SESSION_CHOICE}");
        let expect = |rows: &[(&str, Group)]| {
            rows.iter()
                .map(|(d, g)| (d.to_string(), *g))
                .collect::<Vec<_>>()
        };
        // With the mediator's DID known, its whole context is a likely admin.
        assert_eq!(
            order(Some("did:webvh:Qm:med.example.com")),
            expect(&[
                ("did:webvh:Qm:ex.com:admin", Group::Admin),
                ("did:webvh:Qm:med.example.com", Group::Admin),
                ("did:webvh:Qm:med.example.com:operator", Group::Admin),
                ("did:webvh:Qm:ex.com:billing", Group::Context),
                ("did:webvh:Qm:ex.com:payments", Group::Context),
                (&session, Group::Session),
                (ROOM, Group::Resource),
                ("did:webvh:Qm:ex.com:groups:7", Group::Resource),
                ("did:webvh:Qm:ex.com:group-dids:8", Group::Resource),
            ])
        );
        // Without it, only a DID ending `:admin` is.
        assert_eq!(
            order(None),
            expect(&[
                ("did:webvh:Qm:ex.com:admin", Group::Admin),
                ("did:webvh:Qm:ex.com:billing", Group::Context),
                ("did:webvh:Qm:med.example.com", Group::Context),
                ("did:webvh:Qm:med.example.com:operator", Group::Context),
                ("did:webvh:Qm:ex.com:payments", Group::Context),
                (&session, Group::Session),
                (ROOM, Group::Resource),
                ("did:webvh:Qm:ex.com:groups:7", Group::Resource),
                ("did:webvh:Qm:ex.com:group-dids:8", Group::Resource),
            ])
        );
        // `admin` as the method-specific id or the host is not a path segment.
        assert_eq!(
            Group::of(&in_context("x", "did:web:admin"), None),
            Group::Context
        );
    }

    #[test]
    fn the_star_is_found_in_the_arranged_order() {
        // The star is pinned by the picker, so arranging must not lose it.
        let choices = vec![
            in_context("vdr/rooms", ROOM),
            in_context("ops", "did:webvh:Qm:ex.com:admin"),
        ];
        let arranged: Vec<IdentityChoice> = arrange(&choices, None)
            .into_iter()
            .map(|(c, _)| c)
            .collect();
        let mut star = Star::none();
        star.set(Some(ROOM.into()));
        assert_eq!(star.position_in(&arranged), Some(1));
    }

    #[test]
    fn the_star_lives_in_the_first_context_by_id() {
        assert_eq!(
            star_context(["zeta", "alpha", "mid"].into_iter()).as_deref(),
            Some("alpha")
        );
        assert_eq!(star_context(std::iter::empty()), None);
    }

    #[test]
    fn a_star_that_is_gone_is_ignored() {
        let choices = vec![choice("a"), choice("b")];
        let mut star = Star::none();
        assert_eq!(star.position_in(&choices), None);
        star.set(Some("did:example:b".into()));
        assert_eq!(star.position_in(&choices), Some(1));
        star.set(Some("did:example:gone".into()));
        assert_eq!(star.position_in(&choices), None);
    }

    #[test]
    fn a_grant_never_names_root_admin() {
        // The two roles a grant offers map to exactly the two account types
        // they say, and rootAdmin is not reachable from this command at all.
        assert_eq!(account_type(GrantRole::Admin), AccountType::Admin);
        assert_eq!(account_type(GrantRole::Standard), AccountType::Standard);
        for role in [GrantRole::Admin, GrantRole::Standard] {
            assert_eq!(
                serde_json::to_value(account_type(role)).unwrap(),
                serde_json::Value::String(grant_role_wire(role).into())
            );
        }
    }

    #[test]
    fn a_named_context_or_the_session_is_picked_by_id() {
        let choices = vec![choice("ctx-a"), choice(SESSION_CHOICE)];
        assert_eq!(narrow(&choices, Some("ctx-a"), None)[0].id, "ctx-a");
        assert_eq!(
            narrow(&choices, Some(SESSION_CHOICE), None)[0].id,
            SESSION_CHOICE
        );
        // Unnarrowed, the session is not a context candidate.
        assert_eq!(narrow(&choices, None, None).len(), 1);
    }

    #[test]
    fn identity_choices_are_named_by_context_and_told_apart() {
        let choices = vec![
            IdentityChoice {
                label: "billing".into(),
                ..in_context("ctx-a", "did:webvh:Qm:ex.com:billing")
            },
            IdentityChoice {
                label: "shared".into(),
                ..in_context("ctx-b", "did:webvh:Qm:ex.com:one")
            },
            IdentityChoice {
                label: "shared".into(),
                ..in_context("ctx-b", "did:webvh:Qm:ex.com:two")
            },
            choice(SESSION_CHOICE),
        ];
        let names: std::collections::HashMap<String, String> =
            choice_names(&choices).into_iter().collect();
        assert_eq!(names["did:webvh:Qm:ex.com:billing"], "billing");
        assert_eq!(names["did:webvh:Qm:ex.com:one"], "shared · one");
        assert_eq!(names["did:webvh:Qm:ex.com:two"], "shared · two");
        assert_eq!(
            names[&format!("did:example:{SESSION_CHOICE}")],
            "pnm session"
        );
    }

    #[test]
    fn a_did_picks_one_of_several_in_a_context() {
        let choices = vec![
            in_context("ctx-a", "did:example:one"),
            in_context("ctx-a", "did:example:two"),
            in_context("ctx-b", "did:example:three"),
        ];
        assert_eq!(narrow(&choices, Some("ctx-a"), None).len(), 2);
        let two = narrow(&choices, Some("ctx-a"), Some("did:example:two"));
        assert_eq!(two.len(), 1);
        assert_eq!(two[0].did.as_deref(), Some("did:example:two"));
        // --did alone finds it in whichever context holds it.
        assert_eq!(
            narrow(&choices, None, Some("did:example:three"))[0].id,
            "ctx-b"
        );
        assert!(narrow(&choices, Some("ctx-b"), Some("did:example:one")).is_empty());
    }

    #[test]
    fn an_unusable_context_says_why() {
        let err = first(vec![], "ctx-b", None).unwrap_err().to_string();
        assert!(
            err.contains("ctx-b") && err.contains("--as-session"),
            "{err}"
        );
        let err = first(vec![], "ctx-b", Some("did:example:x"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("did:example:x in ctx-b"), "{err}");
    }

    #[test]
    fn a_key_belongs_to_the_did_its_id_or_label_names() {
        assert_eq!(
            key_did("did:webvh:Qm:ex.com#key-0", None).as_deref(),
            Some("did:webvh:Qm:ex.com")
        );
        // A bare key id with a verification-method label.
        assert_eq!(
            key_did("z6Mkabc", Some("did:peer:2.Vz#key-1")).as_deref(),
            Some("did:peer:2.Vz")
        );
        // A decorative label is not a verification-method id (PR #337).
        assert_eq!(key_did("z6Mkabc", Some("did:key:z6Mk signing key")), None);
        assert_eq!(key_did("z6Mkabc", None), None);
    }

    #[test]
    fn the_context_did_comes_first() {
        let dids: std::collections::BTreeSet<String> =
            ["did:a", "did:b", "did:c"].map(String::from).into();
        assert_eq!(
            order_dids(dids.clone(), Some("did:c")),
            ["did:c", "did:a", "did:b"]
        );
        assert_eq!(order_dids(dids.clone(), None), ["did:a", "did:b", "did:c"]);
        // A context DID with no keys in the context is not offered.
        assert_eq!(order_dids(dids, Some("did:z")), ["did:a", "did:b", "did:c"]);
    }
}
