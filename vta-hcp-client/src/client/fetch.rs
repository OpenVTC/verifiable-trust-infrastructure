//! A one-scan start, the client's side: the offer behind a code, the request
//! handed over when the person's VTA fetches it, and the grant the VTA pushes
//! once the person approves (`hcp/grants/fetch-request/0.1`,
//! `hcp/grants/issued/0.1`; see [`crate::one_scan`]).
//!
//! The pushed grant becomes an ordinary grant handle: [`HcpClient::query`],
//! [`HcpClient::read_grant`], [`HcpClient::relinquish`] and every other call
//! under a grant work on it as on one asked for with
//! [`HcpClient::request_access`].

use super::*;
use crate::one_scan::{self, FetchCode, LegB, MAX_PUSH_WAIT, NOT_OFFERED, Push};

/// How long one wait for a push sleeps before it looks at the clock again,
/// when nothing wakes it sooner.
const PUSH_POLL: Duration = Duration::from_secs(1);
/// What a refused push answering no offer of this client's says.
const UNKNOWN_REQUEST: &str = "hcp/grants/issued:unknownRequest";

/// A one-scan offer: the handle the grant will be held under, and the code to
/// show the person.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    /// The grant handle. [`GrantStatus::Offered`] until the grant is pushed.
    pub handle: String,
    /// The code: show [`FetchCode::link`] (and a QR code of it).
    pub code: FetchCode,
}

/// Where a pushed grant response belongs.
enum Target {
    /// An offer handed over at the instant given, with its request payload.
    Offer {
        handle: String,
        payload: Value,
        handed_over: chrono::DateTime<chrono::Utc>,
    },
    /// A grant already taken from an earlier push on the thread.
    Repeat { grant_id: Option<String> },
    /// Nothing of this client's waits on the thread.
    Unknown,
}

/// Where a fetched request id leads.
enum Found {
    /// Hand this request over now (the offer is marked handed over).
    HandOver {
        handle: String,
        thread: String,
        payload: Value,
    },
    /// Already handed over: a second fetch is not answered.
    Again,
    /// No open offer under the id.
    Nothing,
}

/// The thread a document's answer goes on: its `threadId`, or its `id` when
/// it starts one (SPEC §4.9).
fn thread_of(doc: &Value) -> String {
    doc.get("threadId")
        .or_else(|| doc.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

impl HcpClient {
    /// Offer `payload` (an `hcp/grants/request` payload, as for
    /// [`request_access`](Self::request_access)) by a one-scan code, open for
    /// `lifetime` (at most [`one_scan::MAX_CODE_LIFETIME`]). The client must
    /// run as a site identity ([`ClientSecrets::mint_site`](crate::ClientSecrets::mint_site)).
    ///
    /// The session to the mediator is opened first, so the VTA can reach the
    /// site as soon as the code is scanned; nothing is sent to the VTA. Then
    /// [`wait_for_pushed_grant`](Self::wait_for_pushed_grant).
    pub async fn offer_by_code(
        self: &Arc<Self>,
        payload: Value,
        label: &str,
        lifetime: Duration,
    ) -> Result<Offer, HcpError> {
        check_request(&payload)?;
        if !self.did.starts_with("did:peer:") {
            return Err(HcpError::Identity(format!(
                "a one-scan code names a did:peer site, and this client is {}; \
                 run it as ClientSecrets::mint_site",
                self.did
            )));
        }
        let code = FetchCode::new(&self.did, label, chrono::Utc::now(), lifetime)?;
        // A code too long to scan is refused before anything is opened.
        code.link()?;
        self.wire().await?;
        let thread = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let handle = format!("hcp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        {
            let mut state = self.state.lock().await;
            state.threads.insert(thread.clone());
            state.slots.insert(
                handle.clone(),
                Slot::Offered {
                    thread,
                    payload,
                    request_id: code.request_id.clone(),
                    expires_at: code.expires_at,
                    handed_over: None,
                },
            );
        }
        Ok(Offer { handle, code })
    }

    /// Wait, at most `max_wait` (capped at [`MAX_PUSH_WAIT`]), for the grant
    /// of a one-scan offer to be pushed. Answers the grant
    /// ([`GrantStatus::Granted`]); [`EndReason::CodeExpired`] when the code
    /// expired with no fetch; or [`GrantStatus::Offered`] when `max_wait`
    /// passed first — call again to keep waiting. A decline pushes nothing,
    /// so it shows as a wait that runs out. Nothing is sent: the push is the
    /// VTA's, and its listener takes it.
    pub async fn wait_for_pushed_grant(
        self: &Arc<Self>,
        handle: &str,
        max_wait: Duration,
    ) -> Result<GrantStatus, HcpError> {
        let deadline = Instant::now() + max_wait.min(MAX_PUSH_WAIT);
        loop {
            // Listen before looking, so a push taken in between is not missed.
            let notified = self.pushed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let now = chrono::Utc::now().timestamp();
            let expired = {
                let mut state = self.state.lock().await;
                match state.slots.get(handle) {
                    None => return Err(unknown_handle(handle)),
                    Some(Slot::Offered {
                        handed_over: None,
                        expires_at,
                        ..
                    }) if now >= *expires_at => {
                        let slot = Slot::Ended {
                            grant_id: None,
                            reason: EndReason::CodeExpired,
                        };
                        let status = describe(handle, &slot);
                        state.slots.insert(handle.to_string(), slot);
                        Some(status)
                    }
                    Some(slot @ Slot::Offered { .. }) => {
                        if Instant::now() >= deadline {
                            return Ok(describe(handle, slot));
                        }
                        None
                    }
                    Some(slot) => return Ok(describe(handle, slot)),
                }
            };
            if let Some(status) = expired {
                self.emit(HcpEvent::Ended {
                    handle: handle.to_string(),
                    grant_id: None,
                    reason: EndReason::CodeExpired,
                });
                return Ok(status);
            }
            let step = deadline
                .saturating_duration_since(Instant::now())
                .min(PUSH_POLL);
            let _ = tokio::time::timeout(step, notified).await;
        }
    }

    /// A fetch (leg B): checked, then answered with the offered request —
    /// once — or refused.
    pub(super) async fn on_fetch(self: &Arc<Self>, doc: Value, now: chrono::DateTime<chrono::Utc>) {
        let read =
            one_scan::read_leg_b(&doc, &self.did, &self.vta_did, now, self.resolver().await).await;
        let id = match read {
            LegB::Ignore(why) => {
                tracing::info!(why, "hcp client: a fetch was ignored");
                return;
            }
            LegB::Malformed => {
                self.refuse(
                    &doc,
                    "malformedRequest",
                    "The payload is not { requestId }.",
                    false,
                )
                .await;
                return;
            }
            LegB::Asks(id) => id,
        };
        let found = {
            let mut state = self.state.lock().await;
            let mut found = Found::Nothing;
            for (handle, slot) in state.slots.iter_mut() {
                let Slot::Offered {
                    thread,
                    payload,
                    request_id,
                    expires_at,
                    handed_over,
                } = slot
                else {
                    continue;
                };
                if !one_scan::same_id(request_id, &id) {
                    continue;
                }
                found = if handed_over.is_some() {
                    Found::Again
                } else if now.timestamp() >= *expires_at {
                    Found::Nothing
                } else {
                    // Marked before the answer goes, so it is handed over once.
                    *handed_over = Some(now);
                    Found::HandOver {
                        handle: handle.clone(),
                        thread: thread.clone(),
                        payload: payload.clone(),
                    }
                };
                break;
            }
            found
        };
        match found {
            Found::Nothing => {
                tracing::info!("hcp client: a fetch for no open offer was refused");
                self.refuse(&doc, "permissionDenied", NOT_OFFERED, true)
                    .await;
            }
            Found::Again => {
                tracing::info!("hcp client: a second fetch of a handed-over offer — not answered");
            }
            Found::HandOver {
                handle,
                thread,
                payload,
            } => self.hand_over(&doc, handle, thread, payload).await,
        }
    }

    /// Answer the fetch `leg_b` with the request offered under `handle`: the
    /// request signed by this client for the VTA on the offer's thread,
    /// inside this client's signed `fetch-request#response` on the fetch's
    /// thread. When it cannot be sent the offer is open again.
    async fn hand_over(
        self: &Arc<Self>,
        leg_b: &Value,
        handle: String,
        thread: String,
        payload: Value,
    ) {
        let sent = async {
            let request = self.document(REQUEST, payload, Some(&thread)).await?;
            let answer = self
                .document(
                    &format!("{FETCH_REQUEST}#response"),
                    json!({ "request": request }),
                    Some(&thread_of(leg_b)),
                )
                .await?;
            self.wire()
                .await?
                .send(answer)
                .await
                .map_err(|e| HcpError::NoAnswer(e.to_string()))
        }
        .await;
        match sent {
            Ok(()) => {
                tracing::info!(handle, "hcp client: the request was handed over");
                self.emit(HcpEvent::HandedOver {
                    handle,
                    thread_id: thread,
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "hcp client: the request was not handed over");
                if let Some(Slot::Offered { handed_over, .. }) =
                    self.state.lock().await.slots.get_mut(&handle)
                {
                    *handed_over = None;
                }
            }
        }
    }

    /// A push (`hcp/grants/issued`): checked; its grant recorded, and only
    /// then acknowledged; or refused.
    pub(super) async fn on_issued(
        self: &Arc<Self>,
        doc: Value,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        let resolver = self.resolver().await;
        let response = match one_scan::read_push(&doc, &self.did, &self.vta_did, now, resolver)
            .await
        {
            Push::Ignore(why) => {
                tracing::info!(why, "hcp client: a grant push was ignored");
                return;
            }
            Push::Deny(message) => {
                tracing::warn!("hcp client: a grant push not provably from the VTA was refused");
                self.refuse(&doc, "permissionDenied", message, true).await;
                return;
            }
            Push::Malformed => {
                self.refuse(
                    &doc,
                    "malformedRequest",
                    "The payload is not { response }.",
                    false,
                )
                .await;
                return;
            }
            Push::Carries(response) => response,
        };
        let Some(thread) = response
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            self.unknown_request(&doc).await;
            return;
        };
        let target = {
            let state = self.state.lock().await;
            state
                .slots
                .iter()
                .find_map(|(handle, slot)| match slot {
                    Slot::Offered {
                        thread: t,
                        payload,
                        handed_over: Some(at),
                        ..
                    } if *t == thread => Some(Target::Offer {
                        handle: handle.clone(),
                        payload: payload.clone(),
                        handed_over: *at,
                    }),
                    Slot::Granted {
                        thread: t, grant, ..
                    } if *t == thread => Some(Target::Repeat {
                        grant_id: grant
                            .get("grantId")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    }),
                    _ => None,
                })
                .unwrap_or(Target::Unknown)
        };
        let response_type = format!("{REQUEST}#response");
        let holds = |handed_over| {
            one_scan::carried_response_holds(
                &response,
                &response_type,
                &thread,
                &self.did,
                &self.vta_did,
                handed_over,
                now,
                resolver,
            )
        };
        match target {
            Target::Unknown => self.unknown_request(&doc).await,
            Target::Repeat { grant_id } => {
                // The same grant pushed again (a lost acknowledgement, or a
                // later attempt with a fresh token): acknowledged again, and
                // the grant already held is kept.
                let names = response
                    .pointer("/payload/grant/grantId")
                    .and_then(Value::as_str);
                if grant_id.is_some() && names == grant_id.as_deref() && holds(None).await {
                    self.acknowledge_push(&doc, grant_id.as_deref()).await;
                } else {
                    self.unknown_request(&doc).await;
                }
                drop_token(response);
            }
            Target::Offer {
                handle,
                payload,
                handed_over,
            } => {
                if !holds(Some(handed_over)).await {
                    drop_token(response);
                    self.unknown_request(&doc).await;
                    return;
                }
                let mut response = response;
                let granted = response
                    .get_mut("payload")
                    .map(Value::take)
                    .unwrap_or(Value::Null);
                drop(response);
                // Recorded before the acknowledgement goes: a lost
                // acknowledgement must not lose a valid grant. The VTA's
                // re-push is then a repeat, acknowledged again.
                let settled = self
                    .settle(&handle, thread, payload, Reply::Response(granted))
                    .await;
                self.pushed.notify_waiters();
                match settled {
                    Ok(GrantStatus::Granted(info)) => {
                        self.acknowledge_push(&doc, info.grant_id()).await;
                    }
                    Ok(_) => self.unknown_request(&doc).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "hcp client: a pushed grant was not taken");
                        self.unknown_request(&doc).await;
                    }
                }
            }
        }
    }

    /// The acknowledgement of a push: `hcp/grants/issued#response`
    /// `{ grantId }` on the push's thread, signed.
    async fn acknowledge_push(self: &Arc<Self>, push: &Value, grant_id: Option<&str>) {
        let Some(grant_id) = grant_id else {
            tracing::warn!("hcp client: a pushed grant names no grantId; nothing to acknowledge");
            return;
        };
        let sent = async {
            let ack = self
                .document(
                    &format!("{ISSUED}#response"),
                    json!({ "grantId": grant_id }),
                    Some(&thread_of(push)),
                )
                .await?;
            self.wire()
                .await?
                .send(ack)
                .await
                .map_err(|e| HcpError::NoAnswer(e.to_string()))
        }
        .await;
        if let Err(e) = sent {
            tracing::warn!(error = %e, "hcp client: a push was not acknowledged; the VTA will push it again");
        }
    }

    async fn unknown_request(self: &Arc<Self>, push: &Value) {
        self.refuse(
            push,
            UNKNOWN_REQUEST,
            "The pushed grant answers no request of this client's that awaits it.",
            true,
        )
        .await;
    }

    /// Refuse `doc` with a `trust-task-error` of `code` on its thread, to the
    /// VTA; signed unless `signed` is false (a pipeline code, sent unsigned as
    /// a receiving pipeline sends those).
    async fn refuse(self: &Arc<Self>, doc: &Value, code: &str, message: &str, signed: bool) {
        let type_uri = doc.get("type").and_then(Value::as_str).unwrap_or_default();
        let payload = json!({
            "code": code,
            "message": message,
            "retryable": false,
            "inResponseTo": {
                "id": doc.get("id").cloned().unwrap_or(Value::Null),
                "typeUri": type_uri.split('#').next().unwrap_or(type_uri),
            },
        });
        let error = self.unsigned(
            &trust_tasks_rs::trust_task_error_type_uri().to_string(),
            payload,
            Some(&thread_of(doc)),
        );
        let sent = async {
            let error = if signed {
                self.sign(error).await?
            } else {
                error
            };
            self.wire()
                .await?
                .send(error)
                .await
                .map_err(|e| HcpError::NoAnswer(e.to_string()))
        }
        .await;
        if let Err(e) = sent {
            tracing::warn!(error = %e, code, "hcp client: a refusal was not sent");
        }
    }
}

/// Drop a carried grant response that is not taken, zeroing its token.
fn drop_token(mut response: Value) {
    if let Some(payload) = response.get_mut("payload") {
        drop(take_token(payload));
    }
}
