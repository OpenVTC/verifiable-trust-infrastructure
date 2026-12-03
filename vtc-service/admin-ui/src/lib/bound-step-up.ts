// The passkey gesture a signed document needs before the VTC will act on it —
// an **operation-bound** step-up (`crate::acl::bound_step_up`,
// `auth/step-up/approve-request/0.5` with `boundTo`).
//
// ## The flow
//
// 1. The console sends a signed document (`git-ns/right/break-glass`, say).
//    The VTC runs every check that decides whether the act is allowed, then
//    refuses `permissionDenied` with the ceremony inline as
//    `details.stepUpRequest`.
// 2. The operator answers with a passkey: `navigator.credentials.get` over the
//    request's WebAuthn options, sent back as
//    `auth/step-up/approve-response/0.7` with `evidence.kind = webauthn`. The
//    VTC records the gesture against *that one operation* — nothing is
//    elevated, no session changes.
// 3. The console sends the **identical** signed document again, which spends
//    the gesture and completes.
//
// Step 2 is its own click, never chained onto the refusal: a WebAuthn
// ceremony needs a user gesture in some browsers, and the gesture is the
// operator consenting to the act the request names, so it should be taken
// with that act on screen.
//
// ## Handed over from a terminal
//
// `cnm` cannot run a passkey ceremony. On the same refusal it prints
// `/admin/step-up#request=<base64url(JSON)>`; that page (`StepUpPage`) runs
// step 2 here, and `cnm` then re-sends its document. The request travels in
// the fragment, which browsers never send to a server.
//
// ## Who signs the answer
//
// A console user's browser holds a passkey of the operator's and no key of
// theirs — its console key is a delegation, and a delegated key's proof is
// never the approver's evidence (`auth/signing-key/enroll/0.2` item 7,
// approve-response 0.7 consumer item 1a). So it answers **unsigned**, with
// the passkey assertion as the evidence (approve-response 0.7
// `evidence.kind = webauthn`, producer item 5). A member who is no console
// user and answers for `cnm` gets an **answer code** — the assertion — which
// `cnm` signs into the approve-response with the member's own key.
//
// A refusal is different: approve-response 0.7 producer item 6 requires a
// denial to be proved by the approver's own DID, since an assertion signs only
// the challenge and could not say which way the human decided. The console
// key cannot make that proof, so the console declines through the VTA wallet
// plugin, signing as the subject ([`declineStepUp`]); without one, an
// operator declines by not answering, and the request lapses.
//
// ## Or with a step-up approver
//
// A wallet administrator holds no passkey here. When the request `accepts`
// `approverSigned` (approve-request 0.5) and the VTA browser plugin exposes
// `approveStepUp`, the plugin's **approver** — a `did:key` bound to the
// subject as their step-up factor, unlocked only by a user gesture — signs an
// `auth/step-up/approver/attest/0.1` statement over the challenge and
// `boundTo`, after recomputing `boundTo` from the operation it is shown. The
// console then has the wallet sign `auth/step-up/approve-response/0.7`
// carrying that statement **as the subject's own DID** — never the console
// key, which is a delegation the VTC refuses for this (VTI-APV-015 as amended,
// VTI-APV-016).
//
// ## Or on the subject's phone
//
// With neither a passkey nor the plugin's approver here — a wallet
// administrator whose wallet is an app on their phone — a refusal for a
// subject holding an approver also carries `details.stepUpHandoff`
// (VTI-LNK-125 – 131). The console is then the link's producer: it shows the
// subject a `step-up` link as a code ([`stepUpLink`]), their wallet reads the
// step-up and the operation from the community and answers as them, and the
// console sends the identical document again (`signed-act.ts`).

import { addressedDocument, postSignedDocument, postUnsignedTrustTask, vtcDid } from "./api";
import type { SignedTrustTaskDocument } from "./console-key";
import {
  approveStepUpWithWallet,
  isWalletApproverAvailable,
  isWalletSigningAvailable,
  signWithWallet,
  type ApproverStepUpRequest,
} from "./wallet";
import {
  base64urlToBuffer,
  bufferToBase64url,
  decodePublicKeyOptions,
  serializeAssertion,
  type JsonPublicKeyOptions,
} from "./webauthn";

/** `auth/step-up/approve-response/0.7`: every answer — the console's
 *  **unsigned** passkey approval, a wallet-signed refusal, and one carrying
 *  `approverSigned` evidence. */
export const APPROVE_RESPONSE_URI =
  "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";

/** Where the console answers a step-up handed over from `cnm`. */
export const STEP_UP_PATH = "/step-up";

/** `auth/step-up/approve-request/0.5`, as the VTC sends it for a bound
 *  step-up. */
export interface StepUpRequest {
  subject: string;
  challenge: string;
  boundTo?: string;
  sessionId?: string;
  reason: string;
  targetAcr?: string;
  /** Every evidence kind the VTC will take for this step-up. Required. */
  accepts: string[];
  /** The subject's bound approver DIDs, present iff `accepts` lists
   *  `approverSigned`. */
  approvers?: string[];
  webauthn?: {
    challenge: string;
    allowCredentials?: { type: string; id: string }[];
    userVerification?: string;
    rpId?: string;
    timeout?: number;
  };
  /** How long the request stands, in seconds. */
  ttlSeconds?: number;
}

function isStepUpRequest(v: unknown): v is StepUpRequest {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.subject === "string" &&
    typeof r.challenge === "string" &&
    r.challenge.length >= 16 &&
    typeof r.reason === "string" &&
    Array.isArray(r.accepts) &&
    r.accepts.every((k) => typeof k === "string") &&
    (r.webauthn === undefined || (typeof r.webauthn === "object" && r.webauthn !== null))
  );
}

/** The step-up a refusal asks for, if it asks for one. */
export function stepUpRequestOf(err: unknown): StepUpRequest | null {
  if (!err || typeof err !== "object") return null;
  const details = (err as { details?: unknown }).details;
  if (!details || typeof details !== "object") return null;
  const req = (details as { stepUpRequest?: unknown }).stepUpRequest;
  return isStepUpRequest(req) ? req : null;
}

/** The task a hand-off names (`auth/step-up/requests/show/0.1`'s
 *  `$defs.Handoff`); a hand-off naming anything else is not passed on. */
export const STEP_UP_REQUESTS_SHOW = "https://trusttasks.org/spec/auth/step-up/requests/show/0.1";
/** The host of VTI's registered flows (`vtc-client`'s `LINK_HOST`). */
export const STEP_UP_LINK_HOST = "link.trustoverip.org";
/** The `step-up` flow, in the path form its own host takes (VTI-LNK-042). */
export const STEP_UP_FLOW = "/vti/flow/step-up/0.1";
/** The longest a `step-up` link may live past its making (VTI-LNK-125). */
const MAX_LINK_LIFE_SECS = 300;

/** A refusal's `details.stepUpHandoff`: a handle the subject's own wallet
 *  reads the pending step-up by (VTI-LNK-125 – 131). */
export interface StepUpHandoff {
  handle: string;
  expiresAt: string;
  show: string;
}

/** The hand-off a refusal carries, when it carries one this console can pass
 *  on — the same test as `vtc_client::step_up::handoff_of`. */
export function stepUpHandoffOf(err: unknown): StepUpHandoff | null {
  if (!err || typeof err !== "object") return null;
  const details = (err as { details?: unknown }).details;
  if (!details || typeof details !== "object") return null;
  const h = (details as { stepUpHandoff?: unknown }).stepUpHandoff;
  if (!h || typeof h !== "object") return null;
  const r = h as Record<string, unknown>;
  return r.show === STEP_UP_REQUESTS_SHOW &&
    typeof r.handle === "string" &&
    typeof r.expiresAt === "string"
    ? { handle: r.handle, expiresAt: r.expiresAt, show: r.show }
    : null;
}

/** A `step-up` link, and the instant (epoch seconds) it stops working. */
export interface StepUpLink {
  link: string;
  expiresAt: number;
}

/** Percent-encode `&`, `=`, `#` and `%`, and nothing else (trigger-link
 *  contract C1, as `members/oob`'s `encodeFrom`). */
function encodeFrom(did: string): string {
  return did.replace(/[&=#%]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * The `step-up` link for `handoff`, whose contact is `communityDid` — the
 * community the refused operation went to (VTI-LNK-127). `_exp` is the
 * hand-off's own expiry and never more than 300 seconds after `now`
 * (VTI-LNK-125). `null` for a hand-off with no usable handle or expiry, or one
 * already expired. Byte for byte what `vtc_client::step_up::link` builds.
 */
export function stepUpLink(
  communityDid: string,
  handoff: StepUpHandoff,
  now: number = Math.floor(Date.now() / 1000),
): StepUpLink | null {
  const { handle } = handoff;
  if (handle.length < 22 || handle.length > 86 || !/^[A-Za-z0-9_-]+$/.test(handle)) return null;
  const handoffExp = Date.parse(handoff.expiresAt);
  if (Number.isNaN(handoffExp)) return null;
  const expiresAt = Math.min(Math.floor(handoffExp / 1000), now + MAX_LINK_LIFE_SECS);
  if (expiresAt <= now) return null;
  return {
    link:
      `https://${STEP_UP_LINK_HOST}/t#_from=${encodeFrom(communityDid)}` +
      `&_id=${handle}&_exp=${expiresAt}&_type=${STEP_UP_FLOW}`,
    expiresAt,
  };
}

/** The `step-up` link a refusal's hand-off makes for this community, or
 *  `null` when the refusal carries none this console can pass on. */
export async function stepUpLinkOf(err: unknown): Promise<StepUpLink | null> {
  const handoff = stepUpHandoffOf(err);
  return handoff ? stepUpLink(await vtcDid(), handoff) : null;
}

/** The evidence kinds `req` accepts — its `accepts`, which 0.5 requires. */
export function acceptedKinds(req: StepUpRequest): string[] {
  return req.accepts;
}

/** Whether this request can be answered here with a passkey: webauthn
 *  evidence accepted, and options to run it with. */
export function answerableHere(req: StepUpRequest): boolean {
  return !!req.webauthn && acceptedKinds(req).includes("webauthn");
}

/** Whether this request can be answered here with the wallet plugin's step-up
 *  approver: `approverSigned` accepted, an approver named, and a plugin that
 *  can answer and sign as the subject. */
export function approverAnswerableHere(req: StepUpRequest): boolean {
  return (
    acceptedKinds(req).includes("approverSigned") &&
    (req.approvers?.length ?? 0) > 0 &&
    isWalletApproverAvailable()
  );
}

/** The refused operation a step-up is bound to — what the approver recomputes
 *  `boundTo` from. */
export interface StepUpOperation {
  type: string;
  payload: unknown;
}

/** The operation a refused signed document carries. */
export function operationOf(document: { type: string; payload: unknown }): StepUpOperation {
  return { type: document.type, payload: document.payload };
}

/** Whether anything this console holds can answer `req`, given the operation
 *  it is for (an approver needs the operation; a passkey does not). */
export function answerableAtAll(req: StepUpRequest, operation?: StepUpOperation): boolean {
  return (!!operation && approverAnswerableHere(req)) || answerableHere(req);
}

/** What to tell an operator this console holds nothing to answer `req` with.
 *  Names only routes that exist for them — never a self-invite. */
export function noFactorGuidance(req: StepUpRequest): string {
  const wantsApprover = acceptedKinds(req).includes("approverSigned");
  return (
    `This needs a step-up from ${req.subject}` +
    (wantsApprover
      ? ", answered by your step-up approver — open the console in the browser whose VTA wallet plugin holds it."
      : ", and you hold no step-up factor this console can use.") +
    " To enrol one, ask another community administrator to invite you (Members → you → " +
    '"Invite to enrol an approver"), or have the operator run ' +
    `\`vtc admin enrol-approver --did ${req.subject}\` on the host with the daemon stopped.`
  );
}

/** The fragment `cnm` puts after `/admin/step-up#request=`. */
export function encodeStepUpRequest(req: StepUpRequest): string {
  const bytes = new TextEncoder().encode(JSON.stringify(req));
  return bufferToBase64url(bytes.buffer as ArrayBuffer);
}

/** Read a request from `#request=…`, or `null` if it is absent or not one. */
export function decodeStepUpRequest(hash: string): StepUpRequest | null {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const raw = params.get("request");
  if (!raw || !/^[A-Za-z0-9_-]+$/.test(raw)) return null;
  try {
    const json = new TextDecoder("utf-8", { fatal: true }).decode(base64urlToBuffer(raw));
    const value: unknown = JSON.parse(json);
    return isStepUpRequest(value) ? value : null;
  } catch {
    return null;
  }
}

/** What the VTC answered the gesture with. */
export interface ApproveAck {
  status: "recorded" | "rejected" | "elevated";
  boundTo?: string;
  reason?: string;
}

/**
 * Run the passkey ceremony `req` asks for and return the assertion.
 *
 * Throws if the request cannot be answered here, or the browser returned no
 * credential.
 */
export async function runStepUpCeremony(
  req: StepUpRequest,
  credentials: Pick<CredentialsContainer, "get"> = navigator.credentials,
): Promise<PublicKeyCredential> {
  if (!answerableHere(req)) {
    throw new Error("the VTC asked for a step-up this console cannot answer with a passkey");
  }
  const w = req.webauthn!;
  // The request's challenge is the one the VTC bound server-side. An options
  // object carrying a different one would produce an assertion over a nonce
  // nobody is waiting for — refuse it rather than ask for a useless gesture.
  if (w.challenge !== req.challenge) {
    throw new Error("the step-up request's WebAuthn challenge does not match its own challenge");
  }
  const publicKey = decodePublicKeyOptions({
    ...(w as unknown as JsonPublicKeyOptions),
    userVerification: w.userVerification ?? "required",
  }) as PublicKeyCredentialRequestOptions;
  const credential = (await credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) throw new Error("the passkey ceremony returned no credential");
  return credential;
}

/**
 * Answer the step-up `req` asks for and send the approve-response.
 *
 * With `operation` (the refused document's type and payload), an
 * `approverSigned` request and a wallet plugin exposing `approveStepUp`, the
 * plugin's approver signs the statement and the wallet signs approve-response
 * 0.7 as `req.subject` ([`answerWithApprover`]). Otherwise the passkey
 * ceremony runs and approve-response 0.7 goes **unsigned**: the user-verified
 * WebAuthn assertion is the evidence, and the VTC checks that it came from a
 * passkey registered to `req.subject`. With neither, it throws
 * [`noFactorGuidance`].
 *
 * Resolves once the VTC has **recorded** the gesture against the operation;
 * throws if it rejected it or the browser returned no credential.
 */
export async function answerStepUp(
  req: StepUpRequest,
  credentials: Pick<CredentialsContainer, "get"> = navigator.credentials,
  operation?: StepUpOperation,
): Promise<ApproveAck> {
  if (operation && approverAnswerableHere(req)) {
    return answerWithApprover(req, operation);
  }
  if (!answerableHere(req)) {
    throw new Error(noFactorGuidance(req));
  }
  const credential = await runStepUpCeremony(req, credentials);
  const payload: Record<string, unknown> = {
    subject: req.subject,
    challenge: req.challenge,
    decision: "approved",
    evidence: { kind: "webauthn", assertion: serializeAssertion(credential) },
  };
  if (req.sessionId) payload.sessionId = req.sessionId;
  const ack = await postUnsignedTrustTask<ApproveAck>(APPROVE_RESPONSE_URI, payload, req.subject);
  return recorded(ack);
}

/**
 * The `approverSigned` answer: the plugin's approver signs the statement over
 * `req` (after recomputing `boundTo` from `operation`), and the wallet signs
 * `auth/step-up/approve-response/0.7` around it **as `req.subject`** — the
 * outer proof must be the subject's own DID, never a console key's delegation
 * (approve-response 0.7, producer item 5b, consumer item 1a).
 */
export async function answerWithApprover(
  req: StepUpRequest,
  operation: StepUpOperation,
): Promise<ApproveAck> {
  const audience = await vtcDid();
  const { statement, approverDid } = await approveStepUpWithWallet({
    request: req as unknown as ApproverStepUpRequest,
    operation,
    audience,
  });
  if (req.approvers && !req.approvers.includes(approverDid)) {
    throw new Error(
      `The wallet answered with approver ${approverDid}, which is not one this community ` +
        "has bound to you. Enrol it first, or answer from the browser that holds a bound one.",
    );
  }
  const payload: Record<string, unknown> = {
    subject: req.subject,
    challenge: req.challenge,
    decision: "approved",
    evidence: { kind: "approverSigned", statement },
  };
  if (req.sessionId) payload.sessionId = req.sessionId;
  const envelope = await addressedDocument(APPROVE_RESPONSE_URI, payload, req.subject);
  const signed = await signWithWallet({ ...envelope }, req.subject);
  const ack = await postSignedDocument<ApproveAck>(signed as unknown as SignedTrustTaskDocument);
  return recorded(ack);
}

/** Whether this browser can decline a step-up: a refusal must be proved by
 *  the subject's own DID (approve-response 0.7 producer item 6), which only
 *  the VTA wallet plugin can sign here — never the console key, a delegation. */
export function declinableHere(): boolean {
  return isWalletSigningAvailable();
}

/**
 * Decline the step-up `req` asks for: `decision: denied`, `didSigned`, signed
 * by the wallet **as `req.subject`** (approve-response 0.7 producer items 5
 * and 6). The VTC consumes the step-up, and nothing is authorized. Throws when
 * no wallet can sign here ([`declinableHere`]) — the operator then declines by
 * not answering.
 */
export async function declineStepUp(
  req: StepUpRequest,
  reason = "declined in the admin console",
): Promise<ApproveAck> {
  if (!declinableHere()) {
    throw new Error(
      "Declining needs your own signature, which this console cannot make. To decline, do " +
        "not answer: the request lapses in a few minutes.",
    );
  }
  const payload: Record<string, unknown> = {
    subject: req.subject,
    challenge: req.challenge,
    decision: "denied",
    deniedReason: reason,
    evidence: { kind: "didSigned" },
  };
  if (req.sessionId) payload.sessionId = req.sessionId;
  const envelope = await addressedDocument(APPROVE_RESPONSE_URI, payload, req.subject);
  const signed = await signWithWallet({ ...envelope }, req.subject);
  return postSignedDocument<ApproveAck>(signed as unknown as SignedTrustTaskDocument);
}

function recorded(ack: ApproveAck): ApproveAck {
  if (ack.status !== "recorded") {
    throw new Error(
      ack.reason
        ? `the VTC did not record the gesture: ${ack.reason}`
        : `the VTC did not record the gesture (${ack.status})`,
    );
  }
  return ack;
}

/** The prefix `cnm` reads an answer code by. */
export const ANSWER_CODE_PREFIX = "sua1.";

/**
 * The assertion as an **answer code** for `cnm` to sign into the
 * approve-response: `sua1.<rawId>.<authenticatorData>.<clientDataJSON>.<signature>[.<userHandle>]`,
 * each part base64url. One unwrapped line, short enough for a terminal to
 * read back (macOS reads at most 1024 bytes a line from a tty). It is useless
 * without the member's signature, and good for one challenge only.
 */
export function answerCodeOf(credential: PublicKeyCredential): string {
  const a = serializeAssertion(credential) as {
    rawId: string;
    response: {
      authenticatorData: string;
      clientDataJSON: string;
      signature: string;
      userHandle: string | null;
    };
  };
  const parts = [
    a.rawId,
    a.response.authenticatorData,
    a.response.clientDataJSON,
    a.response.signature,
  ];
  if (a.response.userHandle) parts.push(a.response.userHandle);
  return ANSWER_CODE_PREFIX + parts.join(".");
}
