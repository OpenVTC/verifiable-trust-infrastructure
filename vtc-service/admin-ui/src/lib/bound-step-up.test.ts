// The operation-bound step-up: reading the request off a refusal, carrying it
// in a URL fragment from `cnm`, and the approve-response the console sends.

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ANSWER_CODE_PREFIX,
  answerCodeOf,
  answerableHere,
  answerStepUp,
  APPROVE_RESPONSE_URI,
  declinableHere,
  declineStepUp,
  runStepUpCeremony,
  decodeStepUpRequest,
  encodeStepUpRequest,
  stepUpHandoffOf,
  stepUpLink,
  stepUpRequestOf,
  STEP_UP_REQUESTS_SHOW,
  type StepUpRequest,
} from "./bound-step-up";
import type { SignedTrustTaskDocument } from "./console-key";
import { forgetConsoleKey, generateConsoleKey, resetConsoleKeyCacheForTests } from "./console-key";
import { mockFetch } from "@/test/render";

const VTC_DID = "did:webvh:QmScid:community.example:vtc";
const ADMIN = "did:webvh:QmAlice:alice.dev";
const CHALLENGE = "c2FtcGxlLWNoYWxsZW5nZS0xMjM0NQ";

const REQUEST: StepUpRequest = {
  subject: ADMIN,
  challenge: CHALLENGE,
  boundTo: "zBoundDigest",
  reason: "Break glass: git.repo.own on github.com/acme/docs — “CVE fix”",
  targetAcr: "aal2",
  accepts: ["webauthn"],
  webauthn: {
    challenge: CHALLENGE,
    allowCredentials: [{ type: "public-key", id: "AQID" }],
    userVerification: "required",
    rpId: "community.example",
  },
  ttlSeconds: 300,
};

afterEach(async () => {
  await forgetConsoleKey();
  resetConsoleKeyCacheForTests();
  vi.unstubAllGlobals();
});

describe("reading a step-up request", () => {
  it("finds it in a refusal's details, and nowhere else", () => {
    expect(stepUpRequestOf({ status: 403, message: "x", details: { stepUpRequest: REQUEST } })).toEqual(
      REQUEST,
    );
    expect(stepUpRequestOf({ status: 403, message: "x" })).toBeNull();
    expect(stepUpRequestOf({ details: { stepUpRequest: { subject: ADMIN } } })).toBeNull();
    expect(stepUpRequestOf({ details: { stepUpRequest: { ...REQUEST, challenge: "short" } } })).toBeNull();
    expect(stepUpRequestOf(null)).toBeNull();
  });

  it("round-trips through the #request= fragment cnm prints, unicode included", () => {
    const hash = `#request=${encodeStepUpRequest(REQUEST)}`;
    expect(hash).toMatch(/^#request=[A-Za-z0-9_-]+$/);
    expect(decodeStepUpRequest(hash)).toEqual(REQUEST);
  });

  it("reads nothing from a fragment that is absent, malformed or not a request", () => {
    expect(decodeStepUpRequest("")).toBeNull();
    expect(decodeStepUpRequest("#request=")).toBeNull();
    expect(decodeStepUpRequest("#request=not+base64url")).toBeNull();
    const notJson = btoa("{not json").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(decodeStepUpRequest(`#request=${notJson}`)).toBeNull();
    const notRequest = btoa(JSON.stringify({ hello: "world" })).replace(/=+$/, "");
    expect(decodeStepUpRequest(`#request=${notRequest}`)).toBeNull();
  });
});

function fakeCredentials() {
  const buf = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer;
  const get = vi.fn(async () => ({
    id: "AQID",
    rawId: buf("\u0001\u0002\u0003"),
    type: "public-key",
    response: {
      authenticatorData: buf("authdata"),
      clientDataJSON: buf("clientdata"),
      signature: buf("sig"),
      userHandle: null,
    },
  }));
  return { get } as unknown as Pick<CredentialsContainer, "get"> & { get: typeof get };
}

describe("answering a step-up", () => {
  it("asks the passkey over the request's own challenge and sends the approve-response", async () => {
    await generateConsoleKey();
    const requests = mockFetch([
      { path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } },
      {
        method: "POST",
        path: "/v1/trust-tasks",
        body: { type: `${APPROVE_RESPONSE_URI}#response`, payload: { status: "recorded", boundTo: "zBoundDigest" } },
      },
    ]);
    const creds = fakeCredentials();
    const ack = await answerStepUp(REQUEST, creds);
    expect(ack.status).toBe("recorded");

    const opts = (creds.get.mock.calls[0] as unknown as [CredentialRequestOptions])[0].publicKey!;
    expect(new Uint8Array(opts.challenge as ArrayBuffer)).toEqual(
      new Uint8Array(Uint8Array.from(atob(CHALLENGE.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))),
    );
    expect(opts.userVerification).toBe("required");

    const doc = requests.find((r) => r.url === "/v1/trust-tasks")!.body as SignedTrustTaskDocument;
    expect(doc.type).toBe(APPROVE_RESPONSE_URI);
    expect(doc.payload).toMatchObject({
      subject: ADMIN,
      challenge: CHALLENGE,
      decision: "approved",
      evidence: { kind: "webauthn", assertion: { id: "AQID", type: "public-key" } },
    });
    // A bound step-up carries no session.
    expect(doc.payload).not.toHaveProperty("sessionId");
    // Unsigned, naming the subject: the console key is a delegation, and a
    // delegated key's proof is never the approver's (approve-response 0.7
    // consumer item 1a) — the passkey assertion is the evidence.
    expect(doc).not.toHaveProperty("proof");
    expect(doc.issuer).toBe(ADMIN);
  });

  it("refuses options whose challenge is not the request's, before asking for a gesture", async () => {
    const creds = fakeCredentials();
    await expect(
      answerStepUp({ ...REQUEST, webauthn: { ...REQUEST.webauthn!, challenge: "b3RoZXItY2hhbGxlbmdlLXh4eA" } }, creds),
    ).rejects.toThrow(/does not match/);
    expect(creds.get).not.toHaveBeenCalled();
  });

  it("hands the assertion to cnm as one answer-code line", async () => {
    const credential = await runStepUpCeremony(REQUEST, fakeCredentials());
    const code = answerCodeOf(credential);
    expect(code.startsWith(ANSWER_CODE_PREFIX)).toBe(true);
    const parts = code.slice(ANSWER_CODE_PREFIX.length).split(".");
    // rawId, authenticatorData, clientDataJSON, signature — no userHandle.
    expect(parts).toHaveLength(4);
    expect(parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))).toBe(true);
    expect(parts[0]).toBe("AQID");
    expect(code).not.toMatch(/\s/);
  });

  it("reports a gesture the VTC did not record", async () => {
    await generateConsoleKey();
    mockFetch([
      { path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } },
      {
        method: "POST",
        path: "/v1/trust-tasks",
        body: { payload: { status: "rejected", reason: "challenge expired" } },
      },
    ]);
    await expect(answerStepUp(REQUEST, fakeCredentials())).rejects.toThrow(/challenge expired/);
  });
});

describe("answering with a step-up approver (approve-response 0.7)", () => {
  const APPROVER = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
  const OPERATION = {
    type: "https://trusttasks.org/spec/acl/grant/0.2",
    payload: { entry: { subject: "did:key:z6MkBob", role: "admin", scopes: [] } },
  };
  const APPROVER_REQUEST: StepUpRequest = {
    subject: ADMIN,
    challenge: CHALLENGE,
    boundTo: "zBoundDigest",
    reason: "Grant the administrator role to did:key:z6MkBob",
    accepts: ["approverSigned", "webauthn"],
    approvers: [APPROVER],
    webauthn: REQUEST.webauthn,
    ttlSeconds: 300,
  };
  const STATEMENT = {
    id: "urn:uuid:statement-1",
    type: "https://trusttasks.org/spec/auth/step-up/approver/attest/0.1",
    issuer: APPROVER,
    recipient: VTC_DID,
    issuedAt: "2026-10-02T09:00:00Z",
    payload: {
      purpose: "stepUp",
      subject: ADMIN,
      audience: VTC_DID,
      challenge: CHALLENGE,
      boundTo: "zBoundDigest",
    },
    proof: { type: "DataIntegrityProof", verificationMethod: `${APPROVER}#${APPROVER.slice(8)}` },
  };

  function installWallet(withApprover: boolean) {
    const approveStepUp = vi.fn(async () => ({ statement: STATEMENT, approverDid: APPROVER }));
    const signTrustTask = vi.fn(
      async ({ envelope, asDid }: { envelope: Record<string, unknown>; asDid?: string }) => ({
        signedEnvelope: {
          ...envelope,
          proof: {
            type: "DataIntegrityProof",
            proofPurpose: "assertionMethod",
            verificationMethod: `${asDid}#key-1`,
          },
        },
        holderDid: asDid!,
      }),
    );
    (window as unknown as { vtaWallet: unknown }).vtaWallet = {
      login: vi.fn(),
      signTrustTask,
      ...(withApprover ? { approveStepUp } : {}),
    };
    return { approveStepUp, signTrustTask };
  }

  afterEach(() => {
    delete (window as unknown as { vtaWallet?: unknown }).vtaWallet;
  });

  it("has the plugin's approver sign, and the wallet sign the answer as the subject", async () => {
    const { approveStepUp, signTrustTask } = installWallet(true);
    const requests = mockFetch([
      { path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } },
      {
        method: "POST",
        path: "/v1/trust-tasks",
        body: { payload: { status: "recorded", boundTo: "zBoundDigest" } },
      },
    ]);
    const creds = fakeCredentials();
    const ack = await answerStepUp(APPROVER_REQUEST, creds, OPERATION);
    expect(ack.status).toBe("recorded");
    // No passkey ceremony: the approver is the factor.
    expect(creds.get).not.toHaveBeenCalled();
    // The plugin is handed the operation, so it can recompute `boundTo`.
    expect(approveStepUp).toHaveBeenCalledWith({
      request: APPROVER_REQUEST,
      operation: OPERATION,
      audience: VTC_DID,
    });
    // Signed by the wallet as the subject's own DID — never a console key.
    expect(signTrustTask.mock.calls[0]?.[0].asDid).toBe(ADMIN);

    const doc = requests.find((r) => r.url === "/v1/trust-tasks")!.body as SignedTrustTaskDocument;
    expect(doc.type).toBe(APPROVE_RESPONSE_URI);
    expect(doc.issuer).toBe(ADMIN);
    expect(doc.recipient).toBe(VTC_DID);
    expect(doc.proof.verificationMethod).toBe(`${ADMIN}#key-1`);
    expect(doc.payload).toEqual({
      subject: ADMIN,
      challenge: CHALLENGE,
      decision: "approved",
      evidence: { kind: "approverSigned", statement: STATEMENT },
    });
  });

  it("declines as the subject, signed by the wallet — never the console key", async () => {
    await generateConsoleKey();
    const { signTrustTask } = installWallet(false);
    const requests = mockFetch([
      { path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } },
      {
        method: "POST",
        path: "/v1/trust-tasks",
        body: { payload: { status: "rejected", reason: "declined in the admin console" } },
      },
    ]);
    const ack = await declineStepUp(REQUEST);
    expect(ack.status).toBe("rejected");
    // approve-response 0.7 producer item 6: a denial is didSigned, proved by
    // the approver's own DID.
    expect(signTrustTask.mock.calls[0]?.[0].asDid).toBe(ADMIN);
    const doc = requests.find((r) => r.url === "/v1/trust-tasks")!.body as SignedTrustTaskDocument;
    expect(doc.type).toBe(APPROVE_RESPONSE_URI);
    expect(doc.issuer).toBe(ADMIN);
    expect(doc.proof.verificationMethod).toBe(`${ADMIN}#key-1`);
    expect(doc.payload).toEqual({
      subject: ADMIN,
      challenge: CHALLENGE,
      decision: "denied",
      deniedReason: "declined in the admin console",
      evidence: { kind: "didSigned" },
    });
  });

  it("cannot decline without a wallet to sign as the subject", async () => {
    await generateConsoleKey();
    expect(declinableHere()).toBe(false);
    await expect(declineStepUp(REQUEST)).rejects.toThrow(/do not answer/);
  });

  it("refuses an approver the request did not name", async () => {
    installWallet(true);
    mockFetch([{ path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } }]);
    await expect(
      answerStepUp(
        { ...APPROVER_REQUEST, approvers: ["did:key:z6MkOther"] },
        fakeCredentials(),
        OPERATION,
      ),
    ).rejects.toThrow(/not one this community/);
  });

  it("falls back to the passkey when the plugin cannot answer", async () => {
    await generateConsoleKey();
    installWallet(false);
    const requests = mockFetch([
      { path: "/health", body: { status: "ok", version: "t", vtc_did: VTC_DID } },
      {
        method: "POST",
        path: "/v1/trust-tasks",
        body: { payload: { status: "recorded", boundTo: "zBoundDigest" } },
      },
    ]);
    const creds = fakeCredentials();
    await answerStepUp(APPROVER_REQUEST, creds, OPERATION);
    expect(creds.get).toHaveBeenCalledTimes(1);
    const doc = requests.find((r) => r.url === "/v1/trust-tasks")!.body as SignedTrustTaskDocument;
    expect(doc.type).toBe(APPROVE_RESPONSE_URI);
    expect((doc.payload as { evidence: { kind: string } }).evidence.kind).toBe("webauthn");
  });

  it("says which routes exist when nothing here can answer", async () => {
    const creds = fakeCredentials();
    const onlyApprover: StepUpRequest = {
      ...APPROVER_REQUEST,
      accepts: ["approverSigned"],
      webauthn: undefined,
    };
    await expect(answerStepUp(onlyApprover, creds, OPERATION)).rejects.toThrow(
      /Invite to enrol an approver[\s\S]*vtc admin enrol-approver --did/,
    );
    expect(creds.get).not.toHaveBeenCalled();
  });

  it("reads the kinds from accepts, and a refusal without accepts is not a 0.5 request", () => {
    expect(answerableHere({ ...REQUEST, accepts: ["webauthn"] })).toBe(true);
    expect(answerableHere({ ...REQUEST, accepts: ["approverSigned"] })).toBe(false);
    const { accepts: _, ...older } = REQUEST;
    const refusal = { details: { stepUpRequest: { ...older, acceptableEvidence: ["webauthn"] } } };
    expect(stepUpRequestOf(refusal)).toBeNull();
    expect(stepUpRequestOf({ details: { stepUpRequest: REQUEST } })).toEqual(REQUEST);
  });
});

describe("the step-up hand-off (VTI-LNK-125 – 131)", () => {
  const HANDOFF = {
    handle: "Hk2pQ9xV4mT7rW1sZ8yN3A",
    expiresAt: "2026-10-08T12:03:20Z",
    show: STEP_UP_REQUESTS_SHOW,
  };
  const NOW = 1_791_460_800; // 2026-10-08T12:00:00Z
  const VTC = "did:webvh:Qm1:vtc.example.com";

  it("reads a hand-off naming requests/show, and nothing else", () => {
    expect(stepUpHandoffOf({ details: { stepUpHandoff: HANDOFF } })).toEqual(HANDOFF);
    expect(
      stepUpHandoffOf({ details: { stepUpHandoff: { ...HANDOFF, show: "https://evil.example/x" } } }),
    ).toBeNull();
    expect(stepUpHandoffOf({ details: { stepUpRequest: REQUEST } })).toBeNull();
    expect(stepUpHandoffOf(null)).toBeNull();
  });

  it("vti_lnk_125: builds vtc-client's link, expiring with the hand-off and within 300 seconds", () => {
    expect(stepUpLink(VTC, HANDOFF, NOW)).toEqual({
      link:
        `https://link.trustoverip.org/t#_from=${VTC}&_id=Hk2pQ9xV4mT7rW1sZ8yN3A` +
        `&_exp=${NOW + 200}&_type=/vti/flow/step-up/0.1`,
      expiresAt: NOW + 200,
    });
    expect(stepUpLink(VTC, { ...HANDOFF, expiresAt: "2026-10-08T13:00:00Z" }, NOW)?.expiresAt).toBe(
      NOW + 300,
    );
    expect(stepUpLink(VTC, { ...HANDOFF, expiresAt: "2026-10-08T11:00:00Z" }, NOW)).toBeNull();
  });

  it("refuses a malformed handle, and percent-encodes the community DID's reserved characters", () => {
    expect(stepUpLink(VTC, { ...HANDOFF, handle: "short&_from=x" }, NOW)).toBeNull();
    expect(stepUpLink("did:web:a%3A8080#x", HANDOFF, NOW)?.link).toContain(
      "_from=did:web:a%253A8080%23x&",
    );
  });
});
