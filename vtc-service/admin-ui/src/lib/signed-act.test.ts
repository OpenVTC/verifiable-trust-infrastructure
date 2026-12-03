// The step-up path a signed act takes when nothing in this browser can answer
// it but the subject's phone can: the hand-off (VTI-LNK-125 – 131).

import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("./api", async (original) => ({
  ...(await original<typeof import("./api")>()),
  postSignedTrustTask: vi.fn(),
  postSignedDocument: vi.fn(),
  postUnsignedTrustTask: vi.fn(),
  vtcDid: vi.fn(async () => VTC),
}));

import { postSignedDocument, postSignedTrustTask, postUnsignedTrustTask } from "./api";
import { STEP_UP_REQUESTS_SHOW, type StepUpRequest } from "./bound-step-up";
import { GestureDeclinedError, postSignedWithStepUp, type ConfirmGesture } from "./signed-act";

const VTC = "did:webvh:Qm1:vtc.example.com";
const TASK = "https://trusttasks.org/spec/auth/signing-key/enroll/0.2";
const DOCUMENT = { id: "doc-1", type: TASK, payload: { scope: "console" } };

// A subject holding only an approver: no passkey options, and no wallet plugin
// in this browser, so nothing here can answer.
const REQUEST: StepUpRequest = {
  subject: "did:webvh:QmAlice:alice.dev",
  challenge: "c2FtcGxlLWNoYWxsZW5nZS0xMjM0NQ",
  boundTo: "zBound",
  reason: "Set up signing in this browser",
  accepts: ["approverSigned"],
  approvers: ["did:key:z6MkApprover"],
};

function refusal(handle: string | null) {
  const inSoon = new Date(Date.now() + 200_000).toISOString();
  return {
    status: 403,
    message: "step-up required",
    document: DOCUMENT,
    details: {
      stepUpRequest: REQUEST,
      ...(handle ? { stepUpHandoff: { handle, expiresAt: inSoon, show: STEP_UP_REQUESTS_SHOW } } : {}),
    },
  };
}

afterEach(() => {
  vi.mocked(postSignedTrustTask).mockReset();
  vi.mocked(postSignedDocument).mockReset();
  vi.mocked(postUnsignedTrustTask).mockReset();
});

describe("handing a step-up to the subject's wallet", () => {
  it("shows the link, re-sends the identical document, and shows a fresh link until it is approved", async () => {
    vi.mocked(postSignedTrustTask).mockRejectedValue(refusal("Hk2pQ9xV4mT7rW1sZ8yN3A"));
    vi.mocked(postSignedDocument)
      .mockRejectedValueOnce(refusal("Zz9pQ9xV4mT7rW1sZ8yN3B"))
      .mockResolvedValueOnce({ signingKey: "ok" });
    const gesture = vi.fn<ConfirmGesture>(async () => true);

    await expect(postSignedWithStepUp(TASK, DOCUMENT.payload, gesture)).resolves.toEqual({
      signingKey: "ok",
    });

    expect(gesture).toHaveBeenCalledTimes(2);
    const [first, second] = gesture.mock.calls;
    expect(first![1]).toMatchObject({ again: false });
    expect(first![1]!.link.link).toContain("&_id=Hk2pQ9xV4mT7rW1sZ8yN3A&");
    expect(first![1]!.link.link).toContain(`_from=${VTC}&`);
    expect(second![1]).toMatchObject({ again: true });
    expect(second![1]!.link.link).toContain("&_id=Zz9pQ9xV4mT7rW1sZ8yN3B&");
    // The identical document both times, and this browser never answered.
    expect(vi.mocked(postSignedDocument).mock.calls.map((c) => c[0])).toEqual([DOCUMENT, DOCUMENT]);
    expect(postUnsignedTrustTask).not.toHaveBeenCalled();
  });

  it("stops when the operator cancels", async () => {
    vi.mocked(postSignedTrustTask).mockRejectedValue(refusal("Hk2pQ9xV4mT7rW1sZ8yN3A"));
    await expect(
      postSignedWithStepUp(TASK, DOCUMENT.payload, async () => false),
    ).rejects.toBeInstanceOf(GestureDeclinedError);
    expect(postSignedDocument).not.toHaveBeenCalled();
  });

  it("passes on a re-send's refusal of the act itself", async () => {
    vi.mocked(postSignedTrustTask).mockRejectedValue(refusal("Hk2pQ9xV4mT7rW1sZ8yN3A"));
    const denied = { status: 422, message: "tooManyKeys", code: "auth/signing-key/enroll:tooManyKeys" };
    vi.mocked(postSignedDocument).mockRejectedValueOnce(denied);
    await expect(postSignedWithStepUp(TASK, DOCUMENT.payload, async () => true)).rejects.toBe(denied);
  });

  it("without a hand-off, keeps the old path: a gesture prompt, then guidance", async () => {
    vi.mocked(postSignedTrustTask).mockRejectedValue(refusal(null));
    const gesture = vi.fn<ConfirmGesture>(async () => true);
    await expect(postSignedWithStepUp(TASK, DOCUMENT.payload, gesture)).rejects.toThrow(
      /step-up approver/,
    );
    expect(gesture.mock.calls[0]![1]).toBeUndefined();
    expect(postSignedDocument).not.toHaveBeenCalled();
  });
});
