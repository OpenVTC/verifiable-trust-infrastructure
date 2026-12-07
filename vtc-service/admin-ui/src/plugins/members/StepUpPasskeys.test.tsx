// A member's step-up passkeys card: the list is `auth/passkey/admin-list/0.1`,
// signed by this browser's console key — no bearer read.

import { screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { postSignedTrustTask, SigningUnavailableError } from "@/lib/api";
import { ADMIN_LIST_TASK } from "@/lib/step-up-passkeys";
import { mockFetch, renderWithProviders } from "@/test/render";

import { StepUpPasskeysCard } from "./StepUpPasskeys";

vi.mock("@/lib/api", async (original) => ({
  ...(await original<typeof import("@/lib/api")>()),
  postSignedTrustTask: vi.fn(),
}));

const CAROL = "did:webvh:QmCarol:carol.dev";

beforeEach(() => {
  vi.mocked(postSignedTrustTask).mockReset();
});

describe("StepUpPasskeysCard", () => {
  it("lists through the signed admin-list task, with the counter", async () => {
    const requests = mockFetch([]);
    vi.mocked(postSignedTrustTask).mockResolvedValue({
      subject: CAROL,
      purpose: "stepUp",
      credentials: [
        {
          credentialId: "0a0b",
          deviceLabel: "Carol's laptop",
          registeredAt: "2026-09-25T10:04:00Z",
          lastUsedAt: "2026-09-26T21:47:12Z",
          signCount: 14,
        },
      ],
    });
    renderWithProviders(<StepUpPasskeysCard did={CAROL} />);

    expect(await screen.findByText("Carol's laptop")).toBeTruthy();
    expect(screen.getByText("14")).toBeTruthy();
    expect(postSignedTrustTask).toHaveBeenCalledWith(ADMIN_LIST_TASK, {
      subject: CAROL,
      purpose: "stepUp",
    });
    expect(requests.some((r) => r.url.includes("/v1/admin/step-up-passkeys"))).toBe(false);
  });

  it("says so when this browser cannot sign", async () => {
    mockFetch([]);
    vi.mocked(postSignedTrustTask).mockRejectedValue(new SigningUnavailableError("no-key"));
    renderWithProviders(<StepUpPasskeysCard did={CAROL} />);
    await waitFor(() =>
      expect(screen.getByText(/holds no console signing key/)).toBeTruthy(),
    );
  });
  it("shows each passkey's device and attestation from the listing's ext", async () => {
    mockFetch([]);
    vi.mocked(postSignedTrustTask).mockResolvedValue({
      subject: CAROL,
      purpose: "stepUp",
      credentials: [
        { credentialId: "0a0b", deviceLabel: "Key", registeredAt: "2026-09-25T10:04:00Z" },
        { credentialId: "0c0d", deviceLabel: "Phone", registeredAt: "2026-09-25T10:04:00Z" },
      ],
      ext: {
        "org.openvtc.webauthn": {
          attestation: {
            "0a0b": {
              trust: "verified",
              format: "packed",
              type: "basicOrAttCa",
              description: "YubiKey 5 Series",
              certificationStatus: "FIDO_CERTIFIED_L2",
              evaluatedAt: 1,
            },
            "0c0d": { trust: "none", format: "none", type: "none", evaluatedAt: 1 },
          },
        },
      },
    });
    renderWithProviders(<StepUpPasskeysCard did={CAROL} />);

    expect(await screen.findByText("YubiKey 5 Series")).toBeTruthy();
    expect(screen.getByText("Verified · FIDO L2")).toBeTruthy();
    expect(screen.getByText("No attestation")).toBeTruthy();
    expect(screen.getByText("Unknown device")).toBeTruthy();
    // No requirement in this listing: nothing is said about one.
    expect(screen.queryByText(/requirement/)).toBeNull();
  });

  it("shows the step-up requirement when the listing reports it", async () => {
    mockFetch([]);
    vi.mocked(postSignedTrustTask).mockResolvedValue({
      subject: CAROL,
      purpose: "stepUp",
      credentials: [{ credentialId: "0a0b", registeredAt: "2026-09-25T10:04:00Z" }],
      ext: {
        "org.openvtc.webauthn": {
          requirement: { role: "step_up", level: "certified", met: { "0a0b": false } },
        },
      },
    });
    renderWithProviders(<StepUpPasskeysCard did={CAROL} />);

    expect(
      await screen.findByText("Does not meet the step-up passkey requirement (FIDO certified)"),
    ).toBeTruthy();
    expect(screen.getByText("Not recorded")).toBeTruthy();
  });
});
