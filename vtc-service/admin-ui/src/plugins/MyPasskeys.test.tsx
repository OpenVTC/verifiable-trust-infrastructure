// An administrator's own passkeys: each row names its device from the
// listing's attestation record (`ext["org.openvtc.webauthn"].attestation`).

import { screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { fetchPasskeys } from "@/lib/my-passkeys-api";
import { mockFetch, renderWithProviders } from "@/test/render";

import { MyPasskeys } from "./myPasskeys";

vi.mock("@/lib/my-passkeys-api", async (original) => ({
  ...(await original<typeof import("@/lib/my-passkeys-api")>()),
  fetchPasskeys: vi.fn(),
}));
vi.mock("@/lib/viewer", async (original) => ({
  ...(await original<typeof import("@/lib/viewer")>()),
  useViewerDid: () => null,
}));

const CREDENTIAL = {
  credentialId: "aa11",
  deviceLabel: "Work key",
  registeredAt: "2026-09-25T10:04:00Z",
  transports: ["usb"],
};

describe("MyPasskeys", () => {
  it("shows the device and its attestation for each passkey", async () => {
    mockFetch([]);
    vi.mocked(fetchPasskeys).mockResolvedValue({
      credentials: [CREDENTIAL, { ...CREDENTIAL, credentialId: "bb22", deviceLabel: "Laptop" }],
      ext: {
        "org.openvtc.webauthn": {
          attestation: {
            aa11: {
              trust: "unverified",
              reason: "metadataUnavailable",
              format: "packed",
              type: "basicOrAttCa",
              aaguid: "cb69481e-8ff7-4039-93ec-0a2729a154a8",
              evaluatedAt: 1,
            },
          },
        },
      },
    });
    renderWithProviders(<MyPasskeys />);

    expect(await screen.findByText("Unverified")).toBeTruthy();
    expect(screen.getByText("cb69481e-8ff7-4039-93ec-0a2729a154a8")).toBeTruthy();
    // The second has no record.
    expect(screen.getByText("Not recorded")).toBeTruthy();
    expect(screen.getAllByText("Unknown device")).toHaveLength(2);
  });

  it("renders a listing with no ext at all", async () => {
    mockFetch([]);
    vi.mocked(fetchPasskeys).mockResolvedValue({ credentials: [CREDENTIAL] });
    renderWithProviders(<MyPasskeys />);
    expect(await screen.findByText("Work key")).toBeTruthy();
    expect(screen.getByText("Not recorded")).toBeTruthy();
    expect(screen.queryByText(/requirement/)).toBeNull();
  });
});
