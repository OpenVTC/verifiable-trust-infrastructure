// The page an administrator sees between signing in and the console when this
// browser holds no key the community accepts.

import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";

vi.mock("@/lib/console-keys-api", async (original) => ({
  ...(await original<typeof import("@/lib/console-keys-api")>()),
  enrolThisBrowser: vi.fn(),
}));

import type { WhoamiResponse } from "@/lib/api";
import { enrolThisBrowser, TooManyKeysError } from "@/lib/console-keys-api";
import { SetupSigning, suggestedLabel } from "@/pages/SetupSigning";
import { renderWithProviders } from "@/test/render";

const WHOAMI = {
  session: { id: "s", subject: "did:key:z6MkAdmin", issuedAt: "", expiresAt: "" },
  roles: ["admin"],
  scopes: [],
} as WhoamiResponse;

afterEach(() => vi.mocked(enrolThisBrowser).mockReset());

describe("setting up signing", () => {
  it("explains why, and enrols with a label naming this browser", async () => {
    vi.mocked(enrolThisBrowser).mockReturnValue(new Promise(() => {}));
    renderWithProviders(
      <SetupSigning whoami={WHOAMI} status={{ state: "unrecognised", consoleDid: "did:key:z6MkOld" }} />,
    );
    expect(screen.getByText(/not one this community recognises/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    expect(await screen.findByRole("button", { name: /waiting for your passkey/i })).toBeTruthy();
    expect(vi.mocked(enrolThisBrowser).mock.calls[0]![0]).toBe(suggestedLabel());
  });

  // A key the VTC does not recognise is, on a fresh install, usually one left
  // from an earlier install at the same address: saying it "expired" or "was
  // revoked" is wrong there, and revoking it afterwards is only a `notFound`.
  it("claims no revocation for a key the community does not recognise, and asks for none", async () => {
    vi.mocked(enrolThisBrowser).mockReturnValue(new Promise(() => {}));
    renderWithProviders(
      <SetupSigning whoami={WHOAMI} status={{ state: "unrecognised", consoleDid: "did:key:z6MkOld" }} />,
    );
    expect(screen.queryByText(/revoked|expired|no longer accepted/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    await screen.findByRole("button", { name: /waiting for your passkey/i });
    expect(vi.mocked(enrolThisBrowser).mock.calls[0]![2]?.revokePrevious).toBeUndefined();
  });

  it("says a listed key was revoked or expired, and asks for no revocation", async () => {
    vi.mocked(enrolThisBrowser).mockReturnValue(new Promise(() => {}));
    const { unmount } = renderWithProviders(
      <SetupSigning
        whoami={WHOAMI}
        status={{
          state: "lapsed",
          consoleDid: "did:key:z6MkOld",
          revokedAt: "2026-10-01T00:00:00Z",
          expiresAt: "2026-10-23T00:00:00Z",
        }}
      />,
    );
    expect(screen.getByText(/signing key was revoked on/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    await screen.findByRole("button", { name: /waiting for your passkey/i });
    expect(vi.mocked(enrolThisBrowser).mock.calls[0]![2]?.revokePrevious).toBeUndefined();
    unmount();

    renderWithProviders(
      <SetupSigning
        whoami={WHOAMI}
        status={{
          state: "lapsed",
          consoleDid: "did:key:z6MkOld",
          revokedAt: null,
          expiresAt: "2026-10-23T00:00:00Z",
        }}
      />,
    );
    expect(screen.getByText(/signing key expired on/i)).toBeTruthy();
  });

  it("revokes another administrator's active key once this browser has its own", async () => {
    vi.mocked(enrolThisBrowser).mockReturnValue(new Promise(() => {}));
    renderWithProviders(
      <SetupSigning
        whoami={WHOAMI}
        status={{
          state: "other-identity",
          consoleDid: "did:key:z6MkTheirs",
          identityDid: "did:key:z6MkBob",
        }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    await screen.findByRole("button", { name: /waiting for your passkey/i });
    expect(vi.mocked(enrolThisBrowser).mock.calls[0]![2]?.revokePrevious).toBe(
      "did:key:z6MkTheirs",
    );
  });

  it("says the passkey is an existing one, possibly on another device", () => {
    renderWithProviders(<SetupSigning whoami={WHOAMI} status={{ state: "no-key" }} />);
    expect(screen.getByText(/does not create a new one/i)).toBeTruthy();
    expect(screen.getByText(/scan it with that device/i)).toBeTruthy();
    // Not signed in by passkey and no wallet in this browser: point at the wallet.
    expect(screen.getByText(/VTA wallet extension/i)).toBeTruthy();
  });

  it("leaves out the wallet pointer for a passkey sign-in", () => {
    const passkeyWhoami = {
      ...WHOAMI,
      session: { ...WHOAMI.session, amr: ["passkey"] },
    } as WhoamiResponse;
    renderWithProviders(<SetupSigning whoami={passkeyWhoami} status={{ state: "no-key" }} />);
    expect(screen.getByText(/does not create a new one/i)).toBeTruthy();
    expect(screen.queryByText(/VTA wallet extension/i)).toBeNull();
  });

  it("says what to do when the identity is at its key limit", async () => {
    vi.mocked(enrolThisBrowser).mockRejectedValue({
      status: 422,
      code: "auth/signing-key/enroll:tooManyKeys",
      message: "too many",
    });
    vi.spyOn(console, "error").mockImplementation(() => {});
    renderWithProviders(<SetupSigning whoami={WHOAMI} status={{ state: "no-key" }} />);
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    expect(await screen.findByText(/maximum number of active signing keys/i)).toBeTruthy();
  });

  it("at the key cap, offers the listed keys and replaces the one chosen", async () => {
    vi.mocked(enrolThisBrowser)
      .mockRejectedValueOnce(
        new TooManyKeysError(
          [
            {
              signingKeyDid: "did:key:z6MkLeastUsed",
              deviceLabel: "Old laptop",
              createdAt: "2026-09-01T00:00:00Z",
              expiresAt: "2026-10-01T00:00:00Z",
            },
            {
              signingKeyDid: "did:key:z6MkRecent",
              deviceLabel: "Phone",
              createdAt: "2026-09-20T00:00:00Z",
              expiresAt: "2026-10-20T00:00:00Z",
            },
          ],
          5,
        ),
      )
      .mockReturnValueOnce(new Promise(() => {}));
    vi.spyOn(console, "error").mockImplementation(() => {});
    renderWithProviders(<SetupSigning whoami={WHOAMI} status={{ state: "no-key" }} />);
    fireEvent.click(screen.getByRole("button", { name: /set up signing/i }));
    fireEvent.click(
      await screen.findByRole("button", { name: /replace it and set up signing/i }),
    );
    // The least recently used is the default choice.
    await screen.findByRole("button", { name: /waiting/i });
    expect(vi.mocked(enrolThisBrowser).mock.calls[1]![2]).toMatchObject({
      replaces: "did:key:z6MkLeastUsed",
    });
  });

  it("offers nothing to click on a browser that cannot sign", () => {
    renderWithProviders(<SetupSigning whoami={WHOAMI} status={{ state: "unsupported" }} />);
    expect(screen.getByText(/this browser cannot sign/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /set up signing/i })).toBeNull();
  });
});

describe("suggestedLabel", () => {
  it("names the browser and the OS", () => {
    expect(
      suggestedLabel(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
      ),
    ).toBe("Chrome on macOS");
    expect(
      suggestedLabel(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
      ),
    ).toBe("Safari on macOS");
    expect(
      suggestedLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0"),
    ).toBe("Firefox on Windows");
  });
});
