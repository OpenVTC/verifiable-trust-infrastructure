// A passkey's device and attestation badge: each trust state in words (never
// colour alone), the record or the requirement absent, and server text shown
// as text — never as markup.

import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  attestationFromExt,
  readAttestation,
  requirementFromExt,
  type PasskeyAttestation,
  type PasskeyListingExt,
} from "@/lib/passkey-attestation";

import { PasskeyDevice } from "./PasskeyDevice";

const YUBIKEY: PasskeyAttestation = {
  trust: "verified",
  format: "packed",
  type: "basicOrAttCa",
  aaguid: "cb69481e-8ff7-4039-93ec-0a2729a154a8",
  description: "YubiKey 5 Series",
  certificationStatus: "FIDO_CERTIFIED_L1",
  trustSource: "fidoMds",
  evaluatedAt: 1_790_000_000,
};

function details(container: HTMLElement) {
  const el = container.querySelector("details");
  if (!el) throw new Error("no details");
  return within(el);
}

describe("PasskeyDevice", () => {
  it("names a verified device with its certification level, format and AAGUID", () => {
    const { container } = render(<PasskeyDevice attestation={YUBIKEY} />);
    expect(screen.getByText("YubiKey 5 Series")).toBeTruthy();
    expect(screen.getByText("Verified · FIDO L1")).toBeTruthy();
    const d = details(container);
    expect(d.getByText("packed")).toBeTruthy();
    expect(d.getByText("cb69481e-8ff7-4039-93ec-0a2729a154a8")).toBeTruthy();
    expect(d.getByText("FIDO Metadata Service")).toBeTruthy();
  });

  it("says Verified alone when no level is reported", () => {
    render(<PasskeyDevice attestation={{ ...YUBIKEY, certificationStatus: undefined }} />);
    expect(screen.getByText("Verified")).toBeTruthy();
  });

  it("gives an unverified passkey's reason on hover and in the details", () => {
    const { container } = render(
      <PasskeyDevice
        attestation={{
          trust: "unverified",
          reason: "noTrustAnchor",
          format: "packed",
          type: "basicOrAttCa",
          aaguid: "00000000-0000-0000-0000-00000000abcd",
          evaluatedAt: 1,
        }}
      />,
    );
    const badge = screen.getByText("Unverified");
    expect(badge.getAttribute("title")).toBe("No trusted root covers this authenticator.");
    expect(details(container).getByText("No trusted root covers this authenticator.")).toBeTruthy();
    // No description: the model is not named.
    expect(screen.getByText("Unknown device")).toBeTruthy();
  });

  it("warns prominently, in words, about an untrusted model", () => {
    render(
      <PasskeyDevice
        attestation={{ ...YUBIKEY, trust: "untrusted", reason: "statusCompromised" }}
      />,
    );
    const badge = screen.getByText("Untrusted");
    expect(badge.className).toContain("pk-badge-untrusted");
    expect(screen.getByText(/reports this authenticator model revoked or compromised/)).toBeTruthy();
  });

  it("shows no attestation neutrally, and explains it is normal", () => {
    const { container } = render(
      <PasskeyDevice
        attestation={{ trust: "none", format: "none", type: "none", evaluatedAt: 1 }}
      />,
    );
    const badge = screen.getByText("No attestation");
    expect(badge.className).toBe("pk-badge");
    expect(screen.getByText("Unknown device")).toBeTruthy();
    expect(details(container).getByText(/nothing is wrong with the passkey/)).toBeTruthy();
    expect(container.querySelector(".pk-device-alert")).toBeNull();
  });

  it("shows a passkey with no record as not recorded, with no details", () => {
    const { container } = render(<PasskeyDevice attestation={undefined} />);
    expect(screen.getByText("Unknown device")).toBeTruthy();
    expect(screen.getByText("Not recorded")).toBeTruthy();
    expect(container.querySelector("details")).toBeNull();
  });

  it("renders HTML in the description and reason as text, never as markup", () => {
    const evil = '<img src=x onerror="alert(1)"><b>Bold</b>';
    const { container } = render(
      <PasskeyDevice
        attestation={{
          ...YUBIKEY,
          description: evil,
          aaguid: "<script>alert(2)</script>",
          format: "<i>packed</i>",
        }}
      />,
    );
    expect(screen.getByText(evil)).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(container.querySelector("i")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(details(container).getByText("<script>alert(2)</script>")).toBeTruthy();
  });

  it("shows whether the role's requirement is met, when the listing says", () => {
    const { rerender } = render(
      <PasskeyDevice
        attestation={YUBIKEY}
        requirement={{ met: true, role: "admin", level: "certified" }}
      />,
    );
    expect(
      screen.getByText("Meets the administrator passkey requirement (FIDO certified)"),
    ).toBeTruthy();
    rerender(
      <PasskeyDevice
        attestation={undefined}
        requirement={{ met: false, role: "step_up", level: "attested" }}
      />,
    );
    expect(
      screen.getByText("Does not meet the step-up passkey requirement (attested)"),
    ).toBeTruthy();
  });

  it("says nothing about a requirement when the listing names none", () => {
    render(<PasskeyDevice attestation={YUBIKEY} />);
    expect(screen.queryByText(/requirement/)).toBeNull();
  });
});

describe("reading a listing's ext", () => {
  // Server JSON: typed by the schema, but `bb` is not what it says.
  const ext = {
    "org.openvtc.webauthn": {
      attestation: { aa: YUBIKEY, bb: { nonsense: true } },
      requirement: { role: "admin", level: "certified", met: { aa: true, bb: "yes" } },
    },
  } as unknown as PasskeyListingExt;

  it("finds a credential's record and requirement by id", () => {
    expect(attestationFromExt(ext, "aa")?.description).toBe("YubiKey 5 Series");
    expect(requirementFromExt(ext, "aa")).toEqual({ met: true, role: "admin", level: "certified" });
  });

  it("drops what is not the documented shape", () => {
    expect(attestationFromExt(ext, "bb")).toBeUndefined();
    expect(requirementFromExt(ext, "bb")).toBeUndefined();
    expect(attestationFromExt(ext, "cc")).toBeUndefined();
    expect(attestationFromExt(ext, "__proto__")).toBeUndefined();
    expect(attestationFromExt(undefined, "aa")).toBeUndefined();
    expect(
      attestationFromExt({ "org.openvtc.webauthn": "x" } as unknown as PasskeyListingExt, "aa"),
    ).toBeUndefined();
  });

  it("is silent about a requirement the daemon does not send", () => {
    const old: PasskeyListingExt = { "org.openvtc.webauthn": { attestation: { aa: YUBIKEY } } };
    expect(requirementFromExt(old, "aa")).toBeUndefined();
  });

  it("reads a trust value from a later release as unknown", () => {
    expect(readAttestation({ ...YUBIKEY, trust: "quantum" })?.trust).toBe("unknown");
    expect(readAttestation({ ...YUBIKEY, description: 42 })?.description).toBeUndefined();
  });
});
