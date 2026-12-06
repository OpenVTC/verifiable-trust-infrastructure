// A passkey's device, as its registration's attestation record describes it:
// the model's name (or "Unknown device"), a trust badge, whether it meets its
// role's requirement when one is configured, and the record's details behind
// a disclosure. Shared by the console's passkey lists and the member portal.
//
// Every value shown here is server-provided and rendered as React text, never
// as markup: the description is FIDO metadata, which this page does not
// trust. Each state is said in words as well as colour.

import { TriangleAlert, CircleCheck, CircleSlash, ShieldCheck, ShieldQuestion } from "lucide-react";

import { formatEpoch } from "@/lib/format";
import {
  certificationLabel,
  reasonText,
  requirementText,
  trustSourceText,
  type PasskeyAttestation,
  type PasskeyRequirementStatus,
} from "@/lib/passkey-attestation";

import "./PasskeyDevice.css";

export function PasskeyDevice({
  attestation,
  requirement,
  name,
}: {
  /** The record, or `undefined` when the passkey has none (registered before
   *  attestation was recorded). */
  attestation: PasskeyAttestation | undefined;
  /** Whether it meets its role's requirement; `undefined` hides the line. */
  requirement?: PasskeyRequirementStatus;
  /** The passkey's own label, for the disclosure's accessible name. */
  name?: string;
}) {
  const device = attestation?.description?.trim() || undefined;
  return (
    <div className="pk-device">
      <div className="pk-device-line">
        <span className={device ? "pk-device-name" : "pk-device-name muted"}>
          {device ?? "Unknown device"}
        </span>
        <TrustBadge attestation={attestation} />
        {requirement && <RequirementBadge status={requirement} />}
      </div>
      {attestation?.trust === "untrusted" && (
        <p className="pk-device-alert">
          <TriangleAlert size={14} aria-hidden="true" />
          <span>
            FIDO metadata reports this authenticator model revoked or compromised. Consider
            revoking this passkey.
          </span>
        </p>
      )}
      {attestation && <Details attestation={attestation} name={name ?? device} />}
    </div>
  );
}

function TrustBadge({ attestation }: { attestation: PasskeyAttestation | undefined }) {
  if (!attestation) {
    return (
      <span className="pk-badge" title="Registered before this community recorded attestation.">
        Not recorded
      </span>
    );
  }
  switch (attestation.trust) {
    case "verified": {
      const level = certificationLabel(attestation.certificationStatus);
      return (
        <span className="pk-badge pk-badge-verified">
          <ShieldCheck size={12} aria-hidden="true" />
          {level ? `Verified · ${level}` : "Verified"}
        </span>
      );
    }
    case "unverified":
      return (
        <span
          className="pk-badge pk-badge-unverified"
          title={reasonText(attestation.reason) ?? "Its provenance could not be established."}
        >
          <ShieldQuestion size={12} aria-hidden="true" />
          Unverified
        </span>
      );
    case "untrusted":
      return (
        <span className="pk-badge pk-badge-untrusted">
          <TriangleAlert size={12} aria-hidden="true" />
          Untrusted
        </span>
      );
    case "selfAttested":
      return (
        <span className="pk-badge" title="Signed by the passkey's own key: it says nothing about the device.">
          Self-attested
        </span>
      );
    case "none":
      return (
        <span
          className="pk-badge"
          title="The device did not say what it is. Phones and password managers usually don't."
        >
          No attestation
        </span>
      );
    default:
      return <span className="pk-badge">Attestation unknown</span>;
  }
}

function RequirementBadge({ status }: { status: PasskeyRequirementStatus }) {
  const text = requirementText(status);
  return status.met ? (
    <span className="pk-badge pk-badge-verified">
      <CircleCheck size={12} aria-hidden="true" />
      {text}
    </span>
  ) : (
    <span className="pk-badge pk-badge-untrusted">
      <CircleSlash size={12} aria-hidden="true" />
      {text}
    </span>
  );
}

function Details({ attestation, name }: { attestation: PasskeyAttestation; name?: string }) {
  const reason = reasonText(attestation.reason);
  const rows: [string, string | null | undefined, boolean?][] = [
    ["Attestation", trustText(attestation.trust)],
    ["Reason", reason],
    ["Format", attestation.format || undefined, true],
    ["AAGUID", attestation.aaguid, true],
    ["Certification", attestation.certificationStatus, true],
    ["Latest status", attestation.latestStatus, true],
    ["Trusted by", trustSourceText(attestation.trustSource)],
    ["Checked", attestation.evaluatedAt ? formatEpoch(attestation.evaluatedAt) : undefined],
  ];
  return (
    <details className="pk-device-details">
      <summary>
        Attestation details
        {name && <span className="pk-sr-only"> for {name}</span>}
      </summary>
      {attestation.trust === "none" && (
        <p className="muted">
          The device did not say what make or model it is. That is normal for phones and
          password managers, and nothing is wrong with the passkey.
        </p>
      )}
      <dl>
        {rows
          .filter(([, value]) => value != null)
          .map(([label, value, mono]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{mono ? <code>{value}</code> : value}</dd>
            </div>
          ))}
      </dl>
    </details>
  );
}

function trustText(trust: PasskeyAttestation["trust"]): string {
  switch (trust) {
    case "verified":
      return "Verified: its certificate chain reaches a trusted root.";
    case "unverified":
      return "Unverified: the statement is valid but its provenance is not established.";
    case "untrusted":
      return "Untrusted: the model is reported revoked or compromised.";
    case "selfAttested":
      return "Self-attested: signed by the passkey's own key.";
    case "none":
      return "None sent.";
    default:
      return "Not one this console knows.";
  }
}
