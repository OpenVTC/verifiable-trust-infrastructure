// What a passkey's registration recorded about its attestation, read off the
// passkey listings for display (`docs/04-reference/passkey-attestation.md`).
//
// The record's shape is the generated `PasskeyAttestation` schema
// (`vtc-service/src/passkey_attestation.rs`). Every value in it is still read
// as untrusted — the description in particular comes from third-party FIDO
// metadata — so the readers below accept only the documented shape, drop
// anything else, and every string is rendered as text, never as markup.
//
// The per-role requirement (`ext["org.openvtc.webauthn"].requirement` on the
// console listings, `meetsRequirement` on the member portal's) is the
// generated `PasskeyRequirementStatus` / `MemberPortalPasskey` too. It is
// absent when the role requires nothing (and from an older daemon), and the
// views then show nothing about it.

import type { Schemas } from "./wire-types";

export type PasskeyAttestation = Schemas["PasskeyAttestation"];
export type PasskeyAttestationTrust = Schemas["PasskeyAttestationTrust"];
export type PasskeyAttestationReason = Schemas["PasskeyAttestationReason"];
export type PasskeyListingExt = Schemas["PasskeyListingExt"];
export type PasskeyRequirementRole = Schemas["PasskeyRequirementRole"];
export type PasskeyRequirementLevel = Schemas["PasskeyRequirementLevel"];

/** One passkey against its role's requirement, as a row shows it: the
 *  generated `PasskeyRequirementStatus` narrowed to one credential. `role`
 *  and `level` are absent where the listing names neither (the member
 *  portal's `meetsRequirement`). */
export interface PasskeyRequirementStatus {
  met: boolean;
  role?: PasskeyRequirementRole;
  level?: PasskeyRequirementLevel;
}

/** The `ext` namespace the passkey listings record attestation under. */
export const ATTESTATION_EXT = "org.openvtc.webauthn";

const TRUSTS: readonly PasskeyAttestationTrust[] = [
  "none",
  "selfAttested",
  "verified",
  "unverified",
  "untrusted",
  "unknown",
];

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function optString(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

/** A record as the daemon sent it, or `undefined` when it is not one. A
 *  `trust` value this console does not know reads as `unknown`, as the
 *  daemon's own reader does. */
export function readAttestation(v: unknown): PasskeyAttestation | undefined {
  if (!isObject(v) || typeof v.trust !== "string") return undefined;
  const trust = (TRUSTS as readonly string[]).includes(v.trust)
    ? (v.trust as PasskeyAttestationTrust)
    : "unknown";
  return {
    trust,
    reason: optString(v.reason) as PasskeyAttestationReason | undefined,
    format: optString(v.format) ?? "",
    type: (optString(v.type) ?? "unknown") as PasskeyAttestation["type"],
    aaguid: optString(v.aaguid),
    description: optString(v.description),
    certificationStatus: optString(v.certificationStatus),
    latestStatus: optString(v.latestStatus),
    trustSource: optString(v.trustSource) as PasskeyAttestation["trustSource"],
    evaluatedAt: typeof v.evaluatedAt === "number" ? v.evaluatedAt : 0,
  };
}

type WebauthnExt = NonNullable<PasskeyListingExt[typeof ATTESTATION_EXT]>;

function namespaceOf(ext: PasskeyListingExt | null | undefined): WebauthnExt | undefined {
  const ns: unknown = isObject(ext) ? ext[ATTESTATION_EXT] : undefined;
  return isObject(ns) ? (ns as WebauthnExt) : undefined;
}

/** The record a listing's `ext` holds for `credentialId`, if any. */
export function attestationFromExt(
  ext: PasskeyListingExt | null | undefined,
  credentialId: string,
): PasskeyAttestation | undefined {
  const records: unknown = namespaceOf(ext)?.attestation;
  if (!isObject(records) || !Object.hasOwn(records, credentialId)) return undefined;
  return readAttestation(records[credentialId]);
}

/** Whether `credentialId` meets the requirement a listing's `ext` names, or
 *  `undefined` when it names none or says nothing of this credential. */
export function requirementFromExt(
  ext: PasskeyListingExt | null | undefined,
  credentialId: string,
): PasskeyRequirementStatus | undefined {
  const req = namespaceOf(ext)?.requirement;
  // Typed by the schema, still checked: it is the server's JSON.
  if (!isObject(req) || !isObject(req.met) || !Object.hasOwn(req.met, credentialId)) {
    return undefined;
  }
  const met: unknown = req.met[credentialId];
  if (typeof met !== "boolean") return undefined;
  return { met, role: req.role, level: req.level };
}

// ── Words ──────────────────────────────────────────────────────────────

/** `FIDO_CERTIFIED_L1plus` → `FIDO L1+`; `undefined` for a status that names
 *  no certification level. */
export function certificationLabel(status: string | null | undefined): string | undefined {
  switch (status) {
    case "FIDO_CERTIFIED":
    case "FIDO_CERTIFIED_L1":
      return "FIDO L1";
    case "FIDO_CERTIFIED_L1plus":
      return "FIDO L1+";
    case "FIDO_CERTIFIED_L2":
      return "FIDO L2";
    case "FIDO_CERTIFIED_L2plus":
      return "FIDO L2+";
    case "FIDO_CERTIFIED_L3":
      return "FIDO L3";
    case "FIDO_CERTIFIED_L3plus":
      return "FIDO L3+";
    default:
      return undefined;
  }
}

const REASONS: Record<string, string> = {
  noTrustAnchor: "No trusted root covers this authenticator.",
  chainNotTrusted: "Its certificate chain does not reach a trusted root.",
  metadataUnavailable: "FIDO metadata was not available when it was registered.",
  nonConformingCertificate: "Its attestation certificate does not follow its format's profile.",
  unsupportedAlgorithm: "Its signature algorithm is not one verified here.",
  unsupportedFormat: "Its attestation format is not one verified here.",
  deprecatedFormat: "It used a deprecated attestation format.",
  statusCompromised: "FIDO metadata reports the model revoked or compromised.",
  trustNotConfigured: "This community holds no attestation trust to check it against.",
};

/** A short human reason for `unverified` / `untrusted`. */
export function reasonText(reason: string | null | undefined): string | undefined {
  if (!reason) return undefined;
  return REASONS[reason] ?? "The reason recorded is not one this console knows.";
}

const ROLES: Record<PasskeyRequirementRole, string> = {
  admin: "administrator",
  step_up: "step-up",
  member: "member",
};

const LEVELS: Record<PasskeyRequirementLevel, string> = {
  attested: "attested",
  configured: "a configured root",
  certified: "FIDO certified",
};

/** "Meets the administrator requirement (FIDO certified)" and the like. */
export function requirementText(status: PasskeyRequirementStatus): string {
  const role = status.role ? ROLES[status.role] ?? status.role : undefined;
  const subject = role ? `the ${role} passkey requirement` : "this community's passkey requirement";
  const level = status.level ? LEVELS[status.level] ?? status.level : undefined;
  return `${status.met ? "Meets" : "Does not meet"} ${subject}${level ? ` (${level})` : ""}`;
}

const TRUST_SOURCES: Record<string, string> = {
  fidoMds: "FIDO Metadata Service",
  configured: "A root this community configured",
};

export function trustSourceText(source: string | null | undefined): string | undefined {
  if (!source) return undefined;
  return TRUST_SOURCES[source] ?? source;
}
