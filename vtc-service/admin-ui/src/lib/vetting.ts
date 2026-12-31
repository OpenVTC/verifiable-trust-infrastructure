// Peer identity vetting, in the words an admin deciding a join request needs.
//
// The daemon records vetting in its own vocabulary: failure codes
// (`issuer-not-vetter`), needs in the `vetting:*` grammar
// (`vetting:method:inPerson:1`), method and relationship tokens. This module
// turns each into a sentence and keeps the code beside it, so a panel says
// what happened while an admin who needs the exact value — to search the audit
// trail, or to write a policy — can still find it.
//
// It also mirrors the checks the daemon runs on what the console sends, so a
// form can say what is wrong before a request is refused. The shapes are the
// published specifications' (`wire-types.ts`); the daemon checks each against
// its schema, plus the rules a schema cannot state
// (`vta_sdk::protocols::vetting::CheckShape`):
//
//   - `validateRequirements` is the `VettingRequirements` definition of
//     `vtc/join-requests/manifest/0.4`, plus its rule that every `minByMethod`
//     method is accepted.
//   - `validateBranding` is that manifest's `CommunityBranding` definition.
//   - `buildListBody` is `vtc/vetting/vetters/list/0.1`'s payload, plus its
//     rule that `eventTo` is not before `eventFrom`.
//   - the grant and sweep bounds are `MIN_/MAX_VETTER_GRANT_VALIDITY_SECONDS`
//     (the grant schema's own) and `MIN_/MAX_AUTO_GRANT_SWEEP_MINUTES`.
//
// The daemon stays the authority: it runs every one of these again, and makes
// the one check this module cannot — that a `statementType` is a predicate the
// community registered (its accept list).
//
// The last section turns those same rules around: a criterion the console edits
// is a draft of text, and `criterionProblems` answers it with the sentences
// above rather than a second set of rules.

import type {
  AcceptsCriterion,
  CommunityBranding,
  JoinRequestVetting,
  JoinRequestVettingStatement,
  RegisterAcceptsBody,
  VetterGrantRow,
  VetterListBody,
  VettingMethod,
  VettingRelationship,
  VettingRequirements,
  VettingRevocationRow,
} from "@/lib/wire-types";

export type { VettingRequirements };

// ── Methods and relationships ───────────────────────────────────────────

export const VETTING_METHODS: readonly VettingMethod[] = [
  "inPerson",
  "video",
  "priorAcquaintance",
];

const METHOD_LABELS: Record<VettingMethod, string> = {
  inPerson: "In person",
  video: "Video call",
  priorAcquaintance: "Prior acquaintance",
};

/** How a statement was made, as it reads after "made …". */
const METHOD_PHRASES: Record<VettingMethod, string> = {
  inPerson: "in person",
  video: "over video",
  priorAcquaintance: "by a vetter who already knew the applicant",
};

export function isVettingMethod(value: unknown): value is VettingMethod {
  return (
    typeof value === "string" &&
    (VETTING_METHODS as readonly string[]).includes(value)
  );
}

/** A method's name; an unknown token is shown as it came. */
export function methodLabel(method: string): string {
  return isVettingMethod(method) ? METHOD_LABELS[method] : method;
}

/** A vetter's declared relationship to the applicant. */
export type DeclaredRelationship = VettingRelationship;

export const DECLARED_RELATIONSHIPS: readonly DeclaredRelationship[] = [
  "none",
  "communityColleague",
  "sameEmployer",
  "family",
  "otherPersonal",
];

const RELATIONSHIP_LABELS: Record<DeclaredRelationship, string> = {
  none: "No prior relationship",
  communityColleague: "Community colleague",
  sameEmployer: "Same employer",
  family: "Family member",
  otherPersonal: "Other personal relationship",
};

function isRelationship(value: string): value is DeclaredRelationship {
  return (DECLARED_RELATIONSHIPS as readonly string[]).includes(value);
}

export function relationshipLabel(value: string | null | undefined): string {
  if (!value) return "Not declared";
  return isRelationship(value) ? RELATIONSHIP_LABELS[value] : value;
}

// ── Statement outcomes ──────────────────────────────────────────────────

/** A sentence for the admin, and the daemon's own code for it. */
export interface Explained {
  text: string;
  code: string;
}

const FAILURE_TEXT: Record<string, string> = {
  unverified: "Its proof, type, validity dates or contents did not verify.",
  "subject-not-applicant":
    "It vouches for someone other than the applicant who presented it.",
  "wrong-statement-type": "It is not the kind of statement this criterion counts.",
  "issuer-not-vetter":
    "Its signer was not an eligible vetter: a current member holding an unrevoked vetter grant from before they signed.",
  revoked: "Its vetter withdrew it before the decision.",
  "wrong-community": "It was made for a different community.",
  "method-not-accepted": "This criterion does not accept the vetting method it records.",
  "documentation-not-accepted":
    "The documents its vetter checked are not ones this criterion accepts.",
  "claim-not-verified":
    "Its vetter did not verify every claim this criterion requires.",
  "too-old": "It is older than this criterion allows.",
  "same-vetter":
    "Its vetter has a more recent statement here, and each vetter counts once.",
};

export function explainFailure(code: string): Explained {
  return {
    code,
    text:
      FAILURE_TEXT[code] ??
      "It did not count, for a reason this console does not recognise.",
  };
}

export type Tone = "ok" | "warn" | "bad";

export interface StatementVerdict {
  tone: Tone;
  label: string;
  reasons: Explained[];
}

const WITHDRAWN_SINCE: Explained = {
  code: "withdrawnNow",
  text: "Its vetter has withdrawn it since the decision.",
};

/** Whether one presented statement counted, and every reason it did not. */
export function statementVerdict(
  statement: JoinRequestVettingStatement,
): StatementVerdict {
  if (statement.counted) {
    return statement.withdrawnNow
      ? {
          tone: "warn",
          label: "Counted, since withdrawn",
          reasons: [
            {
              ...WITHDRAWN_SINCE,
              text: `${WITHDRAWN_SINCE.text} An admission it helped grant may need review.`,
            },
          ],
        }
      : { tone: "ok", label: "Counted", reasons: [] };
  }
  // The daemon lists every reason; the flags are a fallback for facts recorded
  // with none, so a statement never reads "not counted" without a why.
  const codes = statement.failures.length
    ? statement.failures
    : [
        ...(statement.verified ? [] : ["unverified"]),
        ...(statement.eligible ? [] : ["issuer-not-vetter"]),
        ...(statement.revoked ? ["revoked"] : []),
      ];
  const reasons = codes.map(explainFailure);
  if (statement.withdrawnNow && !statement.revoked) reasons.push(WITHDRAWN_SINCE);
  return { tone: "bad", label: "Not counted", reasons };
}

// ── What is still needed ────────────────────────────────────────────────

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n} ${n === 1 ? one : many}`;

/** One entry of a verdict's `needs`, in plain words. */
export function explainNeed(raw: string): Explained {
  const statements = /^vetting:statements:(\d+)$/.exec(raw);
  if (statements) {
    const n = Number(statements[1]);
    return {
      code: raw,
      text: `Statements from ${plural(n, "more eligible vetter")}.`,
    };
  }
  const method = /^vetting:method:([A-Za-z]+):(\d+)$/.exec(raw);
  if (method && isVettingMethod(method[1])) {
    const n = Number(method[2]);
    return {
      code: raw,
      text: `${plural(n, "more counted statement")} made ${METHOD_PHRASES[method[1]]}.`,
    };
  }
  if (raw === "vetting:invitation") {
    return {
      code: raw,
      text: "An invitation. The vetting is met, and this criterion also requires an invitation credential.",
    };
  }
  if (raw === "vetting") {
    return { code: raw, text: "More vetting, without a stated amount." };
  }
  return { code: raw, text: raw };
}

export interface FactsHeadline {
  tone: Tone;
  title: string;
  detail: string;
}

/**
 * The one line an admin reads first, in the order the default join policy
 * weighs the facts: different identities, then a shortfall, then an
 * independence cap, then an outstanding invitation.
 */
export function factsHeadline(facts: JoinRequestVetting): FactsHeadline {
  if (facts.satisfied) {
    return {
      tone: "ok",
      title: "Vetting requirements met",
      detail: `${plural(facts.distinctCountedVetters, "distinct vetter")} counted, the vetters agree on who the applicant is, and the independence rules hold.`,
    };
  }
  if (!facts.commitmentsConsistent) {
    return {
      tone: "bad",
      title: "Vetters verified different identities",
      detail:
        "The counted statements do not describe the same person. Find out why before admitting this applicant.",
    };
  }
  if (facts.needs.length > 0) {
    return {
      tone: "warn",
      title: "Vetting is incomplete",
      detail: "The applicant has not yet gathered enough counted statements.",
    };
  }
  if (!facts.independenceOk) {
    return {
      tone: "warn",
      title: "Too many vetters share a relationship with the applicant",
      detail:
        "There are enough statements, but more of them declare the same relationship than this criterion allows.",
    };
  }
  return {
    tone: "warn",
    title: "Vetting requirements not met",
    detail: facts.invitationRequired
      ? "This criterion also requires an invitation credential."
      : "The recorded facts do not satisfy the criterion.",
  };
}

// ── Durations ───────────────────────────────────────────────────────────

type Units = ReadonlyArray<readonly [string, number]>;

function accumulate(
  part: string,
  units: Units,
): { seconds: number; any: boolean } | null {
  let seconds = 0;
  let digits = "";
  let next = 0;
  let any = false;
  for (const c of part) {
    if (c >= "0" && c <= "9") {
      digits += c;
      continue;
    }
    // Each unit at most once, and only after the ones before it.
    const offset = units.slice(next).findIndex(([unit]) => unit === c);
    if (offset === -1 || digits === "") return null;
    seconds += Number(digits) * units[next + offset]![1];
    next += offset + 1;
    digits = "";
    any = true;
  }
  return digits === "" ? { seconds, any } : null;
}

/**
 * Seconds in an ISO 8601 duration, or `null` for one the daemon refuses.
 * `parse_iso8601_duration`: weeks and days, then a `T` part with hours,
 * minutes and seconds. Years and months are refused — their length depends on
 * the calendar.
 */
export function parseIsoDuration(value: string): number | null {
  if (!value.startsWith("P")) return null;
  const rest = value.slice(1);
  const t = rest.indexOf("T");
  const date = accumulate(t === -1 ? rest : rest.slice(0, t), [
    ["W", 604_800],
    ["D", 86_400],
  ]);
  if (!date) return null;
  let timeSeconds = 0;
  let timeAny = false;
  if (t !== -1) {
    const time = accumulate(rest.slice(t + 1), [
      ["H", 3_600],
      ["M", 60],
      ["S", 1],
    ]);
    if (!time || !time.any) return null;
    timeSeconds = time.seconds;
    timeAny = true;
  }
  if (!date.any && !timeAny) return null;
  const total = date.seconds + timeSeconds;
  return Number.isSafeInteger(total) ? total : null;
}

/** `10368000` → `120 days`; `129600` → `1 day 12 hours`. */
export function describeSeconds(total: number): string {
  const days = Math.floor(total / 86_400);
  const hours = Math.floor((total % 86_400) / 3_600);
  const minutes = Math.floor((total % 3_600) / 60);
  const seconds = total % 60;
  const parts = [
    days ? plural(days, "day") : "",
    hours ? plural(hours, "hour") : "",
    minutes ? plural(minutes, "minute") : "",
    seconds ? plural(seconds, "second") : "",
  ].filter(Boolean);
  return parts.length ? parts.join(" ") : "0 seconds";
}

// ── Vetting requirements (manifest 0.2) ─────────────────────────────────
//
// `VettingRequirements` is the manifest specification's own definition,
// aliased in `wire-types.ts`. `validateRequirements` still takes `unknown`: it
// reports on a criterion stored before a rule existed, which need not match.

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const chars = (s: string) => [...s].length;

/** Characters RFC 3986 allows in a URI. */
const URI_CHARACTERS = /^[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*$/;

export type HttpsUriProblem = "whitespace" | "length" | "notHttpsUri";

/**
 * What stops `value` being a member the manifest and vetter schemas give
 * `format: uri`, `^https://` and `maxLength: 2048` — an absolute https URI with
 * a host — or `null`. Mirrors `shape::https_uri`: the schema validator does not
 * assert `format`, so the daemon checks it by hand and so does the console.
 */
export function httpsUriProblem(value: string): HttpsUriProblem | null {
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(value)) return "whitespace";
  if (chars(value) > 2048) return "length";
  const rest = value.startsWith("https://") ? value.slice("https://".length) : null;
  if (rest === null || rest === "" || /^[/?#]/.test(rest)) return "notHttpsUri";
  if (!URI_CHARACTERS.test(value) || /%(?![0-9A-Fa-f]{2})/.test(value)) {
    return "notHttpsUri";
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname ? null : "notHttpsUri";
  } catch {
    return "notHttpsUri";
  }
}

const isCount = (v: unknown): v is number =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 4_294_967_295;
const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((s) => typeof s === "string");

/** The most credentials one application may carry, and so the most statements
 *  a criterion can ask for. */
const MAX_STATEMENTS = 32;

/** The most statements one hidden-vetting proof may carry. */
const MAX_HIDDEN_STATEMENTS = 64;

const ROLE = /^[a-zA-Z][a-zA-Z0-9_-]*$/;
const TOKEN = /^[a-z][a-zA-Z0-9]*$/;

const DURATION_NAMES = {
  maxStatementAge: "The maximum statement age",
  decisionSla: "The decision deadline",
  requirementsGrace: "The requirements grace period",
} as const;

/**
 * Every problem with a `vetting` requirements object, as sentences an admin can
 * act on; empty when the daemon would accept it (bar the endorsement-type
 * registration only the daemon can check). With `hiddenVetting` on, the
 * number of statements has the limit of one proof instead.
 */
export function validateRequirements(value: unknown, hiddenVetting = false): string[] {
  if (!isObject(value)) {
    return ["The vetting requirements must be an object."];
  }
  const problems: string[] = [];
  const v = value;

  if (typeof v.version !== "string" || !/^[0-9]+\.[0-9]+$/.test(v.version)) {
    problems.push(
      `Set version to MAJOR.MINOR, like "0.1"${
        typeof v.version === "string" ? `; "${v.version}" is not` : ""
      }.`,
    );
  }

  if (
    typeof v.statementType !== "string" ||
    v.statementType === "" ||
    chars(v.statementType) > 512
  ) {
    problems.push(
      "Set statementType to the predicate IRI a counted statement carries, up to 512 characters.",
    );
  }

  if (!isCount(v.minStatements) || v.minStatements === 0) {
    problems.push(
      v.minStatements === 0
        ? "Require at least 1 statement. A criterion that needs no vetting should have no vetting requirements."
        : "Set minStatements to a whole number of at least 1.",
    );
  } else if (hiddenVetting && v.minStatements > MAX_HIDDEN_STATEMENTS) {
    problems.push(
      `Require at most ${MAX_HIDDEN_STATEMENTS} statements. A hidden-vetting proof carries at most ${MAX_HIDDEN_STATEMENTS}, so nobody can present ${v.minStatements}.`,
    );
  } else if (!hiddenVetting && v.minStatements > MAX_STATEMENTS) {
    problems.push(
      `Require at most ${MAX_STATEMENTS} statements. An application carries at most ${MAX_STATEMENTS} credentials, so nobody can present ${v.minStatements}.`,
    );
  }

  const accepted: VettingMethod[] = [];
  if (!Array.isArray(v.acceptedMethods) || v.acceptedMethods.length === 0) {
    problems.push("Accept at least one vetting method.");
  } else {
    for (const m of v.acceptedMethods) {
      if (isVettingMethod(m)) accepted.push(m);
      else problems.push(unknownMethod(m));
    }
  }

  if (v.minByMethod !== undefined) {
    if (!isObject(v.minByMethod)) {
      problems.push("minByMethod must map a method to a minimum count.");
    } else {
      for (const [method, n] of Object.entries(v.minByMethod)) {
        if (!isVettingMethod(method)) {
          problems.push(unknownMethod(method));
        } else if (accepted.length > 0 && !accepted.includes(method)) {
          // With no usable method list the problem is already named above;
          // repeating it once per floor would bury it.
          problems.push(
            `A minimum is set for ${METHOD_LABELS[method].toLowerCase()} statements, which this criterion does not accept. Accept the method, or remove its minimum.`,
          );
        }
        if (!isCount(n)) {
          problems.push(`The minimum for ${method} must be a whole number.`);
        }
      }
    }
  }

  const role = isObject(v.eligibleVetters) ? v.eligibleVetters.role : undefined;
  if (typeof role !== "string" || !ROLE.test(role) || role.length > 128) {
    problems.push(
      "Set eligibleVetters.role to the role a vetter holds, like \"vetter\": a letter, then letters, digits, _ or -, up to 128 characters.",
    );
  }

  if (v.acceptedDocumentClasses !== undefined) {
    const classes = v.acceptedDocumentClasses;
    if (
      !isStringArray(classes) ||
      classes.some((c) => !TOKEN.test(c) || c.length > 64)
    ) {
      problems.push(
        "Write each accepted document class as a lowerCamelCase token, like passport or nationalId, up to 64 characters.",
      );
    }
  }

  for (const member of ["requiredClaims", "optionalClaims"] as const) {
    if (v[member] !== undefined && !isStringArray(v[member])) {
      problems.push(`${member} must be a list of claim types.`);
    }
  }

  if (v.governanceFrameworkUrl !== undefined) {
    const url = v.governanceFrameworkUrl;
    if (typeof url !== "string" || httpsUriProblem(url) !== null) {
      problems.push(
        "The governance framework address must be a complete https:// URL of at most 2048 characters, with no spaces.",
      );
    }
  }

  for (const [member, name] of Object.entries(DURATION_NAMES)) {
    const d = v[member];
    if (d === undefined) continue;
    if (typeof d !== "string" || d.length > 32 || parseIsoDuration(d) === null) {
      problems.push(
        `${name}${typeof d === "string" ? ` "${d}"` : ""} is not a duration the community can apply. Use weeks, days, hours, minutes or seconds, like P120D; months and years vary in length.`,
      );
    }
  }

  if (v.independence !== undefined) {
    const ind = v.independence;
    if (!isObject(ind)) {
      problems.push("independence must be an object.");
    } else {
      const caps = ind.maxByDeclaredRelationship;
      if (caps !== undefined) {
        if (!isObject(caps)) {
          problems.push(
            "maxByDeclaredRelationship must map a relationship to a maximum count.",
          );
        } else {
          for (const [rel, n] of Object.entries(caps)) {
            if (!isRelationship(rel)) {
              problems.push(
                `"${rel}" is not a declared relationship. Use ${DECLARED_RELATIONSHIPS.join(", ")}.`,
              );
            }
            if (!isCount(n)) {
              problems.push(`The cap for ${rel} must be a whole number.`);
            }
          }
        }
      }
      const consistent = ind.requireConsistentIdentityCommitment;
      if (consistent !== undefined && typeof consistent !== "boolean") {
        problems.push("requireConsistentIdentityCommitment must be true or false.");
      }
    }
  }

  if (
    v.invitation !== undefined &&
    !["required", "optional", "none"].includes(v.invitation as string)
  ) {
    problems.push('Set invitation to "required", "optional" or "none".');
  }

  return problems;
}

function unknownMethod(method: unknown): string {
  return `${JSON.stringify(method)} is not a vetting method. Use inPerson, video or priorAcquaintance.`;
}

/** Valid requirements, in sentences, in the order an applicant meets them. */
export function summarizeRequirements(r: VettingRequirements): string[] {
  const lines = [
    `Statements from at least ${plural(r.minStatements, "distinct eligible vetter")}.`,
  ];
  for (const method of VETTING_METHODS) {
    const n = r.minByMethod?.[method];
    if (n) lines.push(`At least ${n} of them made ${METHOD_PHRASES[method]}.`);
  }
  lines.push(
    `Methods that count: ${r.acceptedMethods.map(methodLabel).join(", ")}.`,
  );
  lines.push(`Vetters hold the "${r.eligibleVetters.role}" role.`);
  if (r.requiredClaims?.length) {
    lines.push(`Each vetter verifies: ${r.requiredClaims.join(", ")}.`);
  }
  lines.push(
    r.acceptedDocumentClasses
      ? `Vetters may rely only on: ${r.acceptedDocumentClasses.join(", ") || "no documents"}.`
      : "Each vetter decides which documents they accept.",
  );
  const age = r.maxStatementAge ? parseIsoDuration(r.maxStatementAge) : null;
  if (age !== null) {
    lines.push(`A statement counts for ${describeSeconds(age)} after it is made.`);
  }
  for (const rel of DECLARED_RELATIONSHIPS) {
    const cap = r.independence?.maxByDeclaredRelationship?.[rel];
    if (cap === undefined) continue;
    lines.push(
      cap === 0
        ? `No counted statements from vetters declaring "${RELATIONSHIP_LABELS[rel]}".`
        : `At most ${plural(cap, "counted statement")} from vetters declaring "${RELATIONSHIP_LABELS[rel]}".`,
    );
  }
  if (r.independence?.requireConsistentIdentityCommitment) {
    lines.push("Every vetter must have verified the same identity.");
  }
  if (r.invitation === "required") {
    lines.push("An invitation credential is required as well.");
  } else if (r.invitation === "optional") {
    lines.push("An invitation credential may be presented.");
  }
  const sla = r.decisionSla ? parseIsoDuration(r.decisionSla) : null;
  if (sla !== null) {
    lines.push(
      `A referred application is decided within ${describeSeconds(sla)}.`,
    );
  }
  const grace = r.requirementsGrace ? parseIsoDuration(r.requirementsGrace) : null;
  if (grace !== null) {
    lines.push(
      `Applications started under earlier requirements keep them for ${describeSeconds(grace)} (not yet applied by this community).`,
    );
  }
  return lines;
}

// ── Editing an admission criterion ──────────────────────────────────────
//
// A form holds text; the daemon stores numbers, lists and absent members. These
// convert between the two, and deliberately do **no** policy checking of their
// own: a draft becomes a requirements object, and `validateRequirements` above
// — the daemon's rules, written once — says whether it may be saved. A number
// that does not parse becomes `NaN`, which `isCount` refuses and the existing
// sentence explains, rather than a second wording of the same rule here.
//
// The distinction the form has to carry that the wire does not: an **absent**
// member and an empty one mean different things. No `acceptedDocumentClasses`
// means each vetter decides what they accept (D16); an empty list means they
// may rely on nothing. So the draft keeps `documentFloor` beside the list.

/**
 * The predicate a Vetting Statement carries in `credentialSubject.predicate`:
 * the DTG VSC predicate registry's `vetted/1`
 * (`vta_sdk::protocols::vetting::VETTED_PREDICATE`).
 *
 * An IRI, not a schema, so it has no generated type to alias. The community
 * accepts it out of the box (the daemon seeds the registry's core predicates
 * once), and a criterion that counts anything else is not peer identity
 * vetting. The daemon is still the authority on what is registered.
 */
export const VETTED_PREDICATE = "https://registry.trustoverip.org/dtg/vsc/vetted/1";

/** An admission criterion's vetting requirements, as a form holds them. */
export interface RequirementsDraft {
  version: string;
  statementType: string;
  minStatements: string;
  acceptedMethods: Record<VettingMethod, boolean>;
  minByMethod: Record<VettingMethod, string>;
  role: string;
  requiredClaims: string;
  optionalClaims: string;
  maxStatementAge: string;
  /** Whether the community sets a floor on documentation at all. */
  documentFloor: boolean;
  acceptedDocumentClasses: string;
  requireConsistentIdentityCommitment: boolean;
  relationshipCaps: Record<DeclaredRelationship, string>;
  invitation: "" | "required" | "optional" | "none";
  decisionSla: string;
  requirementsGrace: string;
  governanceFrameworkUrl: string;
}

/** How a submission meeting a criterion is decided. */
export type Admission = "automatic" | "review";

/** Whose credentials meet a criterion's query. */
export type CredentialIssuers = "community" | "recognised" | "any";

/**
 * The whole criterion: what it is called, how a submission meeting it is
 * decided, and the requirements it states — credentials, vetting, an
 * invitation — any of them, or none.
 */
export interface CriterionDraft {
  id: string;
  description: string;
  admission: Admission;
  /** Whether this criterion asks for credentials at all. */
  asksCredentials: boolean;
  /** The DCQL query, as JSON text. Kept verbatim unless the admin edits it. */
  query: string;
  credentialIssuers: CredentialIssuers;
  /** Whether this criterion requires an invitation this community issued. */
  invitationRequired: boolean;
  /** Whether this criterion asks for vetting at all. */
  vets: boolean;
  requirements: RequirementsDraft;
}

/**
 * The query a criterion that asks for credentials starts from: a membership
 * credential. It is a starting point, not a rule. The daemon validates the
 * query structurally and checks every type it references, so an edited one is
 * still checked; this is only what an admin who has no opinion about DCQL
 * should not have to write.
 */
export const DEFAULT_ACCEPTS_QUERY = {
  credentials: [
    {
      id: "membership",
      format: "ldp_vc",
      meta: { type_values: [["MembershipCredential"]] },
    },
  ],
};

const EMPTY_METHODS: Record<VettingMethod, boolean> = {
  inPerson: false,
  video: false,
  priorAcquaintance: false,
};

const EMPTY_METHOD_COUNTS: Record<VettingMethod, string> = {
  inPerson: "",
  video: "",
  priorAcquaintance: "",
};

const EMPTY_RELATIONSHIP_CAPS: Record<DeclaredRelationship, string> = {
  none: "",
  communityColleague: "",
  sameEmployer: "",
  family: "",
  otherPersonal: "",
};

/**
 * What a community that has not vetted before should be shown: one vetter, in
 * person or on video, verifying a legal name. Every number is the community's
 * to change — these are the values that make the form legible, not a default
 * the protocol has (D15).
 */
export const NEW_REQUIREMENTS_DRAFT: RequirementsDraft = {
  version: "0.1",
  statementType: "",
  minStatements: "1",
  acceptedMethods: { ...EMPTY_METHODS, inPerson: true, video: true },
  minByMethod: { ...EMPTY_METHOD_COUNTS },
  role: "vetter",
  requiredClaims: "name.legal",
  optionalClaims: "",
  maxStatementAge: "P120D",
  documentFloor: false,
  acceptedDocumentClasses: "",
  requireConsistentIdentityCommitment: true,
  relationshipCaps: { ...EMPTY_RELATIONSHIP_CAPS },
  invitation: "",
  decisionSla: "",
  requirementsGrace: "",
  governanceFrameworkUrl: "",
};

const joinList = (values: readonly string[] | null | undefined): string =>
  values ? values.join(", ") : "";

/** A comma- or newline-separated list, without the empties. */
export function splitList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const countText = (n: number | null | undefined): string =>
  typeof n === "number" ? String(n) : "";

/** `NaN` for anything that is not a whole number, which `validateRequirements` refuses. */
const countValue = (text: string): number => {
  const trimmed = text.trim();
  return /^[0-9]+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
};

/** Stored requirements, as the form holds them. */
export function requirementsDraft(
  r: VettingRequirements | null | undefined,
): RequirementsDraft {
  if (!r) return { ...NEW_REQUIREMENTS_DRAFT };
  const methods = { ...EMPTY_METHODS };
  for (const m of r.acceptedMethods ?? []) {
    if (isVettingMethod(m)) methods[m] = true;
  }
  const minByMethod = { ...EMPTY_METHOD_COUNTS };
  for (const m of VETTING_METHODS) {
    minByMethod[m] = countText(r.minByMethod?.[m]);
  }
  const relationshipCaps = { ...EMPTY_RELATIONSHIP_CAPS };
  for (const rel of DECLARED_RELATIONSHIPS) {
    relationshipCaps[rel] = countText(
      r.independence?.maxByDeclaredRelationship?.[rel],
    );
  }
  return {
    version: r.version ?? "0.1",
    statementType: r.statementType ?? "",
    minStatements: countText(r.minStatements),
    acceptedMethods: methods,
    minByMethod,
    role: r.eligibleVetters?.role ?? "",
    requiredClaims: joinList(r.requiredClaims),
    optionalClaims: joinList(r.optionalClaims),
    maxStatementAge: r.maxStatementAge ?? "",
    documentFloor: r.acceptedDocumentClasses !== undefined &&
      r.acceptedDocumentClasses !== null,
    acceptedDocumentClasses: joinList(r.acceptedDocumentClasses),
    requireConsistentIdentityCommitment: Boolean(
      r.independence?.requireConsistentIdentityCommitment,
    ),
    relationshipCaps,
    invitation: r.invitation ?? "",
    decisionSla: r.decisionSla ?? "",
    requirementsGrace: r.requirementsGrace ?? "",
    governanceFrameworkUrl: r.governanceFrameworkUrl ?? "",
  };
}

/**
 * The requirements a draft would publish. Empty optional fields are left out
 * rather than sent empty, so the manifest carries only what the community
 * decided; `validateRequirements` is what says whether the result may be saved.
 */
export function draftToRequirements(draft: RequirementsDraft): VettingRequirements {
  const acceptedMethods = VETTING_METHODS.filter((m) => draft.acceptedMethods[m]);

  const minByMethod: Partial<Record<VettingMethod, number>> = {};
  for (const m of VETTING_METHODS) {
    if (draft.minByMethod[m].trim() !== "") {
      minByMethod[m] = countValue(draft.minByMethod[m]);
    }
  }

  const caps: Partial<Record<DeclaredRelationship, number>> = {};
  for (const rel of DECLARED_RELATIONSHIPS) {
    if (draft.relationshipCaps[rel].trim() !== "") {
      caps[rel] = countValue(draft.relationshipCaps[rel]);
    }
  }

  const independence: Record<string, unknown> = {};
  if (Object.keys(caps).length > 0) independence.maxByDeclaredRelationship = caps;
  if (draft.requireConsistentIdentityCommitment) {
    independence.requireConsistentIdentityCommitment = true;
  }

  const requirements: Record<string, unknown> = {
    version: draft.version.trim(),
    statementType: draft.statementType.trim(),
    minStatements: countValue(draft.minStatements),
    acceptedMethods,
    eligibleVetters: { role: draft.role.trim() },
  };
  if (Object.keys(minByMethod).length > 0) requirements.minByMethod = minByMethod;
  const required = splitList(draft.requiredClaims);
  if (required.length > 0) requirements.requiredClaims = required;
  const optional = splitList(draft.optionalClaims);
  if (optional.length > 0) requirements.optionalClaims = optional;
  if (draft.maxStatementAge.trim()) {
    requirements.maxStatementAge = draft.maxStatementAge.trim();
  }
  if (draft.documentFloor) {
    requirements.acceptedDocumentClasses = splitList(draft.acceptedDocumentClasses);
  }
  if (Object.keys(independence).length > 0) requirements.independence = independence;
  if (draft.invitation) requirements.invitation = draft.invitation;
  if (draft.decisionSla.trim()) requirements.decisionSla = draft.decisionSla.trim();
  if (draft.requirementsGrace.trim()) {
    requirements.requirementsGrace = draft.requirementsGrace.trim();
  }
  if (draft.governanceFrameworkUrl.trim()) {
    requirements.governanceFrameworkUrl = draft.governanceFrameworkUrl.trim();
  }
  return requirements as unknown as VettingRequirements;
}

/** A stored criterion, as the form holds it. */
export function criterionDraft(
  criterion: AcceptsCriterion | null | undefined,
): CriterionDraft {
  const query = criterion?.query ?? null;
  return {
    id: criterion?.id ?? "",
    description: criterion?.description ?? "",
    // A new criterion starts out reviewed: admitting automatically is a choice
    // the administrator makes, never one the form makes for them.
    admission: criterion?.admission ?? "review",
    asksCredentials: query !== null,
    query: JSON.stringify(query ?? DEFAULT_ACCEPTS_QUERY, null, 2),
    credentialIssuers: criterion?.credentialIssuers ?? "community",
    invitationRequired: Boolean(criterion?.invitationRequired),
    // A stored criterion is opened as it is; a new one starts out vetting,
    // because this form is reached from the vetting pages.
    vets: criterion ? Boolean(criterion.vetting) : true,
    requirements: requirementsDraft(criterion?.vetting),
  };
}

/** A criterion id: what the daemon's own key allows, and what a URL can carry. */
const CRITERION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

export interface CriterionProblems {
  id?: string;
  query?: string;
  /** Every problem `validateRequirements` found, when the criterion vets. */
  requirements: string[];
}

/**
 * What stops this draft being saved. The id and the query are the form's own
 * (the daemon refuses an empty id, and a query it cannot parse); the
 * requirements list is `validateRequirements`, unchanged.
 *
 * A criterion stating no requirement at all is not a problem: it is how a
 * community admits — or reviews — everyone who applies.
 */
export function criterionProblems(
  draft: CriterionDraft,
  existingIds: readonly string[] = [],
  hiddenVetting = false,
): CriterionProblems {
  const problems: CriterionProblems = { requirements: [] };
  const id = draft.id.trim();
  if (!id) {
    problems.id = "Name the criterion, so the manifest and the decision can cite it.";
  } else if (!CRITERION_ID.test(id) || id.length > 128) {
    problems.id =
      "Use letters, digits, dots, dashes or underscores, starting with a letter or digit, up to 128 characters.";
  } else if (existingIds.includes(id)) {
    problems.id = `A criterion called "${id}" already exists. Edit that one, or choose another name.`;
  }

  if (draft.asksCredentials) {
    const query = draft.query.trim();
    if (!query) {
      problems.query = "Say which credentials this criterion asks for, as a DCQL query.";
    } else {
      let parsed: unknown;
      try {
        parsed = JSON.parse(query);
      } catch (err) {
        problems.query = `That is not JSON the community can read: ${
          err instanceof Error ? err.message : String(err)
        }`;
      }
      if (
        problems.query === undefined &&
        (!isObject(parsed) ||
          !Array.isArray((parsed as { credentials?: unknown }).credentials))
      ) {
        problems.query =
          "A DCQL query is an object with a `credentials` list. The community checks the rest when it stores the criterion.";
      }
    }
  }

  if (draft.vets) {
    problems.requirements = validateRequirements(
      draftToRequirements(draft.requirements),
      hiddenVetting,
    );
  }
  return problems;
}

/** True when nothing stops the draft being saved. */
export function criterionSavable(problems: CriterionProblems): boolean {
  return (
    problems.id === undefined &&
    problems.query === undefined &&
    problems.requirements.length === 0
  );
}

/** The `vtc/schemas/accepts/register/0.2` payload the draft states. */
export function criterionBody(draft: CriterionDraft): RegisterAcceptsBody {
  const description = draft.description.trim();
  return {
    id: draft.id.trim(),
    admission: draft.admission,
    ...(description ? { description } : {}),
    ...(draft.asksCredentials
      ? {
          query: JSON.parse(draft.query) as unknown,
          credentialIssuers: draft.credentialIssuers,
        }
      : {}),
    ...(draft.invitationRequired ? { invitationRequired: true } : {}),
    ...(draft.vets ? { vetting: draftToRequirements(draft.requirements) } : {}),
  } as RegisterAcceptsBody;
}

/** How a criterion admits, in one sentence an administrator reads. */
export function admissionSentence(admission: Admission | undefined): string {
  return admission === "automatic"
    ? "A submission that meets it is admitted automatically."
    : "A submission that meets it is referred to an administrator, who decides.";
}

/** What a criterion asks for, one line per requirement it states. */
export function criterionRequirementLines(criterion: {
  query?: unknown;
  credentialIssuers?: CredentialIssuers | null;
  invitationRequired?: boolean | null;
  vetting?: unknown;
}): string[] {
  const lines: string[] = [];
  if (criterion.query) {
    const whose =
      criterion.credentialIssuers === "any"
        ? "from any issuer whose credential verifies"
        : criterion.credentialIssuers === "recognised"
          ? "issued by this community or one it recognises"
          : "issued by this community";
    lines.push(`Credentials its query names, ${whose}.`);
  }
  if (criterion.invitationRequired) {
    lines.push("An invitation this community issued to the applicant.");
  }
  if (criterion.vetting) lines.push("Peer identity vetting, as below.");
  if (lines.length === 0) lines.push("Nothing: every applicant meets it.");
  return lines;
}

// ── Vetter grants ───────────────────────────────────────────────────────

export const DAY_SECONDS = 86_400;
/** `MIN_VETTER_GRANT_VALIDITY_SECONDS`, in days. */
export const MIN_GRANT_VALIDITY_DAYS = 1;
/** `MAX_VETTER_GRANT_VALIDITY_SECONDS` (two 365-day years), in days. */
export const MAX_GRANT_VALIDITY_DAYS = 730;
/** `MIN_/MAX_AUTO_GRANT_SWEEP_MINUTES`. */
export const MIN_SWEEP_MINUTES = 5;
export const MAX_SWEEP_MINUTES = 1440;

/** An integer field's problem, or null. */
function wholeNumberError(
  raw: string,
  min: number,
  max: number,
  what: string,
  range: string,
): string | null {
  const trimmed = raw.trim();
  if (trimmed === "") return `Enter ${what}, from ${range}.`;
  const n = Number(trimmed);
  if (!Number.isInteger(n)) return `Enter a whole number of ${what}, from ${range}.`;
  if (n < min || n > max) return `Choose ${range}; ${n} is outside that.`;
  return null;
}

export function validityDaysError(raw: string): string | null {
  return wholeNumberError(
    raw,
    MIN_GRANT_VALIDITY_DAYS,
    MAX_GRANT_VALIDITY_DAYS,
    "days",
    "1 to 730 days (two years)",
  );
}

export function sweepMinutesError(raw: string): string | null {
  return wholeNumberError(
    raw,
    MIN_SWEEP_MINUTES,
    MAX_SWEEP_MINUTES,
    "minutes",
    "5 to 1440 minutes (a day)",
  );
}

export type GrantState = "live" | "revoked" | "expired" | "inactive";

export const GRANT_STATE_LABELS: Record<GrantState, string> = {
  live: "Live",
  revoked: "Revoked",
  expired: "Expired",
  inactive: "Not in force",
};

/** Why a grant is or is not in force. `live` is the daemon's own verdict. */
export function grantState(row: VetterGrantRow, now = Date.now()): GrantState {
  if (row.live) return "live";
  if (row.revoked) return "revoked";
  if (row.validUntil && Date.parse(row.validUntil) <= now) return "expired";
  // Unrevoked and unexpired, yet not live: its holder is not a current member.
  return "inactive";
}

export interface GrantFilter {
  state: GrantState | "all";
  origin: "auto" | "manual" | "all";
  search: string;
}

export function filterGrants(
  rows: readonly VetterGrantRow[],
  filter: GrantFilter,
  now = Date.now(),
): VetterGrantRow[] {
  const needle = filter.search.trim().toLowerCase();
  return rows.filter(
    (row) =>
      (filter.state === "all" || grantState(row, now) === filter.state) &&
      (filter.origin === "all" || row.origin === filter.origin) &&
      (!needle ||
        row.memberDid.toLowerCase().includes(needle) ||
        (row.profile?.displayName ?? "").toLowerCase().includes(needle)),
  );
}

// ── Withdrawals ─────────────────────────────────────────────────────────

const REASON_LABELS: Record<string, string> = {
  mistake: "The vetter made a mistake",
  newInformation: "The vetter learned something new",
  keyCompromise: "The vetter's signing key was compromised",
  other: "Another reason",
};

export function withdrawalReason(row: VettingRevocationRow): string {
  if (!row.reason) return "No reason given";
  return REASON_LABELS[row.reason] ?? row.reason;
}

// ── Registry listing filters ────────────────────────────────────────────

export interface ListDraft {
  language: string;
  country: string;
  region: string;
  city: string;
  method: VettingMethod | "";
  eventFrom: string;
  eventTo: string;
  eventName: string;
}

export const EMPTY_LIST_DRAFT: ListDraft = {
  language: "",
  country: "",
  region: "",
  city: "",
  method: "",
  eventFrom: "",
  eventTo: "",
  eventName: "",
};

export type ListDraftErrors = Partial<Record<keyof ListDraft, string>>;

/** `shape::language_tag`: `^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$`, ≤ 35. */
export function isLanguageTag(tag: string): boolean {
  return tag.length <= 35 && /^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$/.test(tag);
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** The listing request for a filter form, and what is wrong with it. */
export function buildListBody(draft: ListDraft): {
  body: VetterListBody;
  errors: ListDraftErrors;
} {
  const body: VetterListBody = {};
  const errors: ListDraftErrors = {};

  const language = draft.language.trim();
  if (language) {
    if (isLanguageTag(language)) body.language = language;
    else errors.language = "Enter a language tag, like de or de-AT.";
  }
  // The listing compares countries in upper case; typing `at` means `AT`.
  const country = draft.country.trim().toUpperCase();
  if (country) {
    if (/^[A-Z]{2}$/.test(country)) body.country = country;
    else errors.country = "Enter a two-letter country code, like AT.";
  }
  for (const key of ["region", "city"] as const) {
    const value = draft[key].trim();
    if (!value) continue;
    if (chars(value) > 128) {
      errors[key] = `Shorten this to 128 characters or fewer.`;
    } else {
      body[key] = value;
    }
  }
  if (draft.method) body.method = draft.method;
  for (const key of ["eventFrom", "eventTo"] as const) {
    const value = draft[key];
    if (!value) continue;
    if (DATE.test(value)) body[key] = value;
    else errors[key] = "Enter a date as YYYY-MM-DD.";
  }
  if (body.eventFrom && body.eventTo && body.eventTo < body.eventFrom) {
    errors.eventTo = "The end of the range is before its start. Change one of the dates.";
  }
  const eventName = draft.eventName.trim();
  if (eventName) {
    if (chars(eventName) > 200) {
      errors.eventName = "Shorten the event name to 200 characters or fewer.";
    } else {
      body.eventName = eventName;
    }
  }
  return { body, errors };
}

// ── Community branding ──────────────────────────────────────────────────

export interface BrandingDraft {
  displayName: string;
  accentColor: string;
  logoUrl: string;
}

export type BrandingErrors = Partial<Record<keyof BrandingDraft, string>>;

export const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

export function brandingDraft(branding: CommunityBranding): BrandingDraft {
  return {
    displayName: branding.displayName ?? "",
    accentColor: branding.accentColor ?? "",
    logoUrl: branding.logoUrl ?? "",
  };
}

export function validateBranding(draft: BrandingDraft): BrandingErrors {
  const errors: BrandingErrors = {};
  const name = draft.displayName.trim();
  if (chars(name) > 128) {
    errors.displayName = `The display name is ${chars(name)} characters. Shorten it to 128 or fewer.`;
  }
  const color = draft.accentColor.trim();
  if (color && !HEX_COLOR.test(color)) {
    errors.accentColor = "Enter the colour as # and six hex digits, like #1a7f6e.";
  }
  const url = draft.logoUrl.trim();
  if (url) {
    const problem = httpsUriProblem(url);
    if (!url.startsWith("https://")) {
      errors.logoUrl =
        "Use an https:// address. Clients refuse to fetch a logo over plain http.";
    } else if (url.length <= "https://".length) {
      errors.logoUrl = "Add the rest of the address after https://.";
    } else if (problem === "whitespace") {
      errors.logoUrl = "Remove the spaces and control characters from the logo address.";
    } else if (problem === "length") {
      errors.logoUrl = `The address is ${chars(url)} characters. Use one of 2048 or fewer.`;
    } else if (problem === "notHttpsUri") {
      errors.logoUrl =
        "Enter a complete address, like https://example.org/logo.svg, with other characters percent-encoded.";
    }
  }
  return errors;
}

/**
 * The `PUT /v1/community/branding` body for a draft. The PUT replaces the whole
 * branding, so an `ext` the console does not edit is carried over rather than
 * dropped; an empty member is left out, which clears it.
 */
export function brandingBody(
  draft: BrandingDraft,
  current?: CommunityBranding,
): CommunityBranding {
  const body: CommunityBranding = {};
  const name = draft.displayName.trim();
  const color = draft.accentColor.trim();
  const url = draft.logoUrl.trim();
  if (name) body.displayName = name;
  if (color) body.accentColor = color.toLowerCase();
  if (url) body.logoUrl = url;
  if (current?.ext != null) body.ext = current.ext;
  return body;
}
