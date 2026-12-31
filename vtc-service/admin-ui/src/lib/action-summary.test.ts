// The approver's summary (VTI-APV-011/-013): the shared template vectors from
// the Rust renderer verify and render here, and every tampering is refused.
// The decision's wire digest and the match code are checked against an
// independent node:crypto implementation.

import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  ABSENT,
  KIND_OPERATOR_WRITE,
  OPERATOR_ACL_MIGRATION_URI,
  OPERATOR_OFFLINE_WRITE_URI,
  PINNED_TEMPLATE_DIGESTS,
  SummaryRefusal,
  VerifiedSummary,
  digestBytesOf,
  formatDidInline,
  formatValue,
  humanizeFieldName,
  matchCode,
  payloadDigestOf,
  payloadText,
  readableValue,
  resolvePointer,
  verifySummary,
  wireDigest,
  type ActionSummaryWire,
  type SummarySubject,
} from "./action-summary";
import { base58btcDecode, base58btcEncode, jcsCanonicalize } from "./jcs";
import vectors from "./action-summary.vectors.json";

interface Vector {
  name: string;
  kind: string;
  typeUri: string;
  payload: unknown;
  summary: ActionSummaryWire;
}

const VECTORS = vectors as unknown as Vector[];

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

async function verified(subject: SummarySubject): Promise<VerifiedSummary> {
  const out = await verifySummary(subject);
  if (out instanceof SummaryRefusal) throw new Error(`refused: ${out.reason} ${out.detail}`);
  return out;
}

/** Independent: multibase sha2-256 multihash via node:crypto. */
function nodeMultihash(bytes: Buffer): string {
  const d = createHash("sha256").update(bytes).digest();
  return `z${base58btcEncode(new Uint8Array(Buffer.concat([Buffer.from([0x12, 0x20]), d])))}`;
}

describe("shared template vectors", () => {
  it("has vectors to run", () => {
    expect(VECTORS.length).toBeGreaterThan(0);
  });

  for (const v of VECTORS) {
    it(`accepts and renders: ${v.name}`, async () => {
      const s = await verified({
        kind: v.kind,
        typeUri: v.typeUri,
        payload: v.payload,
        summary: v.summary,
        payloadDigest: await payloadDigestOf(v.payload),
      });
      // Every placeholder was filled from the re-derived values.
      expect(s.title).not.toMatch(/\{[A-Za-z0-9_]+\}/);
      if (v.summary.effect) expect(s.effect).not.toMatch(/\{[A-Za-z0-9_]+\}/);
      else expect(s.effect).toBeUndefined();
      for (const [name, field] of Object.entries(v.summary.fields)) {
        const inline = formatValue(field.format, field.value, "inline")!;
        if (v.summary.title.includes(`{${name}}`)) expect(s.title).toContain(inline);
        if (v.summary.effect?.includes(`{${name}}`)) expect(s.effect).toContain(inline);
        const shown = s.fields.find((f) => f.name === name)!;
        expect(shown.text).toBe(formatValue(field.format, field.value, "full"));
      }
      // The literal text around the placeholders survives.
      const literal = v.summary.title.split(/\{[A-Za-z0-9_]+\}/)[0]!;
      expect(s.title.startsWith(literal)).toBe(true);
    });
  }

  it("renders the grant vector as the sentence an approver reads", async () => {
    const v = VECTORS.find((x) => x.name === "grant an unrestricted administrator")!;
    const s = await verified({ ...v });
    expect(s.title).toBe(
      "Make did:webvh:QmScid…xample:carol a admin",
    );
    expect(s.fields.find((f) => f.name === "subject")!.text).toBe(
      "did:webvh:QmScidExample:community.example:carol",
    );
    expect(s.fields.find((f) => f.name === "role")!.text).toBe("admin");
    expect(s.fields.find((f) => f.name === "expiresAt")!.text).toBe("—");
  });

  it("shows one line of plain text for a title, and writes out what would not print", async () => {
    const v = VECTORS.find((x) => x.summary.title === "Remove the join criterion {id}")!;
    const payload = { ...(v.payload as object), id: "join\n\u202e\u2028\u0007 می\u200cخواهم" };
    const summary = clone(v.summary);
    summary.fields.id!.value = payload.id;
    const s = await verified({ ...v, payload, summary, payloadDigest: await payloadDigestOf(payload) });
    expect(s.title).toContain("join\\u{a}\\u{202e}\\u{2028}\\u{7} می\u200cخواهم");
    // A field may have several lines, and nothing else of the kind.
    expect(s.fields.find((f) => f.name === "id")!.text).toBe(
      "join\n\\u{202e}\\u{2028}\\u{7} می\u200cخواهم",
    );
  });

  it("keeps markup in a text field as its own characters", async () => {
    const v = VECTORS.find((x) => x.kind === "admin.invite.create")!;
    const s = await verified({ ...v });
    expect(s.fields.find((f) => f.name === "label")!.text).toBe("<b>night shift</b>");
  });
});

describe("refusal", () => {
  const base = VECTORS[0]!;

  it("refuses a tampered field value", async () => {
    const summary = clone(base.summary);
    const subject = Object.keys(summary.fields).find((k) => summary.fields[k]!.format === "did")!;
    summary.fields[subject]!.value = "did:key:z6MkAttacker";
    const out = await verifySummary({ ...base, summary });
    expect(out).toBeInstanceOf(SummaryRefusal);
    expect((out as SummaryRefusal).reason).toBe("fieldMismatch");
  });

  it("refuses a payload that disagrees with the summary", async () => {
    const payload = clone(base.payload) as { entry: { subject: string } };
    payload.entry.subject = "did:key:z6MkSomeoneElse";
    const out = await verifySummary({ ...base, payload });
    expect((out as SummaryRefusal).reason).toBe("fieldMismatch");
  });

  it("refuses a pointer re-aimed at another member", async () => {
    const summary = clone(base.summary);
    summary.fields.role!.pointer = "/reason";
    const out = await verifySummary({ ...base, summary });
    expect((out as SummaryRefusal).reason).toBe("templateMismatch");
  });

  it("refuses a templateDigest that is not pinned for (kind, typeUri)", async () => {
    const summary = { ...clone(base.summary), templateDigest: "zQmNotThePinnedTemplate" };
    expect(((await verifySummary({ ...base, summary })) as SummaryRefusal).reason).toBe(
      "unpinnedTemplate",
    );
  });

  it("refuses a pinned template under another task", async () => {
    const out = await verifySummary({
      ...base,
      typeUri: "https://trusttasks.org/spec/acl/revoke/0.2",
    });
    expect((out as SummaryRefusal).reason).toBe("unpinnedTemplate");
  });

  it("refuses a payloadDigest that does not match the payload", async () => {
    const other = await payloadDigestOf({ something: "else" });
    const out = await verifySummary({ ...base, payloadDigest: other });
    expect((out as SummaryRefusal).reason).toBe("payloadDigestMismatch");
  });

  it("refuses a title naming a field it has not got", async () => {
    const summary = { ...clone(base.summary), title: "Make {nobody} an admin" };
    expect(((await verifySummary({ ...base, summary })) as SummaryRefusal).reason).toBe(
      "templateMismatch",
    );
  });

  it("refuses other words, or a field left out or renamed, under the pinned digest", async () => {
    const changes: ((s: ActionSummaryWire) => void)[] = [
      (s) => (s.title = "Rename {subject}"),
      (s) => (s.effect = "Nothing changes."),
      (s) => delete s.effect,
      (s) => delete s.fields.role,
      (s) => {
        s.fields.formerRole = s.fields.role!;
        delete s.fields.role;
      },
      (s) => (s.fields.role!.format = "did"),
    ];
    for (const change of changes) {
      const summary = clone(base.summary);
      change(summary);
      const out = await verifySummary({ ...base, summary });
      expect((out as SummaryRefusal).reason).toBe("templateMismatch");
    }
  });

  it("writes a payload so that nothing in it is hidden", () => {
    expect(payloadText({ a: "x\u202ey\u200bz\n\u{e0041}", b: ["ü"] })).toBe(
      '{\n  "a": "x\\u202ey\\u200bz\\n\\udb40\\udc41",\n  "b": [\n    "ü"\n  ]\n}',
    );
  });

  it("refuses a field whose value is not of its format", async () => {
    const payload = clone(base.payload) as { entry: { subject: unknown } };
    payload.entry.subject = 42;
    const summary = clone(base.summary);
    summary.fields.subject!.value = 42;
    const out = await verifySummary({ ...base, payload, summary });
    expect((out as SummaryRefusal).reason).toBe("badFormat");
  });

  it("pins exactly seventy-three (kind, typeUri) pairs, one per server template", () => {
    expect(Object.keys(PINNED_TEMPLATE_DIGESTS)).toHaveLength(73);
  });
});

// The operator's offline writes (VTI-VTC-023): one template over the
// `vtc/operator/offline-write/0.3` record, exactly as
// `vtc-service/src/admin_actions/summary.rs` declares it. Its digest is
// recomputed here, so a pin that drifted from the template text fails.
describe("operator offline-write template", () => {
  const f = (pointer: string, format: string) => ({ pointer, format });
  const TEMPLATE = {
    kind: KIND_OPERATOR_WRITE,
    typeUri: OPERATOR_OFFLINE_WRITE_URI,
    title: "The operator ran {command} on {host}, changing access for {dids}",
    effect:
      "Written at {at}, while the service was stopped. It is already in effect: acknowledging records that you have seen it, and changes nothing.",
    fields: {
      command: f("/command", "text"),
      dids: f("/dids", "capabilityList"),
      host: f("/host", "text"),
      at: f("/writtenAt", "datetime"),
    },
  };

  it("pins the one template, under the offline-write record type", () => {
    const canonical = jcsCanonicalize(TEMPLATE);
    expect(PINNED_TEMPLATE_DIGESTS[`${KIND_OPERATOR_WRITE}\n${OPERATOR_OFFLINE_WRITE_URI}`]).toBe(
      nodeMultihash(Buffer.from(canonical, "utf8")),
    );
    const operatorPins = Object.keys(PINNED_TEMPLATE_DIGESTS).filter((k) =>
      k.startsWith(`${KIND_OPERATOR_WRITE}\n`),
    );
    // Beside it, only the boot ACL migration, which is no offline command and
    // keeps its own URN.
    expect(operatorPins.sort()).toEqual(
      [
        `${KIND_OPERATOR_WRITE}\n${OPERATOR_OFFLINE_WRITE_URI}`,
        `${KIND_OPERATOR_WRITE}\n${OPERATOR_ACL_MIGRATION_URI}`,
      ].sort(),
    );
  });

  it("has shared vectors for it, and only under the offline-write record type", () => {
    const ops = VECTORS.filter((v) => v.kind === KIND_OPERATOR_WRITE);
    expect(ops.length).toBeGreaterThan(0);
    expect(ops.every((v) => v.typeUri === OPERATOR_OFFLINE_WRITE_URI)).toBe(true);
  });

  it("renders an offline ACL add as the sentence an acknowledger reads", async () => {
    const v = VECTORS.find(
      (x) =>
        x.kind === KIND_OPERATOR_WRITE && (x.payload as { command: string }).command === "aclAdd",
    )!;
    const s = await verified({ ...v, payloadDigest: await payloadDigestOf(v.payload) });
    expect(s.title).toBe(
      "The operator ran aclAdd on vtc-host-1, changing access for did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    );
    expect(s.effect).toContain("Written at ");
    expect(s.effect).toContain("acknowledging records that you have seen it, and changes nothing.");
  });
});

describe("formats", () => {
  it("shows both ends of a long DID, never just a prefix", () => {
    const did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const shown = formatDidInline(did);
    expect(shown).toBe("did:key:z6MkhaXg…pbnnEGta2doK");
    expect(formatValue("did", did, "full")).toBe(did);
    expect(formatDidInline("did:key:z6MkShort")).toBe("did:key:z6MkShort");
  });

  it("formats capability lists and absent values", () => {
    expect(formatValue("capabilityList", ["a", "b"])).toBe("a, b");
    expect(formatValue("capabilityList", [])).toBe("none");
    expect(formatValue("capabilityList", null)).toBe("—");
    expect(formatValue("duration", "PT72H")).toBe("PT72H");
    expect(formatValue("text", 1)).toBe("1");
  });

  it("resolves RFC 6901 pointers, escapes included", () => {
    const doc = { "a/b": { "m~n": [10, 20] }, "x.y": 1 };
    expect(resolvePointer(doc, "/a~1b/m~0n/1")).toBe(20);
    expect(resolvePointer(doc, "/x.y")).toBe(1);
    expect(resolvePointer(doc, "/missing")).toBeNull();
  });
});

describe("digests", () => {
  const payload = { entry: { subject: "did:key:z6MkÅlice", role: "admin", scopes: [] } };

  it("payloadDigest matches node:crypto over JCS(payload)", async () => {
    expect(await payloadDigestOf(payload)).toBe(
      nodeMultihash(Buffer.from(jcsCanonicalize(payload), "utf8")),
    );
  });

  it("the match code is the first 6 hex of the digest", async () => {
    const digest = await payloadDigestOf(payload);
    const raw = createHash("sha256").update(jcsCanonicalize(payload), "utf8").digest("hex");
    expect(matchCode(digest)).toBe(raw.slice(0, 6));
    expect(digestBytesOf(digest)).toHaveLength(32);
    expect(matchCode("zNotADigest")).toBeNull();
    expect(matchCode("not-multibase")).toBeNull();
  });

  it("the wire digest matches an independent node:crypto construction", async () => {
    const typeUri = "https://trusttasks.org/spec/acl/grant/0.2";
    const challenge = "c2hhbGxlbmdlLWZvci10aGlzLWRlY2lzaW9u";
    const jcs = Buffer.from(jcsCanonicalize(payload), "utf8");
    const uri = Buffer.from(typeUri, "utf8");
    const len = (n: number) => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(BigInt(n));
      return b;
    };
    const preimage = Buffer.concat([
      Buffer.from("vta/task-consent/v1\0", "utf8"),
      len(uri.length),
      uri,
      len(jcs.length),
      jcs,
      Buffer.from(challenge, "utf8"),
    ]);
    const got = await wireDigest(typeUri, payload, challenge);
    expect(got).toBe(nodeMultihash(preimage));
    // Salted: another challenge gives another digest, and neither is the
    // unsalted payload digest.
    expect(await wireDigest(typeUri, payload, "other-challenge")).not.toBe(got);
    expect(got).not.toBe(await payloadDigestOf(payload));
    // The multihash decodes to 0x12 0x20 + 32 bytes.
    const mh = base58btcDecode(got.slice(1));
    expect([mh[0], mh[1], mh.length]).toEqual([0x12, 0x20, 34]);
  });

  it("fixed vector: empty payload, fixed challenge", async () => {
    // Computed by hand from the construction: tag, u64be(41), the URI,
    // u64be(2), "{}", "abc".
    const typeUri = "https://trusttasks.org/spec/acl/grant/0.2";
    const hex = createHash("sha256")
      .update(
        Buffer.concat([
          Buffer.from("vta/task-consent/v1\0"),
          Buffer.from([0, 0, 0, 0, 0, 0, 0, 41]),
          Buffer.from(typeUri),
          Buffer.from([0, 0, 0, 0, 0, 0, 0, 2]),
          Buffer.from("{}"),
          Buffer.from("abc"),
        ]),
      )
      .digest();
    expect(typeUri.length).toBe(41);
    const got = await wireDigest(typeUri, {}, "abc");
    expect(Array.from(digestBytesOf(got)!)).toEqual(Array.from(hex));
  });
});

// The role-based-administration kinds (`vtc-admin-roles.md` §6.2, §6.3, §7):
// each template exactly as `vtc-service/src/admin_actions/summary.rs`
// declares it, its digest recomputed here so a pin that drifted fails.
describe("role-based administration templates", () => {
  const f = (pointer: string, format: string) => ({ pointer, format });
  const S = "https://trusttasks.org/spec";
  const TEMPLATES = [
    {
      kind: "acl.role.define",
      typeUri: `${S}/vtc/roles/define/0.1`,
      title: "Define the administrative role {name}",
      effect:
        "Anyone holding {name} may then hold at most {ceiling} and approve at most {approveScope}. Replacing a role changes what every holder may do at once.",
      fields: {
        name: f("/name", "text"),
        ceiling: f("/ceiling", "text"),
        approveScope: f("/approveScope", "text"),
        replaces: f("/replaces", "text"),
        reason: f("/reason", "text"),
      },
    },
    {
      kind: "acl.role.delete",
      typeUri: `${S}/vtc/roles/delete/0.1`,
      title: "Delete the administrative role {name}",
      effect:
        "The role {name} leaves this community's vocabulary. Nobody holds it, so nobody's authority changes.",
      fields: { name: f("/name", "text"), reason: f("/reason", "text") },
    },
    {
      kind: "backup.restore",
      typeUri: `${S}/backup/finalize-import/0.1`,
      title: "Restore this community from backup {bundleId}",
      effect:
        "Every record in the backup replaces this community's — its access control included, so who administers it afterwards is whoever the backup says.",
      fields: { bundleId: f("/bundleId", "text") },
    },
    {
      kind: "acl.grants.review",
      typeUri: "urn:openvtc:vtc:acl:grants-review",
      title: "Re-affirm or withdraw the grants {granter} made",
      effect:
        "{granter} granted authority to {subjects} and no longer holds it. Approving re-affirms those grants under your own authority; declining, or letting this lapse, withdraws them.",
      fields: {
        granter: f("/granter", "did"),
        subjects: f("/subjects", "capabilityList"),
        deadline: f("/deadline", "datetime"),
      },
    },
    // Queue items (`vtc-action-list.md` §8.2).
    {
      kind: "gitNs.breakGlass.review",
      typeUri: "urn:openvtc:vtc:git-ns:break-glass-review",
      title: "Ratify or revoke the break-glass that gave {subject} {right} on {resource}",
      effect:
        "{subject} gave themselves {right} on {resource} with no one else, at {breakGlassAt}, saying: {justification}. It is already in effect. Ratifying confirms it; revoking takes it away. It never lapses into acceptance: it waits until another administrator decides.",
      fields: {
        subject: f("/subject", "did"),
        right: f("/right", "text"),
        resource: f("/resource", "text"),
        justification: f("/justification", "text"),
        breakGlassAt: f("/breakGlassAt", "datetime"),
      },
    },
    {
      kind: "member.join.review",
      typeUri: "urn:openvtc:vtc:join:review",
      title: "Admit or reject {applicant}",
      effect:
        "{applicant} applied at {submittedAt} and was referred for a decision. Approving admits them as a member and issues their membership credentials; rejecting refuses the application.",
      fields: {
        applicant: f("/applicant", "did"),
        requestId: f("/requestId", "text"),
        submittedAt: f("/submittedAt", "datetime"),
      },
    },
    {
      kind: "vetting.withdrawal.review",
      typeUri: "urn:openvtc:vtc:vetting:withdrawal-review",
      title: "Keep {member} or start their removal",
      effect:
        "{issuer} withdrew the vetting statement {statementId}, which {member}'s admission counted. Keeping the member records that the admission stands; starting removal sends it through vtc/members/admin-remove, which applies its own rules.",
      fields: {
        member: f("/member", "did"),
        issuer: f("/issuer", "did"),
        statementId: f("/statementId", "text"),
        reason: f("/reason", "text"),
        recordedAt: f("/recordedAt", "datetime"),
      },
    },
    {
      kind: "vetting.vetter.review",
      typeUri: "urn:openvtc:vtc:vetting:vetter-review",
      title: "Name {member} a vetter again or leave the grant revoked",
      effect:
        "{member}, a member since {joinedAt}, was named a vetter automatically. Neither a join request nor an administrator's direct admission was found for them, so that grant has been revoked. Look through the join requests first, also for a DID they may have had before: somebody who joined by request is not a founder. Approving names them a vetter again, by your own decision; declining leaves them a member who is not a vetter.",
      fields: {
        member: f("/member", "did"),
        joinedAt: f("/joinedAt", "datetime"),
      },
    },
  ];

  it.each(TEMPLATES)("pins $kind under its type", (t) => {
    expect(PINNED_TEMPLATE_DIGESTS[`${t.kind}\n${t.typeUri}`]).toBe(
      nodeMultihash(Buffer.from(jcsCanonicalize(t), "utf8")),
    );
  });
});

// An action's fields read as words: no raw `{"scope":"ceiling"}` JSON, no
// camelCase key names, a dash for an empty expiry.
describe("readable action fields", () => {
  it("names fields in words", () => {
    expect(humanizeFieldName("expiresAt")).toBe("Expires at");
    expect(humanizeFieldName("approveCapabilities")).toBe("Approve capabilities");
    expect(humanizeFieldName("subject")).toBe("Subject");
  });

  it("renders authority scopes and capability sets as words", () => {
    expect(formatValue("text", { scope: "ceiling" })).toBe("the role's full set of capabilities");
    expect(formatValue("text", { scope: "none" })).toBe("none");
    expect(formatValue("text", { scope: "all" })).toBe("all");
    expect(
      formatValue("text", {
        scope: "listed",
        grants: [{ capability: "git.repo.manage", resource: "git-ns:acme" }, { capability: "vtc.members.manage" }],
      }),
    ).toBe("git.repo.manage at git-ns:acme, vtc.members.manage");
    expect(formatValue("text", null)).toBe(ABSENT);
    expect(readableValue({ expiresAt: null, act: { scope: "all" } })).toBe(
      `Expires at: ${ABSENT}; Act: all`,
    );
    expect(formatValue("text", { scope: "ceiling" })).not.toContain("{");
  });
});
