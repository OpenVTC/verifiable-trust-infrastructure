// The member portal's community payment cards (`#/payments`; docs/03-vtc/payments.md).
//
// The cards open to the member's groups, and paying with one. This browser's sign-in key
// never spends alone: a payment names the most the member agrees to pay, and the community
// asks for the member's own approval on a device of theirs (their wallet app) before it
// pays. The page shows the wallet's code, and sends the identical request again once the
// member has approved — the same reference is the same payment, so it never pays twice.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CreditCard, Smartphone } from "lucide-react";

import { StepUpHandoffMessage } from "@/components/StepUpHandoff";
import { formatDate } from "@/lib/format";
import { minorDigits, toMinor, formatMoney } from "@/lib/money";
import type { MemberStepUp } from "@/lib/member-step-up";
import { stepUpHandoffOf, stepUpLink, type StepUpLink } from "@/lib/step-up-link";

import { vtcDid } from "./api";
import { DirectoryError } from "./directory-api";
import { listGroups } from "./groups-api";
import { Crumbs } from "./member-card";
import {
  PAYMENTS_PAY_TASK,
  cardNumber,
  heldOf,
  listMyApprovers,
  listMyCards,
  walletPayments,
  newReference,
  outcomeWords,
  payWithCard,
  removeApprover,
  targetProblem,
  type MemberCard,
  type PayRequest,
} from "./payments-api";

/** The card's setting, in the member's words. */
function memberStepUpForMember(m: MemberStepUp): string {
  if (m.mode === "always") return "your device approves every payment";
  if (m.mode === "above" && m.above)
    return `your device approves payments over ${formatMoney(m.above.amount, m.above.currency)}`;
  return "your device is asked";
}

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) {
    if (error.code === "maxAmountRequired") return "Say the most you agree to pay.";
    if (error.code === "enrollmentCoolingOff")
      return "Your last approval device was removed less than 72 hours ago; a new one can be added after that.";
    if (error.code === "referenceReused") return "That payment was already asked for differently. Start a new one.";
    return error.message;
  }
  return error instanceof Error ? error.message : "The community did not answer.";
}

/** What an agent sends to pay with `card`, for members who pay from their own agent. */
export function payRequest(card: MemberCard): string {
  return JSON.stringify(
    {
      type: PAYMENTS_PAY_TASK,
      payload: {
        cardId: card.cardId,
        groupId: card.groupId,
        reference: "your-own-reference-1",
        target: "https://seller.example/the-thing-to-buy",
        maxAmount: { amount: 2500, currency: "USD" },
      },
    },
    null,
    2,
  );
}

type Stage =
  | { kind: "form" }
  | { kind: "sending"; request: PayRequest }
  | { kind: "approve"; request: PayRequest; link: StepUpLink | null; reason: string; again: boolean }
  | { kind: "done"; words: string }
  | { kind: "error"; request?: PayRequest; words: string };

/** Paying with one card: the ceiling, the seller, then the member's own approval. */
export function PayForm({ card, groupName }: { card: MemberCard; groupName: string }) {
  const [target, setTarget] = useState("");
  const [max, setMax] = useState("");
  const [currency, setCurrency] = useState("USD");
  const [stage, setStage] = useState<Stage>({ kind: "form" });
  const [problem, setProblem] = useState<string | null>(null);

  async function send(request: PayRequest, again: boolean) {
    setStage({ kind: "sending", request });
    try {
      const r = await payWithCard(request);
      setStage({ kind: "done", words: outcomeWords(r.payment, r.next) });
    } catch (e) {
      const handoff = stepUpHandoffOf(e);
      const stepUp = (e as { details?: { stepUpRequest?: { reason?: string } } })?.details?.stepUpRequest;
      if (handoff || stepUp) {
        const link = handoff ? stepUpLink(await vtcDid(), handoff) : null;
        setStage({ kind: "approve", request, link, reason: stepUp?.reason ?? "Approve this payment.", again });
        return;
      }
      setStage({ kind: "error", request, words: refusal(e) });
    }
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const cur = currency.trim().toUpperCase();
    const minor = /^[A-Z]{3}$/.test(cur) ? toMinor(max, cur) : null;
    const bad =
      targetProblem(target) ??
      (minor === null ? `Give the most you agree to pay, in ${cur || "a three-letter currency"}.` : null);
    setProblem(bad);
    if (bad || minor === null) return;
    void send(
      { cardId: card.cardId, groupId: card.groupId, reference: newReference(), target: target.trim(), maxAmount: { amount: minor, currency: cur } },
      false,
    );
  }

  if (stage.kind === "approve") {
    return (
      <div className="bw-section" aria-label="Approve on your device">
        {stage.link ? (
          <StepUpHandoffMessage reason={stage.reason} link={stage.link} again={stage.again} />
        ) : (
          <p>
            {stage.reason}. Approve it with the device you enrolled for this community, then continue.
          </p>
        )}
        <button type="button" className="btn btn-primary btn-sm" onClick={() => void send(stage.request, true)}>
          I approved it — continue
        </button>{" "}
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setStage({ kind: "form" })}>
          Cancel
        </button>
      </div>
    );
  }
  if (stage.kind === "done") {
    return (
      <p role="status">
        {stage.words}{" "}
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setStage({ kind: "form" })}>
          Pay for something else
        </button>
      </p>
    );
  }
  const sending = stage.kind === "sending";
  return (
    <form className="form-stack" onSubmit={submit} aria-label={`Pay with ${card.label} for ${groupName}`}>
      <label>
        What you are buying
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://seller.example/item"
          autoComplete="off"
        />
      </label>
      <label>
        The most you agree to pay
        <input
          value={max}
          onChange={(e) => setMax(e.target.value)}
          inputMode="decimal"
          placeholder={minorDigits(currency.toUpperCase()) ? "25.00" : "2500"}
        />
      </label>
      <label>
        Currency
        <input value={currency} onChange={(e) => setCurrency(e.target.value)} maxLength={3} size={4} />
      </label>
      {problem && <p className="field-error">{problem}</p>}
      {stage.kind === "error" && <p className="field-error">{stage.words}</p>}
      <p className="muted">
        The seller sets the price; the community pays it only if it is no more than this, and only once you approve on
        your device.
      </p>
      <button type="submit" className="btn btn-primary btn-sm" disabled={sending}>
        {sending ? "Asking…" : "Pay"}
      </button>
    </form>
  );
}

/** Why the wallet did not enrol itself, by the code it gave (never its words). */
function enrolRefusal(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === "declined") return "Nothing was added: you did not approve it in your wallet.";
  if (code === "approverAlreadyBound")
    return "Your wallet's approver is already set up here: it approves your payments already, or belongs to another identity you use here.";
  if (code === "tooManyApprovers") return "You have five approval devices already. Remove one first.";
  if (code === "enrollmentCoolingOff") {
    const after = (error as { details?: { retryAfter?: unknown } } | null)?.details?.retryAfter;
    return `Your last approval device was removed less than 72 hours ago, so a new one cannot be added yet${
      typeof after === "string" ? ` (from ${formatDate(after)})` : ""
    }. This stops someone who has taken your identity from adding a device of their own.`;
  }
  if (code === "enrollmentNotFound")
    return "The request to add it ran out before one of your other devices approved it. Start again.";
  return error instanceof Error ? error.message : "Your wallet did not add itself.";
}

/** The member's approval devices: listed and removed here, enrolled from their wallet. */
export function ApprovalDevices({ hostDid, member }: { hostDid?: string; member?: string }) {
  const client = useQueryClient();
  const wallet = walletPayments();
  // A later device waits for one the member already has: the wallet answers
  // `held`, the page shows the link, and the same enrolment is sent again once
  // they say they approved it there.
  const [held, setHeld] = useState<{ id: string; link: StepUpLink | null; again: boolean } | null>(null);
  const enrol = useMutation({
    mutationFn: async (resume?: string) => {
      const outcome = await wallet!.enrolApprover({
        hostDid: hostDid!,
        ...(member ? { member } : {}),
        label: "Browser wallet",
        ...(resume ? { resume } : {}),
      });
      const h = heldOf(outcome);
      if (h) {
        const handoff = stepUpHandoffOf({ details: { stepUpHandoff: h.stepUpHandoff } });
        setHeld({ id: h.enrollmentId, link: handoff ? stepUpLink(hostDid!, handoff) : null, again: !!resume });
      } else {
        setHeld(null);
      }
      return outcome;
    },
    onSuccess: () => client.invalidateQueries({ queryKey: ["payments", "approvers"] }),
    onError: () => setHeld(null),
  });
  const devices = useQuery({ queryKey: ["payments", "approvers"], queryFn: listMyApprovers, retry: false });
  const remove = useMutation({
    mutationFn: removeApprover,
    onSuccess: () => client.invalidateQueries({ queryKey: ["payments", "approvers"] }),
  });
  const list = devices.data ?? [];
  return (
    <section className="bw-section" aria-labelledby="approval-devices">
      <h2 id="approval-devices">Your approval devices</h2>
      <p className="muted">
        A payment from this page waits for your approval on one of these. They are yours to manage: add one from your
        wallet app (Payments → Approval devices) or the browser plugin, signed as you; remove one here if you lose it.
        They approve only your own payments with community cards. Your first device is added on your word; each one
        after that must be approved on a device you already have, and every device is told of each change.
      </p>
      {devices.isPending && <p className="muted">Loading…</p>}
      {devices.isError && <p className="muted">{refusal(devices.error)}</p>}
      {devices.isSuccess && list.length === 0 && (
        <p className="muted">You have none yet, so this page cannot pay until you add one.</p>
      )}
      <ul className="ev-list">
        {list.map((d) => (
          <li key={d.approverDid}>
            <Smartphone size={14} aria-hidden="true" /> <strong>{d.label ?? "Unnamed device"}</strong>{" "}
            <span className="muted">
              · added {formatDate(d.enrolledAt)}
              {d.lastUsedAt ? ` · last used ${formatDate(d.lastUsedAt)}` : " · never used"}
            </span>{" "}
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={remove.isPending}
              onClick={() => remove.mutate(d.approverDid)}
            >
              Remove
            </button>
          </li>
        ))}
      </ul>
      {remove.isError && <p className="muted">{refusal(remove.error)}</p>}
      {held && (
        <div className="bw-section" aria-label="Approve on a device you already have">
          {held.link ? (
            <StepUpHandoffMessage
              reason="Approve adding this browser's wallet as one of your payment approval devices"
              link={held.link}
              again={held.again}
            />
          ) : (
            <p>Approve adding this browser's wallet on one of your other approval devices, then continue.</p>
          )}
          <p>
            <button type="button" className="btn btn-sm" disabled={enrol.isPending} onClick={() => enrol.mutate(held.id)}>
              I approved it, continue
            </button>{" "}
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setHeld(null)}>
              Not now
            </button>
          </p>
        </div>
      )}
      {wallet && hostDid && !held && (
        <p>
          <button type="button" className="btn btn-sm" disabled={enrol.isPending} onClick={() => enrol.mutate(undefined)}>
            {enrol.isPending ? "Approve in your wallet…" : "Add this browser's wallet"}
          </button>
        </p>
      )}
      {enrol.isError && <p className="muted">{enrolRefusal(enrol.error)}</p>}
    </section>
  );
}

export function PaymentsHome({ hostDid, member }: { hostDid?: string; member?: string } = {}) {
  const cards = useQuery({ queryKey: ["payments", "mine"], queryFn: listMyCards, retry: false });
  const groups = useQuery({ queryKey: ["groups", "list"], queryFn: listGroups, retry: false });
  const [paying, setPaying] = useState<string | null>(null);
  const groupName = (id: string) => groups.data?.items.find((g) => g.group.groupId === id)?.group.name ?? id;
  const list = cards.data ?? [];
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Payment cards" }]} />
      <section className="welcome">
        <p className="eyebrow">Payment cards</p>
        <h1>Cards your groups may spend</h1>
        <p className="lead">
          The community holds these cards and pays for you, within your group's limits. Who answers for what is spent
          with a shared card is not settled, and a legal review is pending: spend only as your group agreed.
        </p>
      </section>
      <section className="bw-section" aria-label="Cards open to you">
        {cards.isPending && <p className="muted">Loading…</p>}
        {cards.isError && <p className="muted">{refusal(cards.error)}</p>}
        {cards.isSuccess && list.length === 0 && <p className="muted">No card is open to a group you are in.</p>}
        <ul className="ev-list">
          {list.map((c) => {
            const key = `${c.cardId}-${c.groupId}`;
            return (
              <li key={key}>
                <CreditCard size={14} aria-hidden="true" /> <strong>{c.label}</strong>{" "}
                <span className="muted">
                  · {cardNumber(c)} · for {groupName(c.groupId)} · until {formatDate(c.notAfter)}
                  {c.status !== "active" ? ` · ${c.status}` : ""}
                </span>{" "}
                {c.memberStepUp && c.memberStepUp.mode !== "off" && (
                  <span className="muted">
                    · paying from your own wallet or agent: {memberStepUpForMember(c.memberStepUp)}
                  </span>
                )}{" "}
                {c.status === "active" && paying !== key && (
                  <button type="button" className="btn btn-ghost btn-sm" onClick={() => setPaying(key)}>
                    Pay with this card
                  </button>
                )}
                {paying === key && <PayForm card={c} groupName={groupName(c.groupId)} />}
              </li>
            );
          })}
        </ul>
      </section>
      {list.length > 0 && <ApprovalDevices hostDid={hostDid} member={member} />}
      {list.length > 0 && (
        <section className="bw-section" aria-labelledby="how-to-pay">
          <h2 id="how-to-pay">How paying works</h2>
          <ul>
            <li>
              This browser never pays on its own. You say the most you agree to pay; the community then asks for your
              approval on one of your approval devices (your wallet app shows a code to scan), and pays only after it.
            </li>
            <li>
              The community's wallet reads the price from the seller and pays the seller directly; nobody here sees a card
              number.
            </li>
            <li>A payment over your group's limits is refused. One your group was not opened for (another currency or seller) waits for one of the card's administrators to approve it.</li>
            <li>
              You can also pay from your own agent (for example one connected through <code>vtc-mcp</code>). It sends:
            </li>
          </ul>
          <pre className="mono">{payRequest(list[0]!)}</pre>
          <p className="muted">
            Example amounts are in minor units: {formatMoney(2500, "USD")} is <code>2500</code> USD.
          </p>
        </section>
      )}
    </main>
  );
}
