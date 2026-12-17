// The member portal's community payment cards (`#/payments`; docs/03-vtc/payments.md).
//
// Read only: the cards open to the member's groups, and how to pay with one. The
// portal's sign-in key never pays — a payment is signed by the member's own
// identity, from their own agent — so this page names what that agent sends and
// never sends it itself.

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, CreditCard } from "lucide-react";

import { formatDate } from "@/lib/format";

import { DirectoryError } from "./directory-api";
import { listGroups } from "./groups-api";
import { Crumbs } from "./member-card";
import { PAYMENTS_PAY_TASK, cardNumber, listMyCards, type MemberCard } from "./payments-api";

function refusal(error: unknown): string {
  if (error instanceof DirectoryError) return error.message;
  return error instanceof Error ? error.message : "The community did not answer.";
}

function CopyValue({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="btn btn-ghost btn-sm"
      aria-label={`Copy ${value}`}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => setCopied(true));
      }}
    >
      <code>{value}</code> {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
    </button>
  );
}

/** What the member's own agent sends to pay with `card`. */
export function payRequest(card: MemberCard): string {
  return JSON.stringify(
    {
      type: PAYMENTS_PAY_TASK,
      payload: {
        cardId: card.cardId,
        groupId: card.groupId,
        reference: "your-own-reference-1",
        target: "https://seller.example/the-thing-to-buy",
      },
    },
    null,
    2,
  );
}

export function PaymentsHome() {
  const cards = useQuery({ queryKey: ["payments", "mine"], queryFn: listMyCards, retry: false });
  const groups = useQuery({ queryKey: ["groups", "list"], queryFn: listGroups, retry: false });
  const groupName = (id: string) =>
    groups.data?.items.find((g) => g.group.groupId === id)?.group.name ?? id;
  const list = cards.data ?? [];
  return (
    <main className="home" id="main">
      <Crumbs trail={[{ label: "Payment cards" }]} />
      <section className="welcome">
        <p className="eyebrow">Payment cards</p>
        <h1>Cards your groups may spend</h1>
        <p className="lead">
          The community holds these cards and pays for you, within your group's limits. Who answers for what is
          spent with a shared card is not settled, and a legal review is pending: spend only as your group agreed.
        </p>
      </section>
      <section className="bw-section" aria-label="Cards open to you">
        {cards.isPending && <p className="muted">Loading…</p>}
        {cards.isError && <p className="muted">{refusal(cards.error)}</p>}
        {cards.isSuccess && list.length === 0 && (
          <p className="muted">No card is open to a group you are in.</p>
        )}
        <ul className="ev-list">
          {list.map((c) => (
            <li key={`${c.cardId}-${c.groupId}`}>
              <CreditCard size={14} aria-hidden="true" /> <strong>{c.label}</strong>{" "}
              <span className="muted">
                · {cardNumber(c)} · for {groupName(c.groupId)} · until {formatDate(c.notAfter)}
                {c.status !== "active" ? ` · ${c.status}` : ""}
              </span>
              <div className="muted">
                Card <CopyValue value={c.cardId} /> group <CopyValue value={c.groupId} />
              </div>
            </li>
          ))}
        </ul>
      </section>
      {list.length > 0 && (
        <section className="bw-section" aria-labelledby="how-to-pay">
          <h2 id="how-to-pay">How to pay</h2>
          <p>
            This page cannot pay: a payment is signed by your own identity, not by this sign-in, so nobody holding
            this browser can spend for you. Pay from your own agent — the assistant or app that acts as you in this
            community (for example one connected through <code>vtc-mcp</code>) — and ask it to send:
          </p>
          <pre className="mono">{payRequest(list[0]!)}</pre>
          <ul>
            <li>
              <strong>reference</strong> is yours: pick a new one for each purchase. Sending the same one again
              asks about the same payment, so a retry never pays twice.
            </li>
            <li>
              <strong>target</strong> is what you are buying: the seller's page or its identifier. The community's
              wallet reads the price from the seller itself and pays the seller directly; your agent never sees a
              card number.
            </li>
            <li>
              A payment over your group's limits is not refused outright: it waits for one of the card's
              administrators to approve it.
            </li>
          </ul>
        </section>
      )}
    </main>
  );
}
