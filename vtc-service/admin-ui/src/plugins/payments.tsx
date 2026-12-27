// Community payment cards (`lib/payments-api.ts`, `payments/community/*/0.1`,
// docs/03-vtc/payments.md).
//
// Shown only when discovery says this VTC was built with `payments`. Every page
// opens with the warning that who answers for a shared card is not settled: keep
// it first. A change that can start or widen spending parks for the other
// approvers after the requester's gesture and is shown as a parked success; a
// stop (freeze, closing a group) runs at once. No card number is ever typed or
// shown here — enrolling answers the provider's page where it is entered.

import { minorDigits } from "@/lib/money";
import { useRef, useState, type FormEvent } from "react";
import { memberStepUpLabel, memberStepUpProblem, type MemberStepUp } from "@/lib/member-step-up";
import { Link, Route, Routes, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CreditCard } from "lucide-react";

import { useConfirm } from "@/components/ConfirmDialog";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/Field";
import { NamedDid } from "@/components/NamedDid";
import { ErrorOrParked } from "@/components/ParkedNotice";
import { PageHeader } from "@/components/PageHeader";
import { formatIso } from "@/lib/format";
import { listGroups } from "@/lib/groups";
import { useNameBook } from "@/lib/names";
import {
  PAYMENTS_KEY,
  PAYMENTS_MANAGE,
  authorizeCard,
  cardNumberLabel,
  closeToGroup,
  decidePayment,
  deleteCard,
  enrolCard,
  fetchPaymentsServed,
  formatMoney,
  freezeCard,
  limitsProblem,
  listCards,
  listTransactions,
  openToGroup,
  paymentsRefusalHint,
  readReturnedAddress,
  setLimits,
  startingLimits,
  unfreezeCard,
  type CommunityCard,
  type LimitsLine,
  type Policy,
} from "@/lib/payments-api";
import { gestureFromConfirm } from "@/lib/signed-act";
import { useToast } from "@/lib/toast";
import { useCan } from "@/lib/viewer";

export function Payments() {
  const served = useQuery({ queryKey: [...PAYMENTS_KEY, "served"], queryFn: fetchPaymentsServed });
  if (served.isSuccess && !served.data) {
    return (
      <>
        <PageHeader lead="Payment cards the community holds and lets groups' members spend." />
        <LiabilityWarning />
        <EmptyState icon={CreditCard} title="Not in this build">
          This VTC was not built with community payment cards (the <code>payments</code> feature).
        </EmptyState>
      </>
    );
  }
  return (
    <Routes>
      <Route index element={<CardList />} />
      <Route path=":cardId" element={<CardRoute />} />
    </Routes>
  );
}

/** Keep first on every page (docs/03-vtc/payments.md). */
export function LiabilityWarning() {
  return (
    <div className="finding warn" role="note">
      <p>
        <strong>Draft — read before enrolling a card.</strong> A community card is spent by members
        who do not pay its bill. Who answers for that spending is <strong>not settled</strong>, no
        liability is taken on by this software, and a legal review is pending. Use a provider's test
        mode, or a card whose holder has agreed in writing to every member who can spend with it.
      </p>
    </div>
  );
}

function codeOf(e: unknown): string | undefined {
  const c = (e as { code?: unknown } | null)?.code;
  return typeof c === "string" ? c : undefined;
}

function Refusal({ title, error }: { title: string; error: unknown }) {
  if (!error) return null;
  const hint = paymentsRefusalHint(codeOf(error));
  return (
    <>
      <ErrorOrParked title={title} error={error} />
      {hint && <p className="community-fix">{hint}</p>}
    </>
  );
}

function statusLabel(status: string): string {
  switch (status) {
    case "active":
      return "Active";
    case "frozen":
      return "Frozen";
    case "pending":
      return "Waiting for the card to be linked";
    case "removed":
      return "Removed";
    default:
      return status;
  }
}

function CardList() {
  const mayEnrol = useCan(PAYMENTS_MANAGE);
  const cards = useQuery({ queryKey: [...PAYMENTS_KEY, "cards"], queryFn: listCards });
  const items = cards.data ?? [];
  return (
    <>
      <PageHeader
        count={cards.data ? items.length : null}
        countLabel={cards.data ? `${items.length} cards` : undefined}
        lead="Payment cards the community holds at its VTA. Administrators govern them; the members of the groups a card is open to spend it, within the group's limits."
      />
      <LiabilityWarning />
      {cards.isError && <Refusal title="Could not read the cards" error={cards.error} />}
      <section className="card table-card">
        <DataTable
          caption="Cards"
          columns={[
            { key: "label", label: "Card" },
            { key: "number", label: "Number" },
            { key: "status", label: "Status" },
            { key: "groups", label: "Open to" },
          ]}
        >
          {cards.isSuccess && items.length === 0 && (
            <tr>
              <td colSpan={4}>
                <EmptyState icon={CreditCard} title="No cards">
                  {mayEnrol ? "Enrol one below." : "None you govern."}
                </EmptyState>
              </td>
            </tr>
          )}
          {items.map((c) => (
            <tr key={c.cardId}>
              <td>
                <Link to={encodeURIComponent(c.cardId)}>{c.label}</Link>
                <div className="muted rooms-sub">
                  <code>{c.cardId}</code>
                </div>
              </td>
              <td>{cardNumberLabel(c)}</td>
              <td>{statusLabel(c.status)}</td>
              <td>{c.groups.length === 0 ? <span className="muted">No group</span> : `${c.groups.length} group(s)`}</td>
            </tr>
          ))}
        </DataTable>
      </section>
      {mayEnrol && <EnrolForm />}
    </>
  );
}

/** One currency's limits, edited as major units and sent as minor ones. */
/** Whether a member paying as themselves is asked for one of their approval devices
 *  (CONVENTIONS rule 11): never, always, or above an amount in `currency`. */
function MemberStepUpEditor({
  value,
  currency,
  onChange,
}: {
  value: MemberStepUp;
  currency: string;
  onChange: (m: MemberStepUp) => void;
}) {
  const unit = 10 ** minorDigits(currency);
  const above = value.above ?? { amount: 0, currency };
  return (
    <fieldset className="choice-group">
      <legend className="field-label">A member paying as themselves</legend>
      <p className="muted">
        A payment from the member portal always waits for the member's own approval device. This decides whether one
        the member signs with their own DID (their wallet or agent) does too.
      </p>
      {(
        [
          ["off", "Pays without asking a device"],
          ["always", "Asks the member's device for every payment"],
          ["above", "Asks the member's device above an amount"],
        ] as const
      ).map(([mode, label]) => (
        <label key={mode} className="choice">
          <input
            type="radio"
            name="member-step-up"
            checked={value.mode === mode}
            onChange={() => onChange(mode === "above" ? { mode, above: { ...above, currency } } : { mode })}
          />{" "}
          {label}
        </label>
      ))}
      {value.mode === "above" && (
        <Field label={`Above (${currency})`} hint="A payment naming more than this, or another currency, or no ceiling, asks.">
          <input
            type="number"
            min={0}
            step={1 / unit}
            value={String(above.amount / unit)}
            onChange={(e) => onChange({ mode: "above", above: { amount: Math.round(Number(e.target.value) * unit), currency } })}
          />
        </Field>
      )}
    </fieldset>
  );
}

function LimitsEditor({ line, onChange }: { line: LimitsLine; onChange: (l: LimitsLine) => void }) {
  // The currency's own decimal places (none for JPY, three for KWD).
  const unit = 10 ** minorDigits(line.currency);
  const major = (n: number) => String(n / unit);
  const minor = (s: string) => Math.round(Number(s) * unit);
  const windowRow = (name: "day" | "week" | "month", label: string) => (
    <div className="form-row">
      <Field label={`Most in a ${label}`}>
        <input
          type="number"
          min={0}
          step={1 / unit}
          value={major(line[name].amount)}
          onChange={(e) => onChange({ ...line, [name]: { ...line[name], amount: minor(e.target.value) } })}
        />
      </Field>
      <Field label={`Payments in a ${label}`}>
        <input
          type="number"
          min={0}
          step={1}
          value={line[name].count}
          onChange={(e) => onChange({ ...line, [name]: { ...line[name], count: Number(e.target.value) } })}
        />
      </Field>
    </div>
  );
  return (
    <fieldset className="choice-group">
      <legend className="field-label">Limits</legend>
      <div className="form-row">
        <Field label="Currency" hint="A three-letter code, such as USD.">
          <input value={line.currency} maxLength={3} onChange={(e) => onChange({ ...line, currency: e.target.value.toUpperCase() })} />
        </Field>
        <Field label="Most for one payment">
          <input
            type="number"
            min={0}
            step={1 / unit}
            value={major(line.perPayment)}
            onChange={(e) => onChange({ ...line, perPayment: minor(e.target.value) })}
          />
        </Field>
      </div>
      {windowRow("day", "day")}
      {windowRow("week", "week")}
      {windowRow("month", "month")}
    </fieldset>
  );
}

function EnrolForm() {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [label, setLabel] = useState("");
  const [railId, setRailId] = useState("dev.simulated");
  const [redirectUri, setRedirectUri] = useState("");
  const [line, setLine] = useState<LimitsLine>(startingLimits("USD", 5_000, 20_000, 10));
  const [providerPage, setProviderPage] = useState<string | null>(null);
  const problem = limitsProblem(line);
  const enrol = useMutation({
    mutationFn: () =>
      enrolCard(
        {
          label: label.trim(),
          railId: railId.trim(),
          policy: { lines: [line] },
          ...(redirectUri.trim() ? { redirectUri: redirectUri.trim() } : {}),
        },
        gestureFromConfirm(confirm),
      ),
    onSuccess: (r) => {
      toast.push("success", "Card enrolled.");
      setProviderPage(r.ownerActionUrl ?? null);
      void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY });
    },
  });
  return (
    <section className="card">
      <h2>Enrol a card</h2>
      <p className="muted">
        The community becomes the card's owner at its VTA. Enrolling waits for the other approvers. The
        card number is never typed here: once enrolled, the provider's own page takes it.
      </p>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!problem && label.trim()) enrol.mutate();
        }}
      >
        <Field label="Name" hint="How administrators and members will know it — for example, Team card.">
          <input value={label} maxLength={128} onChange={(e) => setLabel(e.target.value)} />
        </Field>
        <Field label="Rail" hint="The rail that holds the card at the VTA: dev.simulated for testing, or a provider's.">
          <input value={railId} onChange={(e) => setRailId(e.target.value)} />
        </Field>
        <Field
          label="Return address (optional)"
          hint="Only for a provider that links an account. Exactly as the VTA's operator listed it; needed when several are listed."
        >
          <input
            type="url"
            pattern="https://.*"
            value={redirectUri}
            maxLength={512}
            onChange={(e) => setRedirectUri(e.target.value)}
          />
        </Field>
        <LimitsEditor line={line} onChange={setLine} />
        {problem && <p className="field-error">{problem}</p>}
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!!problem || !label.trim() || enrol.isPending}>
            Enrol
          </button>
        </div>
      </form>
      {providerPage && (
        <div className="finding" role="status">
          <p>
            Enter the card on the provider's page — the number goes there, never to the community:{" "}
            <a href={providerPage} target="_blank" rel="noopener noreferrer">
              open the provider's page
            </a>
          </p>
          <p>If it links an account there, finish it from the card's own page in the list above.</p>
        </div>
      )}
      <Refusal title="Not enrolled" error={enrol.error} />
    </section>
  );
}

function CardRoute() {
  const { cardId = "" } = useParams<{ cardId: string }>();
  return <CardPage cardId={cardId} />;
}

function CardPage({ cardId }: { cardId: string }) {
  const cards = useQuery({ queryKey: [...PAYMENTS_KEY, "cards"], queryFn: listCards });
  const card = cards.data?.find((c) => c.cardId === cardId);
  return (
    <>
      <PageHeader
        title={card?.label ?? "Card"}
        trail={[{ label: card?.label ?? cardId }]}
        actions={<Link to="..">All cards</Link>}
      />
      <LiabilityWarning />
      {cards.isError && <Refusal title="Could not read the card" error={cards.error} />}
      {cards.isSuccess && !card && (
        <EmptyState icon={CreditCard} title="No such card">
          No card you govern has this identifier.
        </EmptyState>
      )}
      {card && (
        <>
          {card.status === "pending" && card.ownerActionUrl && (
            <LinkSection card={card} page={card.ownerActionUrl} />
          )}
          <CardSummary card={card} />
          <GroupsSection card={card} />
          <Transactions card={card} />
          <LimitsSection card={card} />
          <DangerSection card={card} />
        </>
      )}
    </>
  );
}

/**
 * Finish a card whose provider links an account (`cards/authorize`): the administrator opens
 * the provider's page, approves, and gives the address of the page they were sent on to.
 *
 * That address carries a one-time code. It is typed into a masked field no React state holds,
 * read once, and the field emptied before anything is sent; the code goes in the request's
 * body only. Nothing here navigates to it or stores it, and it is given to no mutation, whose
 * cache would keep it.
 */
function LinkSection({ card, page }: { card: CommunityCard; page: string }) {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const address = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  async function finish(e: FormEvent) {
    e.preventDefault();
    const typed = address.current?.value ?? "";
    if (address.current) address.current.value = "";
    if (!typed || busy) return;
    setBusy(true);
    setError(null);
    try {
      const { card: now } = await authorizeCard(card.cardId, readReturnedAddress(typed, page), gestureFromConfirm(confirm));
      if (now.status === "active") toast.push("success", "Card linked.");
      else setError(new Error("The provider has not finished yet. Look again in a moment."));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY });
    }
  }
  return (
    <section className="card">
      <h2>Finish linking the card</h2>
      <p>
        You enrolled this card, so you finish it: the account you approve with at the provider is the one the card
        spends from. The other administrators are not shown which account it is.
      </p>
      <ol>
        <li>
          <a href={page} target="_blank" rel="noopener noreferrer">
            Open the provider's page
          </a>{" "}
          and approve there.
        </li>
        <li>You are sent on to another page. It may look empty or fail to load. Copy its whole address.</li>
        <li>Paste it here at once: it carries a code that soon expires and works one time.</li>
      </ol>
      <form className="form-stack" onSubmit={(e) => void finish(e)}>
        <Field label="Address of the page you were sent to">
          <input ref={address} type="password" autoComplete="off" spellCheck={false} />
        </Field>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={busy}>
            Finish linking
          </button>
        </div>
      </form>
      <Refusal title="Not linked" error={error} />
    </section>
  );
}

function PolicyList({ policy }: { policy: Policy }) {
  if (policy.lines.length === 0) return <span className="muted">Nothing may be spent.</span>;
  return (
    <ul>
      {policy.lines.map((l) => (
        <li key={l.currency}>
          {formatMoney(l.perPayment, l.currency)} a payment; {formatMoney(l.day.amount, l.currency)} and {l.day.count}{" "}
          payments a day; {formatMoney(l.week.amount, l.currency)} a week; {formatMoney(l.month.amount, l.currency)} a
          month
        </li>
      ))}
    </ul>
  );
}

function CardSummary({ card }: { card: CommunityCard }) {
  const book = useNameBook();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [reason, setReason] = useState("");
  const freeze = useMutation({
    mutationFn: () => freezeCard(card.cardId, reason.trim() || undefined),
    onSuccess: (r) => {
      toast.push("success", `Frozen. ${r.credentialsRevoked ?? 0} unused credential(s) revoked.`);
      void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY });
    },
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  return (
    <section className="card">
      <dl className="kv">
        <dt>Number</dt>
        <dd>{cardNumberLabel(card)}</dd>
        <dt>Status</dt>
        <dd>{statusLabel(card.status)}</dd>
        {card.enrolledBy && (
          <>
            <dt>Enrolled by</dt>
            <dd>
              <NamedDid book={book} did={card.enrolledBy} />
            </dd>
          </>
        )}
        <dt>The card's limits</dt>
        <dd>
          <PolicyList policy={card.policy} />
          <span className="muted">These count every group's payments together.</span>
        </dd>
        <dt>A member paying as themselves</dt>
        <dd>{memberStepUpLabel(card.memberStepUp)}</dd>
        {card.freeze && (
          <>
            <dt>Frozen</dt>
            <dd>
              {formatIso(card.freeze.at)} by <NamedDid book={book} did={card.freeze.by} />
              {card.freeze.reason ? `: ${card.freeze.reason}` : ""}
            </dd>
          </>
        )}
      </dl>
      {card.status !== "frozen" && (
        <form
          className="form-row"
          onSubmit={(e) => {
            e.preventDefault();
            freeze.mutate();
          }}
        >
          <Field label="Reason (optional)">
            <input value={reason} maxLength={256} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <div className="form-actions">
            <button type="submit" className="danger" disabled={freeze.isPending}>
              Freeze now
            </button>
          </div>
        </form>
      )}
      <p className="muted">
        A freeze is at once: nothing more is paid with the card, and the VTA revokes its unused
        credentials. Lifting it waits for the other approvers.
      </p>
      <Refusal title="Not frozen at the VTA (it still holds here)" error={freeze.error} />
    </section>
  );
}

function GroupsSection({ card }: { card: CommunityCard }) {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const groups = useQuery({ queryKey: ["groups", "list"], queryFn: listGroups });
  const name = (id: string) => groups.data?.find(({ group }) => group.groupId === id)?.group.name ?? id;
  const choices = (groups.data ?? []).map(({ group }) => group);

  const [groupId, setGroupId] = useState("");
  const [days, setDays] = useState(90);
  const [sellers, setSellers] = useState("");
  const [line, setLine] = useState<LimitsLine>(card.policy.lines[0] ?? startingLimits("USD", 5_000, 20_000, 10));
  const [stepUp, setStepUp] = useState<MemberStepUp>({ mode: "off" });
  const problem =
    limitsProblem(line) ?? memberStepUpProblem(stepUp) ?? (days < 1 || days > 366 ? "Between 1 and 366 days." : null);

  const close = useMutation({
    mutationFn: (gid: string) => closeToGroup(card.cardId, gid),
    onSuccess: () => toast.push("success", "Closed to the group."),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  const open = useMutation({
    mutationFn: () => {
      const list = sellers
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      return openToGroup(
        {
          cardId: card.cardId,
          groupId,
          policy: { lines: [line] },
          sellers: list.length ? { kind: "only", sellers: list } : { kind: "anyVerified" },
          notAfter: new Date(Date.now() + days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
          memberStepUp: stepUp,
        },
        gestureFromConfirm(confirm),
      );
    },
    onSuccess: () => {
      toast.push("success", "Open to the group.");
      void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY });
    },
  });

  return (
    <section className="card">
      <h2>Groups that may spend it</h2>
      {card.groups.length === 0 ? (
        <p className="muted">No group yet: nobody can spend with this card.</p>
      ) : (
        <ul>
          {card.groups.map((g) => (
            <li key={g.groupId}>
              <strong>{name(g.groupId)}</strong> until {formatIso(g.notAfter)} —{" "}
              {g.sellers.kind === "only" ? `only ${g.sellers.sellers.join(", ")}` : "any verified seller"}
              <PolicyList policy={g.policy} />
              {g.memberStepUp && g.memberStepUp.mode !== "off" && <p className="muted">{memberStepUpLabel(g.memberStepUp)}</p>}
              <button type="button" className="secondary" disabled={close.isPending} onClick={() => close.mutate(g.groupId)}>
                Close now
              </button>
            </li>
          ))}
        </ul>
      )}
      <Refusal title="Not closed at the VTA (it is closed here)" error={close.error} />
      <h3>Open to a group</h3>
      <p className="muted">
        The group's limits count only its own payments; the card's limits still count everything.
        Opening waits for the other approvers.
      </p>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!problem && groupId) open.mutate();
        }}
      >
        <Field label="Group">
          <select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
            <option value="">Choose a group</option>
            {choices.map((g) => (
              <option key={g.groupId} value={g.groupId}>
                {g.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Days" hint="How long the group may use the card.">
          <input type="number" min={1} max={366} value={days} onChange={(e) => setDays(Number(e.target.value))} />
        </Field>
        <Field label="Only these sellers" hint="Seller identifiers, separated by commas. Empty: any seller whose identity verified.">
          <input value={sellers} onChange={(e) => setSellers(e.target.value)} />
        </Field>
        <LimitsEditor line={line} onChange={setLine} />
        <MemberStepUpEditor value={stepUp} currency={line.currency} onChange={setStepUp} />
        <p className="muted">The card's own setting applies as well: the stricter of the two is what a member gets.</p>
        {problem && <p className="field-error">{problem}</p>}
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!!problem || !groupId || open.isPending}>
            Open to the group
          </button>
        </div>
      </form>
      <Refusal title="Not opened" error={open.error} />
    </section>
  );
}

function Transactions({ card }: { card: CommunityCard }) {
  const book = useNameBook();
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const rows = useQuery({
    queryKey: [...PAYMENTS_KEY, "transactions", card.cardId],
    queryFn: () => listTransactions(card.cardId),
  });
  const decide = useMutation({
    mutationFn: ({ reference, decision }: { reference: string; decision: "approve" | "decline" }) =>
      decidePayment(card.cardId, reference, decision, gestureFromConfirm(confirm)),
    onSuccess: (_r, v) => toast.push("success", v.decision === "approve" ? "Approved." : "Declined."),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  const items = rows.data ?? [];
  return (
    <section className="card table-card">
      <h2>Payments</h2>
      {rows.isError && <Refusal title="Could not read the payments" error={rows.error} />}
      <DataTable
        caption="Payments"
        columns={[
          { key: "when", label: "When" },
          { key: "amount", label: "Amount" },
          { key: "seller", label: "Seller" },
          { key: "member", label: "Member" },
          { key: "state", label: "State" },
        ]}
      >
        {rows.isSuccess && items.length === 0 && (
          <tr>
            <td colSpan={5} className="muted">
              No payments yet.
            </td>
          </tr>
        )}
        {items.map((r) => (
          <tr key={r.payment.reference}>
            <td>{formatIso(r.payment.requestedAt)}</td>
            <td>{r.payment.amount ? formatMoney(r.payment.amount.amount, r.payment.amount.currency) : "—"}</td>
            <td>{r.payment.seller?.displayName ?? r.payment.seller?.id ?? "—"}</td>
            <td>
              <NamedDid book={book} did={r.member} />
              <div className="muted rooms-sub">their reference {r.memberReference}</div>
            </td>
            <td>
              {r.payment.state === "awaitingApproval" ? (
                <>
                  <strong>Waiting for a governor</strong>
                  <div className="form-actions">
                    <button
                      type="button"
                      className="primary"
                      disabled={decide.isPending}
                      onClick={() => decide.mutate({ reference: r.payment.reference, decision: "approve" })}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="secondary"
                      disabled={decide.isPending}
                      onClick={() => decide.mutate({ reference: r.payment.reference, decision: "decline" })}
                    >
                      Decline
                    </button>
                  </div>
                </>
              ) : (
                r.payment.state
              )}
            </td>
          </tr>
        ))}
      </DataTable>
      <Refusal title="Not decided" error={decide.error} />
    </section>
  );
}

function LimitsSection({ card }: { card: CommunityCard }) {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [line, setLine] = useState<LimitsLine>(card.policy.lines[0] ?? startingLimits("USD", 5_000, 20_000, 10));
  const [stepUp, setStepUp] = useState<MemberStepUp>(card.memberStepUp ?? { mode: "off" });
  const problem = limitsProblem(line) ?? memberStepUpProblem(stepUp);
  const save = useMutation({
    mutationFn: () => setLimits(card.cardId, { lines: [line] }, gestureFromConfirm(confirm), stepUp),
    onSuccess: () => toast.push("success", "Limits changed."),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  return (
    <section className="card">
      <h2>Change the card's limits</h2>
      <p className="muted">Waits for the other approvers, as does no longer asking a member's device.</p>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (!problem) save.mutate();
        }}
      >
        <LimitsEditor line={line} onChange={setLine} />
        <MemberStepUpEditor value={stepUp} currency={line.currency} onChange={setStepUp} />
        {problem && <p className="field-error">{problem}</p>}
        <div className="form-actions">
          <button type="submit" className="primary" disabled={!!problem || save.isPending}>
            Change limits
          </button>
        </div>
      </form>
      <Refusal title="Limits not changed" error={save.error} />
    </section>
  );
}

function DangerSection({ card }: { card: CommunityCard }) {
  const confirm = useConfirm();
  const toast = useToast();
  const queryClient = useQueryClient();
  const unfreeze = useMutation({
    mutationFn: () => unfreezeCard(card.cardId, gestureFromConfirm(confirm)),
    onSuccess: () => toast.push("success", "Freeze lifted."),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  const remove = useMutation({
    mutationFn: async () => {
      const ok = await confirm({
        title: `Delete ${card.label}?`,
        message: "The card is removed from the community's VTA, and every group's use of it ends. Its payments stay on record.",
        confirmLabel: "Delete",
        destructive: true,
      });
      if (!ok) throw new Error("Not deleted.");
      return deleteCard(card.cardId, gestureFromConfirm(confirm));
    },
    onSuccess: () => toast.push("success", "Card deleted."),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: PAYMENTS_KEY }),
  });
  return (
    <section className="card">
      <h2>Lift a freeze, or delete</h2>
      <div className="form-actions">
        {card.status === "frozen" && (
          <button type="button" className="secondary" disabled={unfreeze.isPending} onClick={() => unfreeze.mutate()}>
            Lift the freeze
          </button>
        )}
        <button type="button" className="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>
          Delete the card
        </button>
      </div>
      <Refusal title="Freeze not lifted" error={unfreeze.error} />
      <Refusal title="Not deleted" error={remove.error} />
    </section>
  );
}
