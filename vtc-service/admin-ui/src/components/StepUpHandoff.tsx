// What the step-up confirmation shows when the subject answers on their phone:
// the `step-up` link as a code their wallet scans (VTI-LNK-125 – 131).
//
// The console holds no factor here — no passkey, no wallet plugin — so it is
// the link's producer (VTI-LNK-127). The wallet reads the step-up and the
// operation from the community itself, shows the person what will be done,
// and answers as them; this page only says when to come back.

import type { StepUpLink } from "@/lib/bound-step-up";
import { QrSvg } from "@/members/WalletSignIn";

export function StepUpHandoffMessage({
  reason,
  link,
  again,
}: {
  reason: string;
  link: StepUpLink;
  /** The community refused the re-send: nothing was approved yet. */
  again: boolean;
}) {
  const until = new Date(link.expiresAt * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
  return (
    <div className="step-up-handoff">
      {again && (
        <p role="status">
          The community hasn't received your approval yet. Here is a fresh code.
        </p>
      )}
      <p>{reason}</p>
      <p>
        Scan this code with your wallet app. It shows you exactly what will be done; approve
        it there, then come back and continue.
      </p>
      <QrSvg text={link.link} label="Step-up code for your wallet" />
      <p className="muted">
        On the phone with your wallet? <a href={link.link}>Open it in your wallet</a>. The
        code works until {until}.
      </p>
    </div>
  );
}
