// Send a signed document whose act may need an operation-bound passkey
// gesture first — granting or promoting to `admin` (`acl/grant`,
// `vtc/members/role/set`).
//
// The VTC runs every check that decides the act, then refuses it with the
// step-up it needs as `details.stepUpRequest`. This asks the operator to
// confirm — its own click, so the passkey ceremony runs inside a fresh user
// gesture and with the act on screen — records the gesture against that one
// operation, and sends the **identical** signed document again (the gesture is
// bound to it; a freshly signed one would be a second act). See
// `lib/bound-step-up.ts`.
//
// When nothing here can answer — no passkey, no wallet plugin — but the
// refusal carries a hand-off, the confirmation shows the subject a `step-up`
// link for their phone's wallet instead (VTI-LNK-125 – 131), and its button
// sends the identical document again once they have approved there.

import { createElement, type ReactNode } from "react";

import { StepUpHandoffMessage } from "@/components/StepUpHandoff";

import { postSignedDocument, postSignedTrustTask, type ApiError } from "./api";
import {
  answerableAtAll,
  answerStepUp,
  approverAnswerableHere,
  operationOf,
  stepUpLinkOf,
  stepUpRequestOf,
  type StepUpLink,
  type StepUpRequest,
} from "./bound-step-up";
import type { ConsoleSigningKey, SignedTrustTaskDocument } from "./console-key";

/** The phone hand-off a confirmation shows instead of asking for a gesture
 *  here: the `step-up` link, and whether a re-send already found nothing
 *  approved. */
export interface HandoffPrompt {
  link: StepUpLink;
  again: boolean;
}

/** Ask the operator to confirm the gesture `req` asks for — or, with
 *  `handoff`, to approve it in their wallet and then continue. */
export type ConfirmGesture = (req: StepUpRequest, handoff?: HandoffPrompt) => Promise<boolean>;

/**
 * A [`ConfirmGesture`] from the console's confirm dialog (`useConfirm`). Its
 * button is the click the passkey ceremony runs in.
 */
export function gestureFromConfirm(
  confirm: (options: {
    title: string;
    message?: ReactNode;
    confirmLabel?: string;
    cancelLabel?: string;
  }) => Promise<boolean>,
): ConfirmGesture {
  return (req, handoff) =>
    confirm(
      handoff
        ? {
            title: "Approve in your wallet",
            message: createElement(StepUpHandoffMessage, {
              reason: req.reason,
              link: handoff.link,
              again: handoff.again,
            }),
            confirmLabel: "I've approved it — continue",
          }
        : approverAnswerableHere(req)
        ? {
            title: "Confirm with your step-up approver",
            message: req.reason,
            confirmLabel: "Use approver",
          }
        : {
            title: "Confirm with your passkey",
            message: req.reason,
            confirmLabel: "Use passkey",
          },
    );
}

/** Thrown when the operator declined the passkey confirmation. */
export class GestureDeclinedError extends Error {
  constructor() {
    super("Cancelled: the passkey confirmation was declined.");
    this.name = "GestureDeclinedError";
  }
}

export async function postSignedWithStepUp<T>(
  typeUri: string,
  payload: unknown,
  confirmGesture: ConfirmGesture,
  key?: ConsoleSigningKey,
): Promise<T> {
  try {
    return await (key
      ? postSignedTrustTask<T>(typeUri, payload, key)
      : postSignedTrustTask<T>(typeUri, payload));
  } catch (e) {
    const req = stepUpRequestOf(e);
    const document = (e as ApiError | null)?.document;
    if (!req || !document) throw e;
    if (!answerableAtAll(req, operationOf(document))) {
      const link = await stepUpLinkOf(e);
      if (link) return handOffToWallet<T>(document, req, link, confirmGesture);
    }
    if (!(await confirmGesture(req))) throw new GestureDeclinedError();
    // The operation travels with the answer so a step-up approver can
    // recompute `boundTo` from the bytes the VTC will execute.
    await answerStepUp(req, undefined, operationOf(document));
    return postSignedDocument<T>(document);
  }
}

/**
 * The subject approves on their phone: show the `step-up` link, and on
 * "continue" send the **identical** document again. Until the wallet has
 * answered, the VTC refuses that re-send with a fresh step-up and hand-off
 * (the old one stays answerable until it expires, VTI-LNK-125); show the new
 * link and wait again. Anything else the re-send raises — a parked action, a
 * refusal of the act itself — is the caller's, as from the passkey path.
 */
async function handOffToWallet<T>(
  document: SignedTrustTaskDocument,
  req: StepUpRequest,
  link: StepUpLink,
  confirmGesture: ConfirmGesture,
): Promise<T> {
  let current = { req, prompt: { link, again: false } };
  for (;;) {
    if (!(await confirmGesture(current.req, current.prompt))) throw new GestureDeclinedError();
    try {
      return await postSignedDocument<T>(document);
    } catch (e) {
      const next = stepUpRequestOf(e);
      const nextLink = next ? await stepUpLinkOf(e) : null;
      if (!next || !nextLink) throw e;
      current = { req: next, prompt: { link: nextLink, again: true } };
    }
  }
}

/**
 * A consent-gated act (making or removing an unrestricted administrator,
 * lowering the consent threshold, changing an authority policy) is not refused
 * pending consent any more. Once its step-up is answered the VTC parks it as
 * an administrator action and answers with a `trust-task-next-step` reply,
 * which the signed door throws as a [`ParkedAction`]: a success, shown as one,
 * that completes by itself when enough administrators approve
 * (`lib/parked-action.ts`).
 */
export { ParkedAction, parkedOf } from "./parked-action";
