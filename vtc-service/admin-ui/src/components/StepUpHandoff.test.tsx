// The hand-off's code and link, as the confirmation shows them.

import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";

import { StepUpHandoffMessage } from "./StepUpHandoff";

const LINK = {
  link: "https://link.trustoverip.org/t#_from=did:webvh:Qm1:vtc.example.com&_id=Hk2pQ9xV4mT7rW1sZ8yN3A&_exp=1791461000&_type=/vti/flow/step-up/0.1",
  expiresAt: 1_791_461_000,
};

describe("the step-up hand-off message", () => {
  it("shows the act, a code of the link, and the link itself", () => {
    render(<StepUpHandoffMessage reason="Set up signing in this browser" link={LINK} again={false} />);
    expect(screen.getByText("Set up signing in this browser")).toBeTruthy();
    expect(screen.getByRole("img", { name: /step-up code/i })).toBeTruthy();
    expect(screen.getByRole("link", { name: /open it in your wallet/i }).getAttribute("href")).toBe(
      LINK.link,
    );
    expect(screen.queryByText(/hasn't received your approval/i)).toBeNull();
  });

  it("says nothing was approved yet when the re-send was refused", () => {
    render(<StepUpHandoffMessage reason="r" link={LINK} again />);
    expect(screen.getByText(/hasn't received your approval yet/i)).toBeTruthy();
  });
});
