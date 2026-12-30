# Where community voting departs from the specification

Status: **open**. Observed 2026-12-27, when `vtc/elections/create/0.6` was added. To be filed in
Appendix F of the VTI specification, then kept here only as a pointer.

| Requirement | It requires | What this repository does | Resolution |
|---|---|---|---|
| VTI-CRD-053, VTI-VOT-066, VTI-VOT-067, for a board's elections (VTI-BRD-030, VTI-BRD-031) | Nothing of an anonymous election is disclosed with fewer tickets than the crowd floor, at least 10, except in a small group vote its voters are told of and confirm | Accepting an idea opens its election under the rules before `create/0.6`: no floor is counted, registered or enforced, no ticket count is stated, and no one is told that the group is too small | Open them under the `create/0.6` rules ([below](#moving-boards-and-meetings-to-the-crowd-floor)) |
| The same, for a meeting's motions (VTI-EVT-262) | The same | The same, for the members present when a motion is opened, who are often fewer than 10 | The same |
| The same, for elections created directly | The same | `vtc/elections/create/0.3`, `0.4` and `0.5` are still served and create elections without a floor. They refuse one for fewer eligible parties than the floor, but hold nobody to it afterwards, and one whose roll the community cannot count is created. The console, `cnm` and the MCP tools still create at `0.5` | Stop serving the three once boards and meetings have moved and no released client sends them |
| VTI-VOT-014, and the published schemas of `vta/pcs/voter/register/0.6`, `vta/pcs/vote/0.6` and `vta/pcs/vote-encrypted/0.6` | A manifest may hold its texts outside the ballot box; the three tasks admit the projection without text in place of the manifest | A VTA refuses the projection: the person must be shown the texts of what they vote on, and the manifest digest is the same for both, so nothing else says that they were left out. The ballot box takes the projection as before | Amend the three tasks to take the whole manifest only |
| VTI-VOT-066, for a trustee's VTA | It decrypts nothing below the larger of 10 and its deployment's own floor | A VTA has no floor of its own to set: it holds an election to 10 and to the floor recorded when the trustee enrolled | Add a setting to the VTA |

Two more limits follow the specification as it stands and need a change to it, not to the code:

- `vtc/elections/list/0.6` has no member for a small group vote, so a list cannot mark one. Only
  `show/0.9` says it. A later `list` version should carry `ballotSecrecy` per election.
- Boards and motions have no request member by which a facilitator or chair chooses a small group
  vote, though VTI-BRD-031 and VTI-EVT-262 allow it.

## Moving boards and meetings to the crowd floor

What it takes, in order:

1. **Specification.** Accepting an idea and opening a motion each gain an optional `smallGroup`
   member, and declare the refusals `belowCrowdFloor` and `smallGroupNotAllowed`. The template
   never carries the choice (VTI-BRD-031), so a template that states `smallGroup` is refused.
2. **Creation.** `boards::ops` and the motion task call `check_create` with
   `CreateUnder::CrowdFloor` and the facilitator's choice. A group too small, without that choice,
   is refused before the idea or motion changes state, naming the floor.
3. **Templates.** One that allows results before close, or a text threshold below the floor, is
   refused under the new rules. Boards that hold such a template keep it for the elections already
   open; it has to be corrected before the next idea is accepted.
4. **Ballot boxes.** Every box a board or meeting names must serve `voting/election/register/0.5`.
   An older one refuses the election; no older version is tried.
5. **Results.** The board shows nothing until the ticket count is stated after close, and "not
   enough tickets" is a result of its own. Certification of these elections goes through
   `certify/0.2`.
6. **Meetings.** A motion is open for minutes, voting opens at once, and those present are the
   listed roll. Tickets, votes and the count run on shorter waits than an election's hour and
   minutes allow; the count and the reveal have to follow the close within the meeting, or the
   chair is told that they will not. The hour before opening has no meaning here: the count at
   creation is the one that decides.
7. **Clients.** The portal and the plugin show the floor or the small group warning for a board's
   idea and a motion as they do for an election, and ask for the same confirmation. An election on
   the new rules is taken alone, not in a batch of tickets.
8. **Elections already open** keep the rules recorded with them.
