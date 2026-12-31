# Default `personhood` policy — minimal-allow (Phase 4 M4.2).
#
# This is the **default** personhood evaluator. Operators
# replace it via `POST /v1/policies` + `POST /v1/policies/{id}/activate`
# to express richer evidence requirements (proof-of-personhood,
# multi-witness, biometric attestation, etc).
#
# ## Minimal-allow semantics
#
# The policy returns `allow == true` on either of two evidence
# shapes:
#
#   - a witness statement — a DTG `StatementCredential` under the
#     predicate `https://registry.trustoverip.org/dtg/vsc/witnessed/1`
#     (a VWC) — from a non-empty issuer, whose digest the host has
#     bound to an edge this community holds — a third party vouching
#     for the applicant; or
#   - a `vetted/1` statement **this community itself issued about this
#     applicant** — the community recording its own identity check
#     (an administrator met the person, at a desk or in person, and the
#     community recorded the check under its own DID). A DTG
#     `StatementCredential` under the predicate
#     `https://registry.trustoverip.org/dtg/vsc/vetted/1`.
#
# Both are intentionally permissive — operators with stricter
# requirements upload a custom rego. The default lets the
# workspace's integration tests exercise the assert flow without
# operator setup.
#
# ## Relationship DIDs
#
# A witness statement may be about a relationship DID of the member
# instead of the member's own DID, where the member proves in the same
# assertion that it controls that DID
# (`vtc/members/personhood/assert/0.3`, `relationshipProofs`). This
# community keeps no record of the relationship DIDs that counted.
# One relationship DID may count for more than one member.
#
# A policy that replaces this one must say the same: the
# specification requires it of a community that keeps no such record.
#
# ## Input shape
#
# Driven from two call sites:
#
# 1. **Assert endpoint** (M4.3):
#    {
#      "applicant_did": "<member-did>",
#      "community_did": "<this community's C-DID>",
#      "vp_claims": {
#        "holder": "<member-did>",
#        "credentials": [ { "type": [...], "issuer": "<did>", ... }, ... ]
#      }
#    }
#
#    `credentials` holds only what the host has verified, each entry as a
#    credential in a join request is: the issuer's proof under the issuer's
#    own published key, the validity window, the revocation status, and that
#    the subject is the applicant — or, for a `witnessed/1` statement, a
#    relationship DID the applicant proved it controls. One that fails is
#    left out and logged. So `issuer` is the DID whose key signed, here and
#    in a custom policy.
#
#    A `witnessed/1` statement is here only if its witness is trusted and
#    its session's outcome evidence pairs with it. Every such entry carries
#    the host-computed `"witness_binding": { "state": "bound" |
#    "subjectMismatch" | "unresolved" | "absent" | "malformed",
#    "relationship_id": "<uuid>" (bound and subjectMismatch only) }`. A
#    statement under a predicate
#    the community does not accept never reaches this policy: the host
#    refuses the assertion first.
#
# 2. **Renewal-time re-evaluation** (M4.2.2):
#    {
#      "applicant_did": "<did>",
#      "community_did": "<this community's C-DID>",
#      "current_personhood": <bool>,
#      "asserted_at_seconds_ago": <int | null>,
#      "vp_claims": { "holder": "<did>", "credentials": [] }
#    }
#
#    The default re-evaluator preserves an existing
#    `current_personhood == true` — assertions don't lapse on
#    renewal under the default policy. Operators wanting
#    time-based expiry override `asserted_within_max_age`.

package vtc.personhood

import rego.v1

# Default-deny when no rule below fires.
default allow := false

# `asserted` mirrors `allow` for legacy call sites that read
# the old name.
asserted if allow

# ── Assert path (default minimal-allow) ────────────────────

# Allow when the applicant presents at least one witness statement
# (`StatementCredential`, predicate `witnessed/1` — classified by the
# predicate, never by a type string) from a non-empty issuer **whose
# digest binds to an edge this community holds**.
#
# `witness_binding` is the host's verdict, not the presenter's. First the
# daemon refuses a witness the community has not listed as trusted
# (`untrustedWitness` — the list is empty by default) and one whose
# session's outcome evidence did not travel with it or does not pair
# (`noOutcomeEvidence`, `outcomeInvalid`; VTI-CMP-023): such a statement
# is left out of the input. Then it recomputes the VWC's
# `credentialSubject.object.digestMultibase` against every
# relationship credential it stores, comparing decoded
# digest bytes, checks the `witnessed/1` subject–object rule (the
# statement's subject is the issuer of the edge), and writes one of five
# states onto each witness entry (DTG Credentials Security
# Considerations 6, *Digest integrity* — without that recomputation a
# VWC is not evidence of which edge was witnessed):
#
#   - `bound`      — names an edge held here, issued by the statement's
#                    subject; carries `relationship_id`.
#   - `subjectMismatch` — names an edge held here that someone other than
#                    the statement's subject issued. Never evidence.
#   - `unresolved` — a well-formed digest naming no edge held here. Not
#                    forgery: a witness may attest an edge published on
#                    another community. Not accepted by this default,
#                    because this community cannot see what was
#                    witnessed; an operator who trusts foreign edges can
#                    accept it in a custom policy.
#   - `absent`     — no digest; the VWC witnesses nothing in particular.
#   - `malformed`  — a digest that is not a `sha2-256` multihash.
#
# Before the verdict existed this rule accepted any witness credential
# with a non-empty issuer (#1068).
allow if {
	some i
	cred := input.vp_claims.credentials[i]
	"StatementCredential" in cred.type
	cred.credentialSubject.predicate == "https://registry.trustoverip.org/dtg/vsc/witnessed/1"
	cred.issuer != ""
	cred.witness_binding.state == "bound"
}

# ── Identity check by this community ───────────────────────

# Allow when the applicant presents a `vetted/1` statement **this
# community itself issued** recording that it checked their identity.
#
# This is the community's own check: an administrator meets the person,
# satisfies themselves the DID in front of them is theirs, and the
# community records that check as a statement under the registry
# predicate `vetted/1`, issued under its own DID (`issuerScope`
# `public`) to that DID — `vtc/endorsements/issue/0.1` with `typeUri`
# `https://registry.trustoverip.org/dtg/vsc/vetted/1`. Every identity
# check in the graph then has one shape, whoever made it. The member
# later presents it here, over a single-use challenge, and the
# community's own signature on the statement is the evidence. The host
# checks that signature, the window and the revocation status before this
# rule runs; a statement that fails is not in the input.
#
# Four conditions, and each one is load-bearing:
#
#   1. `issuer == input.community_did` — the DID whose key the host
#      verified the statement against. A vetter's `vetted/1` statement
#      is evidence for admission, weighed against the community's
#      vetting criterion, not a personhood decision; and any issuer
#      anywhere can sign a statement under a public predicate. Only the
#      community's own statement is the community's own check.
#   2. `credentialSubject.id == input.applicant_did` — the statement
#      names the party asserting, not somebody else. The route's
#      holder-match already binds the presenter; this binds the
#      statement, so a member cannot present a check made of another
#      member. The host requires it of every credential as well.
#   3. `object.value.community == input.community_did` — the statement
#      was made *for this community*. `vetted/1` counts for the one
#      community it names, and a community's statement naming another
#      community is not a check this community made for itself.
#   4. the predicate is `vetted/1` — classified by the predicate, never
#      by a type string. A role VAC, a VMC or an `endorses/1` statement
#      is also community-issued and also names the member, and must not
#      double as proof that someone checked their identity.
#
# The statement is evidence, not a status: personhood stays this
# community's decision, recorded on the membership credential
# (`PersonhoodCredential`). Identity credentials from outside providers
# (`personhood.acceptedIdvps`) are not statements under this predicate
# and are not read by this rule.
#
# Note what this rule does **not** establish. DTG Credentials
# §Personhood Credentials requires governance enforcing *both* real
# human personhood *and* exactly one membership per person. This rule
# is evidence for the first only — uniqueness is not something a
# credential presented by its own subject can demonstrate.
#
# The second half is **not** a policy rule and cannot be written as one.
# It lives at the route, gated on the community's own
# `personhood.singleMembership` declaration, and works by claiming a
# pseudonym issued by a provider the community published in
# `personhood.acceptedIdvps`. A rego rule cannot do it: deciding whether
# a pseudonym is already spoken for is a read against stored state, which
# a policy evaluated over one presentation has no access to.
#
# So a community wanting one-membership-per-person turns that flag on
# rather than editing this file — see
# `docs/03-vtc/personhood-and-graph.md`.
allow if {
	some i
	cred := input.vp_claims.credentials[i]
	"StatementCredential" in cred.type
	cred.credentialSubject.predicate == "https://registry.trustoverip.org/dtg/vsc/vetted/1"
	cred.issuer == input.community_did
	cred.credentialSubject.id == input.applicant_did
	cred.credentialSubject.object.value.community == input.community_did
}

# ── Renewal-time re-eval (preserve existing assertion) ─────

# When renewal sees a member whose flag is already `true`,
# preserve it. Operators wanting time-based expiry override
# this rule with their own age check.
allow if {
	input.current_personhood == true
}
