# vta-key-roles

Key roles for the VTA's durable identities: the method-neutral, pure part of the
`vta/dids/*` Trust Task family (VTI specification, *Key roles*;
`vta/dids/_shared/0.1` conventions).

So far it holds the **method profiles** and the eligibility gate in front of
every key-role identity (VTI-KEY-170 – 173):

- `did:webvh` and `did:scid:vh` are eligible.
- `did:webs` is refused until this VTA creates key-role identities under it.
- `did:key`, `did:jwk`, `did:peer` and `did:web` are refused, each naming the criteria it fails.
- A method with no profile is refused as well.

`methodParameters` is validated against the profile's own schema, vendored
verbatim from the specification under `method-profiles/`.

It also holds the **role model and the document** (VTI-KEY-070 – 075, 090 – 096,
150, 197, 198):

- `registry`: each role's one relationship, the algorithms that suit it, its
  origin at each level and its custody (CONVENTIONS §2.1, §2.2).
- `render`: role keys into `verificationMethod`, the relationships, top-level
  `keyRoles` and `keyAssurance`, with both terms defined in `@context`, CID
  `revoked` for a key revoked for compromise, and fragments derived from the key.
  Ed25519, P-256, ML-DSA-44 and ML-DSA-65 render as `Multikey`; `messaging` is
  X25519 only.
- `check_key_role_identity`: whether a document is a key-role identity, refusing
  every other with `vta/dids:notKeyRoleIdentity` and never guessing a role;
  `is_single_key_identity` is the line the level-1 webvh tasks stay behind.

Role keys, preview plans and the recovery commitment follow, step by step, as
`docs/05-design-notes/key-roles-implementation.md` sets out.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
