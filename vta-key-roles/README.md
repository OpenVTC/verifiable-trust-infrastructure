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

The role registry, the document renderer, role keys, preview plans and the
recovery commitment follow, step by step, as
`docs/05-design-notes/key-roles-implementation.md` sets out.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
