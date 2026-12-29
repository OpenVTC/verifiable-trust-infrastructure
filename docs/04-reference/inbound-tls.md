# Inbound TLS: post-quantum key exchange at the proxy

None of the services in this workspace terminates TLS itself. The VTA, the VTC, the room host, the witness and the voting service all listen on plain HTTP, and something in front of them terminates TLS: a reverse proxy, a load balancer, or the parent proxy of a TEE appliance. That terminator decides whether a recording of today's traffic can be decrypted later by a quantum computer, the "harvest now, decrypt later" exposure. The service behind it has no say.

Configure the terminator as follows. The reasoning is in the design note on post-quantum protection, §5.5 ([post-quantum-vta.md](../05-design-notes/post-quantum-vta.md)).

## What to configure

1. **TLS 1.3.** It is the only version with the hybrid group, and it is what stops an active attacker forcing a classical group on a client that offers the hybrid one. Keep TLS 1.2 only while you still have clients that cannot do 1.3, and leave it off where every client is yours.
2. **`X25519MLKEM768` first, then `X25519`.** The hybrid group (RFC 10024) protects the session key against a future quantum computer as long as either half holds. Keep `X25519` after it for clients that have not moved yet.
3. **The same on every hop you control.** A hybrid edge in front of a classical hop exposes the inner hop instead. Examples: `ALB → nginx → VTA` with a classical `ALB → nginx` leg, or a CDN fetching from your origin over classical TLS. A hop on loopback, or inside one host's private network, carries no TLS and is out of scope.

Outbound connections need nothing from you. The VTA's own HTTPS clients, and the AWS SDK it uses, already offer `X25519MLKEM768` first (§5.5 of the design note).

## Examples

These are starting points; check each against your version's own documentation.

**nginx** with OpenSSL 3.5 or later, which provides the group natively:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519;
```

**HAProxy** built against OpenSSL 3.5 or later, or against AWS-LC:

```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768:X25519
```

**Caddy** (Go 1.24 or later) offers `X25519MLKEM768` by default. If you list `curves` yourself, put `x25519mlkem768` first; a list that leaves it out turns it off.

**AWS Application or Network Load Balancer:** choose a security policy whose name contains `PQ`. These policies offer hybrid ML-KEM groups, `X25519MLKEM768` among them:
- `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` accepts TLS 1.3 only.
- `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` also accepts TLS 1.2 clients. AWS recommends it during the transition.

The balancer's connection to its targets is a separate leg (item 3 above).

## Checking it

With OpenSSL 3.5 or later on the client:

```sh
openssl s_client -connect vta.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep -i "group"
```

If the terminator serves the hybrid group, the output names `X25519MLKEM768` as the negotiated group. A handshake failure, or a classical group, means it does not. Repeat the check on each hop you control.

## TEE appliances

On a Nitro appliance, the parent instance's proxy terminates inbound TLS ([security model](../01-concepts/security-model.md)), so the settings above apply to that proxy. The enclave's own TLS channel to KMS is a separate matter; the design note sets it aside (D10).
