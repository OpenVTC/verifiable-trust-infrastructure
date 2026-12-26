"""NSM emulator (test only): answers the shim's NSM ioctl with a signed attestation document.

Wire: u32be length + CBOR request, reply the same way. PCR0 is $PCR0, every other PCR zero; the chain (P-384 root -> leaf) is minted at start; the root PEM goes to $PKI_DIR/root.pem.
"""
import datetime
import hashlib
import os
import socketserver
import struct
import time

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

PKI_DIR = os.environ.get("PKI_DIR", "/pki")
PORT = int(os.environ.get("NSM_PORT", "9100"))


def cert(subject, issuer, key, signer, ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name(subject)).issuer_name(name(issuer))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(signer, hashes.SHA384())
    )


def mint_chain():
    root_key, leaf_key = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    root = cert("nitro-docker-e2e root", "nitro-docker-e2e root", root_key, root_key, True)
    leaf = cert("i-nitro-docker-e2e-enc", "nitro-docker-e2e root", leaf_key, root_key, False)
    os.makedirs(PKI_DIR, exist_ok=True)
    pem = root.public_bytes(serialization.Encoding.PEM)
    with open(os.path.join(PKI_DIR, "root.pem.tmp"), "wb") as f:
        f.write(pem)
    os.replace(os.path.join(PKI_DIR, "root.pem.tmp"), os.path.join(PKI_DIR, "root.pem"))
    der = root.public_bytes(serialization.Encoding.DER)
    print(f"root sha256 fingerprint: {hashlib.sha256(der).hexdigest()}", flush=True)
    return root, leaf, leaf_key


def load_pcrs():
    pcrs = {i: bytes(48) for i in range(16)}
    pcrs[0] = bytes.fromhex(os.environ["PCR0"])
    return pcrs


def es384_sign(key, data):
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA384())))
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def attestation(req, root, leaf, leaf_key, pcrs):
    payload = cbor2.dumps({
        "module_id": "i-nitro-docker-e2e-enc",
        "digest": "SHA384",
        "timestamp": int(time.time() * 1000),
        "pcrs": pcrs,
        "certificate": leaf.public_bytes(serialization.Encoding.DER),
        "cabundle": [root.public_bytes(serialization.Encoding.DER)],
        "public_key": req.get("public_key"),
        "user_data": req.get("user_data"),
        "nonce": req.get("nonce"),
    })
    protected = cbor2.dumps({1: -35})  # alg: ES384
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    return cbor2.dumps([protected, {}, payload, es384_sign(leaf_key, tbs)])  # untagged, as NSM


def main():
    root, leaf, leaf_key = mint_chain()
    pcrs = load_pcrs()
    print(f"PCR0 {pcrs[0].hex()}", flush=True)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            header = self.rfile.read(4)
            if len(header) < 4:  # a healthcheck connect, no request
                return
            (n,) = struct.unpack(">I", header)
            if n > 16384:  # NSM requests are small; refuse rather than buffer
                return
            req = cbor2.loads(self.rfile.read(n))
            if "Attestation" in req:
                body = {"Attestation": {"document": attestation(req["Attestation"], root, leaf, leaf_key, pcrs)}}
            else:
                body = {"Error": "InvalidOperation"}
            print(f"request {list(req)} -> {list(body)}", flush=True)
            out = cbor2.dumps(body)
            self.wfile.write(struct.pack(">I", len(out)) + out)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", PORT), Handler) as srv:
        print(f"NSM emulator on :{PORT}", flush=True)
        srv.serve_forever()


if __name__ == "__main__":
    main()
