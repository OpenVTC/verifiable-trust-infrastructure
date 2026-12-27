"""KMS fake (test only): GenerateDataKey and Decrypt with a mandatory Nitro `Recipient`.

The attestation document must verify under $PKI_DIR/root.pem (the NSM emulator's root);
PCR0 must match $EXPECTED_PCR0, else $PCR0 (the image's own). The data key goes back only as CiphertextForRecipient
(CMS EnvelopedData: RSA-OAEP-SHA256 key transport, AES-256-CBC content), never as Plaintext.
CiphertextBlob is the data key sealed under a master key kept in $STATE_DIR.
"""
import base64
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as apadding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PKI_DIR = os.environ.get("PKI_DIR", "/pki")
STATE_DIR = os.environ.get("STATE_DIR", "/state")
PORT = int(os.environ.get("KMS_PORT", "4000"))
# Policy: $EXPECTED_PCR0, else the image's own PCR0 (as a key policy pinned to the image would).
EXPECTED_PCR0 = (os.environ.get("EXPECTED_PCR0") or os.environ["PCR0"]).strip().lower()


class KmsError(Exception):
    def __init__(self, kind, msg):
        super().__init__(msg)
        self.kind = kind


def master_key():
    path = os.path.join(STATE_DIR, "master.key")
    if not os.path.exists(path):
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(path, "wb") as f:
            f.write(AESGCM.generate_key(256))
    return open(path, "rb").read()


def seal(plaintext, key_id):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(master_key()).encrypt(nonce, plaintext, key_id.encode())


def unseal(blob, key_id):
    try:
        return AESGCM(master_key()).decrypt(blob[:12], blob[12:], key_id.encode())
    except Exception:
        raise KmsError("InvalidCiphertextException", "ciphertext does not unseal under this key")


def verify_attestation(doc):
    """Returns the RSA public key bound in a verified attestation document."""
    try:
        protected, _, payload, sig = cbor2.loads(doc)
        att = cbor2.loads(payload)
        root = x509.load_pem_x509_certificate(open(os.path.join(PKI_DIR, "root.pem"), "rb").read())
        leaf = x509.load_der_x509_certificate(att["certificate"])
        leaf.verify_directly_issued_by(root)
        tbs = cbor2.dumps(["Signature1", protected, b"", payload])
        r, s = int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big")
        leaf.public_key().verify(encode_dss_signature(r, s), tbs, ec.ECDSA(hashes.SHA384()))
    except Exception as e:
        raise KmsError("AccessDeniedException", f"attestation document does not verify: {e!r}")
    pcr0 = att["pcrs"][0].hex()
    if pcr0 != EXPECTED_PCR0:
        raise KmsError("AccessDeniedException", f"PCR0 {pcr0} is not the expected image")
    if not att.get("public_key"):
        raise KmsError("ValidationException", "attestation document carries no public_key")
    return serialization.load_der_public_key(att["public_key"]), pcr0


# Minimal DER, enough for one CMS EnvelopedData.
def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(nb)]) + nb
    return bytes([tag]) + length + body


def oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        while p > 0x7F:
            p >>= 7
            enc.insert(0, 0x80 | (p & 0x7F))
        out += bytes(enc)
    return tlv(0x06, out)


seq = lambda *xs: tlv(0x30, b"".join(xs))


def cms_envelope(plaintext, rsa_pub):
    cek, iv = secrets.token_bytes(32), secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(cek), modes.CBC(iv)).encryptor()
    content = enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()
    wrapped = rsa_pub.encrypt(cek, apadding.OAEP(mgf=apadding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=None))
    sha256 = seq(oid("2.16.840.1.101.3.4.2.1"))
    oaep = seq(oid("1.2.840.113549.1.1.7"),
               seq(tlv(0xA0, sha256), tlv(0xA1, seq(oid("1.2.840.113549.1.1.8"), sha256))))
    ktri = seq(tlv(0x02, b"\x02"), tlv(0x80, secrets.token_bytes(20)), oaep, tlv(0x04, wrapped))
    eci = seq(oid("1.2.840.113549.1.7.1"),
              seq(oid("2.16.840.1.101.3.4.1.42"), tlv(0x04, iv)),
              tlv(0x80, content))
    enveloped = seq(tlv(0x02, b"\x02"), tlv(0x31, ktri), eci)
    return seq(oid("1.2.840.113549.1.7.3"), tlv(0xA0, enveloped))


def recipient_key(req):
    rcp = req.get("Recipient")
    if not rcp or "AttestationDocument" not in rcp:
        raise KmsError("ValidationException", "this fake requires a Nitro Recipient")
    if rcp.get("KeyEncryptionAlgorithm", "RSAES_OAEP_SHA_256") != "RSAES_OAEP_SHA_256":
        raise KmsError("ValidationException", "only RSAES_OAEP_SHA_256 is supported")
    return verify_attestation(base64.b64decode(rcp["AttestationDocument"]))


def generate_data_key(req):
    key_id = req["KeyId"]
    if req.get("KeySpec") != "AES_256":
        raise KmsError("ValidationException", "only AES_256 is supported")
    pub, pcr0 = recipient_key(req)
    data_key = secrets.token_bytes(32)
    print(f"GenerateDataKey key={key_id} pcr0={pcr0[:16]}…", flush=True)
    return {"KeyId": key_id,
            "CiphertextBlob": base64.b64encode(seal(data_key, key_id)).decode(),
            "CiphertextForRecipient": base64.b64encode(cms_envelope(data_key, pub)).decode()}


def decrypt(req):
    key_id = req["KeyId"]
    pub, pcr0 = recipient_key(req)
    plaintext = unseal(base64.b64decode(req["CiphertextBlob"]), key_id)
    print(f"Decrypt key={key_id} pcr0={pcr0[:16]}…", flush=True)
    return {"KeyId": key_id, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
            "CiphertextForRecipient": base64.b64encode(cms_envelope(plaintext, pub)).decode()}


OPS = {"TrentService.GenerateDataKey": generate_data_key, "TrentService.Decrypt": decrypt}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        target = self.headers.get("X-Amz-Target", "")
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            if target not in OPS:
                raise KmsError("UnsupportedOperationException", f"{target} is not implemented")
            status, out = 200, OPS[target](json.loads(body))
        except KmsError as e:
            print(f"{target}: {e.kind}: {e}", flush=True)
            status, out = 400, {"__type": e.kind, "message": str(e)}
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    master_key()
    print(f"KMS fake on :{PORT} (expected PCR0: {EXPECTED_PCR0})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
