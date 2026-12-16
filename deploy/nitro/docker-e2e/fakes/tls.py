"""TLS front for the VTA's did:webvh host (prod: the load balancer before the parent).

Mints a CA and a leaf for $TLS_HOST at start, writes the CA to $PKI_DIR/tls-ca.pem, and
forwards each connection to $UPSTREAM in the clear.
"""
import asyncio, datetime, os, ssl, tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOST = os.environ.get("TLS_HOST", "vta.nitro-docker-e2e.test")
UPSTREAM_HOST, UPSTREAM_PORT = os.environ.get("UPSTREAM", "parent:8443").split(":")
PKI_DIR = os.environ.get("PKI_DIR", "/pki")


def cert(subject, issuer, key, signer, ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(name(subject)).issuer_name(name(issuer))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(subject)]), critical=False)
    return b.sign(signer, hashes.SHA256())


def context():
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = cert("nitro-docker-e2e tls ca", "nitro-docker-e2e tls ca", ca_key, ca_key, True)
    leaf = cert(HOST, "nitro-docker-e2e tls ca", key, ca_key, False)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    os.makedirs(PKI_DIR, exist_ok=True)
    with open(os.path.join(PKI_DIR, "tls-ca.pem.tmp"), "wb") as f:
        f.write(pem(ca))
    os.replace(os.path.join(PKI_DIR, "tls-ca.pem.tmp"), os.path.join(PKI_DIR, "tls-ca.pem"))
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    with tempfile.NamedTemporaryFile() as c, tempfile.NamedTemporaryFile() as k:
        c.write(pem(leaf)); c.flush()
        k.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())); k.flush()
        ctx.load_cert_chain(c.name, k.name)
    return ctx


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def handle(client_r, client_w):
    try:
        up_r, up_w = await asyncio.open_connection(UPSTREAM_HOST, int(UPSTREAM_PORT))
    except OSError as e:
        print(f"upstream {UPSTREAM_HOST}:{UPSTREAM_PORT}: {e}", flush=True)
        client_w.close()
        return
    await asyncio.gather(pipe(client_r, up_w), pipe(up_r, client_w))


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", 443, ssl=context())
    print(f"TLS front for {HOST} on :443 -> {UPSTREAM_HOST}:{UPSTREAM_PORT}", flush=True)
    await server.serve_forever()


asyncio.run(main())
