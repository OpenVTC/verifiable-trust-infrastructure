# NSM emulator, KMS fake, anchor-table init and TLS front: one image, one script each.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
COPY requirements.txt /tmp/
# requirements.txt: `uv pip compile --generate-hashes --python-version 3.13 --python-platform linux`
# over `cbor2` and `cryptography`.
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
COPY *.py /app/
WORKDIR /app
