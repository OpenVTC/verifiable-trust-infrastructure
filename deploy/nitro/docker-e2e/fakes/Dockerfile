# NSM emulator, KMS fake, anchor-table init and TLS front: one image, one script each.
FROM python:3.13-alpine@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
COPY requirements.txt /tmp/
# requirements.txt: `uv pip compile --generate-hashes --python-version 3.13 --python-platform linux`
# over `cbor2` and `cryptography`.
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
COPY *.py /app/
WORKDIR /app
