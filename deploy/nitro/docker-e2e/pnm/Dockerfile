# TEST ONLY: pnm from this commit, patched (nitro-test-root.patch) to trust the NSM
# emulator's root instead of the AWS Nitro root. Never publish this image.
# Build context: the repository root.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
RUN apt-get update && apt-get install -y --no-install-recommends libdbus-1-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN git apply deploy/nitro/docker-e2e/pnm/nitro-test-root.patch
# A test client: compile time over run time, so no optimisation, no LTO, parallel codegen.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=e2e-cargo-registry \
    --mount=type=cache,target=/src/target,id=e2e-pnm-target \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=0 CARGO_PROFILE_RELEASE_LTO=off \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 \
    cargo build --locked --release --package pnm-cli --features config-session \
    && cp target/release/pnm /pnm-bin

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# pnm keeps the claim key only in the OS keyring: a session bus plus gnome-keyring.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates dbus gnome-keyring libdbus-1-3 openssl \
    && rm -rf /var/lib/apt/lists/* \
    && cp /etc/ssl/certs/ca-certificates.crt /etc/ssl/system-ca.crt
COPY --from=build /pnm-bin /usr/local/bin/pnm-bin
COPY --chmod=755 deploy/nitro/docker-e2e/pnm/pnm deploy/nitro/docker-e2e/pnm/entrypoint.sh /usr/local/bin/
ENV DBUS_SESSION_BUS_ADDRESS=unix:path=/run/bus SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ENTRYPOINT ["entrypoint.sh"]
