# enclave-proxy from this commit (its vsock protocol must match the enclave's), with the glibc shim.
# Build context: deploy/nitro.
FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /src
COPY enclave-proxy/Cargo.toml enclave-proxy/Cargo.lock ./
COPY enclave-proxy/src src/
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=e2e-cargo-registry \
    --mount=type=cache,target=/src/target,id=e2e-proxy-target \
    cargo build --locked --release && cp target/release/enclave-proxy /enclave-proxy
COPY docker-e2e/shim/nitroshim.c /tmp/
RUN gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /libnitroshim.so /tmp/nitroshim.c -ldl

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /enclave-proxy /usr/local/bin/enclave-proxy
COPY --from=build /libnitroshim.so /usr/local/lib/libnitroshim.so
COPY --from=out config.toml /etc/vta/config.toml
ENV LD_PRELOAD=/usr/local/lib/libnitroshim.so
ENTRYPOINT ["enclave-proxy"]
