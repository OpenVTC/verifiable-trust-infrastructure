# The enclave image as built (Dockerfile.nitro), plus the shim and the rendered test config.
ARG ENCLAVE_IMAGE

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS shim
RUN apk add --no-cache gcc musl-dev linux-headers
COPY shim/nitroshim.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /libnitroshim.so /src/nitroshim.c

FROM ${ENCLAVE_IMAGE}
COPY --from=shim /libnitroshim.so /usr/lib/libnitroshim.so
COPY --from=out config.toml /etc/vta/config.toml
# One musl shim serves socat and vta-enclave (glibc under gcompat) alike.
ENV LD_PRELOAD="/usr/lib/libnitroshim.so /usr/lib/libresolv_compat.so"
