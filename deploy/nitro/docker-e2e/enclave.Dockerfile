# The enclave image as built (Dockerfile.nitro), plus the shim and the rendered test config.
ARG ENCLAVE_IMAGE

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS shim
RUN apk add --no-cache gcc musl-dev linux-headers
COPY shim/nitroshim.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /libnitroshim.so /src/nitroshim.c

FROM ${ENCLAVE_IMAGE}
COPY --from=shim /libnitroshim.so /usr/lib/libnitroshim.so
COPY --from=out config.toml /etc/vta/config.toml
# One musl shim serves socat and vta-enclave (glibc under gcompat) alike.
ENV LD_PRELOAD="/usr/lib/libnitroshim.so /usr/lib/libresolv_compat.so"
