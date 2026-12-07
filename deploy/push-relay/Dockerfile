# syntax=docker/dockerfile:1
#
# Container image for faro-push-relay, the Faro project's push relay
# (relay/README.md). Instance operators don't need it.
#
# Build from the repository root (the whole Cargo workspace is the build
# context; Dockerfile.dockerignore next to this file keeps target/ and .git
# out of it):
#
#     docker build -f deploy/push-relay/Dockerfile -t faro-push-relay:local .
#
# or let deploy/push-relay/docker-compose.yml build it.
#
# Runtime layout:
#   /usr/local/bin/faro-push-relay   the binary (ENTRYPOINT; default command `serve`)
#   /run/secrets/                    the handle key, the APNs .p8 and the FCM
#                                    service account: mount them here, read-only
#   port 8080                        plain HTTP; put a TLS proxy in front
#
# The relay keeps nothing on disk, so there is no volume.
#
# Not done: the image has no third-party licence notices yet.
# release/notices/third-party.sh makes them for faro-server only; it needs a
# `relay` component before this image is published anywhere.

# Base images pinned by digest, the same as deploy/Dockerfile's. Move them
# together.
FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS builder

WORKDIR /src
COPY . .

# Only a C compiler is needed beyond Rust (for ring); the slim Rust image
# ships gcc. TLS is rustls with ring; no OpenSSL.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo build --release --locked -p faro-push-relay --bin faro-push-relay \
 && install -m 0755 target/release/faro-push-relay /usr/local/bin/faro-push-relay \
 && /usr/local/bin/faro-push-relay version

# Runtime: Debian 13 slim, matching the builder's glibc.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# The relay checks Apple's and Google's certificates against the OS trust
# store (reqwest with rustls-native-certs), so the image needs it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 faro \
 && useradd --system --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin faro

COPY --from=builder /usr/local/bin/faro-push-relay /usr/local/bin/faro-push-relay

ENV FARO_RELAY_LISTEN=0.0.0.0:8080

USER 10001:10001
EXPOSE 8080

# GET /healthz over plain HTTP with bash's /dev/tcp, so no curl is needed.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${FARO_RELAY_LISTEN##*:} && printf 'GET /healthz HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && IFS= read -r -t 5 line <&3 && [[ $line == 'HTTP/1.1 200'* ]]"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/faro-push-relay"]
CMD ["serve"]
