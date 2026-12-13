# Stage 1: Build (statically vendored OpenSSL for distroless compatibility)
FROM rust:1.85-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config perl cmake clang \
    && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --locked --bin nginora --features openssl-vendored \
    && install -d -m 0750 /etc/nginora /etc/nginora/conf.d /tmp/nginora \
    && install -m 0640 /src/packaging/docker/nginora.conf /etc/nginora/nginora.conf \
    && /src/target/release/nginora -V \
    && /src/target/release/nginora -t -c /etc/nginora/nginora.conf

# Stage 2: Minimal Runtime (Distroless Debian nonroot — includes ca-certificates)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/nginora /usr/bin/nginora
COPY --from=builder --chown=65532:65532 /etc/nginora /etc/nginora
COPY --from=builder --chown=65532:65532 /tmp/nginora /tmp/nginora
USER 65532:65532
EXPOSE 8080 8443 9100
ENTRYPOINT ["/usr/bin/nginora"]
CMD ["-c", "/etc/nginora/nginora.conf", "-g", "daemon off; shutdown_on_sigterm graceful; error_log stderr info;"]
