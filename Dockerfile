# Stage 1: Build (statically vendored OpenSSL for distroless compatibility)
FROM rust:1.85-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin nginora --features openssl-vendored

# Stage 2: Minimal Runtime (Distroless Debian nonroot — includes ca-certificates)
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/nginora /usr/bin/nginora
USER 65532:65532
EXPOSE 8080 8443 9100
ENTRYPOINT ["/usr/bin/nginora"]
CMD ["-c", "/etc/nginora/nginora.conf", "-g", "daemon off; shutdown_on_sigterm graceful; error_log stderr info;"]
