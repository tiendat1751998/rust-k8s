FROM --platform=$BUILDPLATFORM node:24-alpine AS ui-builder
WORKDIR /app/frontend-vue

COPY frontend-vue/package.json frontend-vue/package-lock.json ./
RUN npm ci

COPY frontend-vue/ ./
RUN npm run build

FROM rust:1.100-bookworm AS rust-builder
ARG RDS_BUNDLE_SHA256=90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b
WORKDIR /app

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/ssl/rds \
    && curl -fsSL --proto '=https' --tlsv1.2 \
       -o /etc/ssl/rds/global-bundle.pem \
       https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
    && test -s /etc/ssl/rds/global-bundle.pem \
    && grep -q "BEGIN CERTIFICATE" /etc/ssl/rds/global-bundle.pem \
    && echo "${RDS_BUNDLE_SHA256}  /etc/ssl/rds/global-bundle.pem" | sha256sum -c - \
    && chmod 0644 /etc/ssl/rds/global-bundle.pem

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=ui-builder /app/frontend-vue/dist ./frontend-vue/dist

RUN cargo build --locked --release --bin control-plane \
    && chmod 0755 /app/target/release/control-plane

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=rust-builder /app/target/release/control-plane /usr/local/bin/control-plane
COPY --from=rust-builder /etc/ssl/rds/global-bundle.pem /etc/ssl/rds/global-bundle.pem

USER 65532:65532
EXPOSE 8080 8081 8443

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/control-plane", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/control-plane"]
