FROM node:24-alpine AS ui-builder
WORKDIR /app/frontend-vue

COPY frontend-vue/package.json frontend-vue/package-lock.json ./
RUN npm ci

COPY frontend-vue/ ./
RUN npm run build

FROM rust:1.100-bookworm AS rust-builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=ui-builder /app/frontend-vue/dist ./frontend-vue/dist

RUN cargo build --locked --release --bin control-plane

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system k8sagents \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin k8sagents

COPY --from=rust-builder /app/target/release/control-plane /usr/local/bin/control-plane

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "--output", "/dev/null", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/control-plane"]
