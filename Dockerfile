FROM rust:1.96.0-slim-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release

FROM debian:bookworm-slim AS runtime
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && if ! id -u proxy >/dev/null 2>&1; then useradd --system --no-create-home --uid 10001 proxy; fi

COPY --from=builder /app/target/release/polaris-auth-proxy /usr/local/bin/polaris-auth-proxy

ENV LISTEN_ADDR=0.0.0.0:8080
EXPOSE 8080

USER 10001
ENTRYPOINT ["/usr/local/bin/polaris-auth-proxy"]
