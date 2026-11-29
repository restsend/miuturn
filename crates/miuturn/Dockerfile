# Build stage
FROM rust:1.91-bookworm AS builder

WORKDIR /app

# Install dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Build context must be the repository root (workspace layout):
# - Cargo.toml is the workspace manifest; every member manifest under crates/
#   is required for cargo to resolve the workspace.
# - default-members keeps this build limited to the server crate, so the probe
#   is resolved but never compiled (no libpcap needed here).
# - .git is copied so build.rs can stamp the commit hash (git rev-parse walks
#   up from crates/miuturn to find it).
COPY Cargo.toml ./
COPY crates ./crates
COPY .git ./.git

# Build release binary
RUN cargo build --release -p miuturn

# Runtime stage
FROM debian:bookworm-slim

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from builder
COPY --from=builder /app/target/release/miuturn /usr/local/bin/miuturn

# Copy static files
COPY --from=builder /app/crates/miuturn/static ./static
COPY --from=builder /app/crates/miuturn/miuturn.toml.example ./miuturn.toml

ENV CONFIG=/app/miuturn.toml
# Log timestamps follow this timezone (RFC 3339 local offset, e.g. +08:00).
# tzdata is priority:required in Debian so /usr/share/zoneinfo is present.
ENV TZ=Asia/Shanghai

ENTRYPOINT ["miuturn"]
