FROM rust:1.99-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked cargo-audit --version 0.22.0
RUN git clone --depth 1 https://github.com/rustsec/advisory-db.git /opt/advisory-db && rm -rf /opt/advisory-db/.git

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/cargo/bin/cargo-audit /usr/local/bin/cargo-audit
COPY --from=builder /opt/advisory-db /opt/advisory-db
COPY run.py /usr/local/bin/vectispire-rustsec
RUN chmod 0755 /usr/local/bin/vectispire-rustsec && chmod -R a+rX /opt/advisory-db
USER 1000:1000
ENTRYPOINT ["python3", "/usr/local/bin/vectispire-rustsec"]
