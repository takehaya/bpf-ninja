FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8

ARG MDBOOK_VERSION=0.4.43
ARG MDBOOK_SHA256=d20c2f20eb1c117dc5ebeec120e2d2f6455c90fe8b4f21b7466625d8b67b9e60

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates curl git python3 \
    && curl -fsSL "https://github.com/rust-lang/mdBook/releases/download/v${MDBOOK_VERSION}/mdbook-v${MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
       -o /tmp/mdbook.tar.gz \
    && echo "${MDBOOK_SHA256}  /tmp/mdbook.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/mdbook.tar.gz -C /usr/local/bin mdbook \
    && chmod +x /usr/local/bin/mdbook \
    && rm -rf /tmp/mdbook.tar.gz /var/lib/apt/lists/*

WORKDIR /work
