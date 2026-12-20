# syntax=docker/dockerfile:1.12
# Vectispire 2 — the Rust control plane with its Dioxus interface, as one image. Built from the repository's root,
# which this file's ignore list (`Dockerfile.dockerignore`) narrows to the Rust tree, the licence and the notice:
#
#   docker build -f vectispire-rust/Dockerfile -t vectispire:2 .
#   docker run --rm -p 3180:3180 \
#     -e VECTISPIRE_DB_URL=jdbc:mysql://db:3306/vectispire \
#     -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD_FILE=/run/secrets/db-password \
#     -e ENCRYPTION_KEY_FILE=/run/secrets/encryption-key \
#     vectispire:2
#
# **One origin**, as Java's image: the process that serves the API serves the interface (`VECTISPIRE_UI_DIR`), so the
# content security policy's `'self'` is the whole truth and there is no proxy to configure.
#
# **The built-in worker needs a Docker daemon** (`VECTISPIRE_DOCKER_HOST`, or the socket mounted): reaching it is
# root on that host. A deployment that cannot accept it sets `VECTISPIRE_EMBEDDED_WORKER=false` and gives the scans
# to an agent (`Dockerfile.agent`) — `docs/architecture/en/04-runtime-and-deployment.md`.
#
# **Every base image is pinned by digest**, the tag kept for the reader, for the reasons the Java `Dockerfile` gives:
# the digest is the multi-architecture index's, so amd64 and arm64 build the same release. **The toolchain is the
# one `rust-toolchain.toml` names**, and the image's tag must say the same version — the `rust` image's rustup would
# otherwise download the file's toolchain at build time, unpinned by any digest.

ARG RUST_IMAGE=rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7
ARG RUNTIME_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# --- The interface ---------------------------------------------------------------------------------------------------
# On the builder's platform: WebAssembly is the same bytes whatever the image's architecture, so an arm64 image does
# not compile dx under emulation. The tools come at the versions CI uses: dx and wasm-bindgen from
# `security/tools.txt`, wasm-opt and esbuild by the digests `.github/workflows/rust.yml` pins for amd64 (arm64's
# taken from the same releases).
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS ui
ARG BUILDARCH
ARG BINARYEN_VERSION=127
ARG BINARYEN_SHA256_amd64=c8ebe5d00c978601086bcad33b2c80fcfe33d6a8b87b754ba4ea86a9a16cc316
ARG BINARYEN_SHA256_arm64=1589778bcedde5ba5ed6b7107f902c4ec6bc4c94147daa79157d778ca08300a2
ARG ESBUILD_VERSION=0.27.3
ARG ESBUILD_SHA256_amd64=066e20cdb882994160e18524a552b97e03648eb9aa0c7cdf5680a6493be65ab2
ARG ESBUILD_SHA256_arm64=04f0bfb132b8b0800c23b22caa9ad7a7adf41e2434c027fc8571318b9904712f
# `pkg-config` and OpenSSL's headers are dx's to compile (its own HTTP client), in this stage only: nothing of them
# reaches the image that runs, whose binary links no OpenSSL. `brotli` writes the `.br` beside each file of the build
# (scripts/precompress-ui.sh) — in this stage too: the image carries what it wrote, not the tool.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends brotli ca-certificates curl pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$BUILDARCH" in \
      amd64) binaryen=x86_64; esbuild=x64; binaryen_sum="$BINARYEN_SHA256_amd64"; esbuild_sum="$ESBUILD_SHA256_amd64" ;; \
      arm64) binaryen=aarch64; esbuild=arm64; binaryen_sum="$BINARYEN_SHA256_arm64"; esbuild_sum="$ESBUILD_SHA256_arm64" ;; \
      *) echo "no pinned wasm-opt or esbuild for $BUILDARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt/binaryen /opt/browser-tools/bin; \
    curl -sSfL -o /tmp/binaryen.tgz \
      "https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/binaryen-version_${BINARYEN_VERSION}-${binaryen}-linux.tar.gz"; \
    echo "$binaryen_sum  /tmp/binaryen.tgz" | sha256sum -c -; \
    curl -sSfL -o /tmp/esbuild.tgz \
      "https://registry.npmjs.org/@esbuild/linux-${esbuild}/-/linux-${esbuild}-${ESBUILD_VERSION}.tgz"; \
    echo "$esbuild_sum  /tmp/esbuild.tgz" | sha256sum -c -; \
    tar xzf /tmp/binaryen.tgz --strip-components=1 -C /opt/binaryen; \
    tar xzf /tmp/esbuild.tgz --strip-components=2 -C /opt/browser-tools/bin package/bin/esbuild; \
    rm /tmp/binaryen.tgz /tmp/esbuild.tgz
ENV VECTISPIRE_RUST_TOOLS=/opt/rust-tools \
    PATH=/opt/rust-tools/bin:/opt/binaryen/bin:/opt/browser-tools/bin:$PATH \
    NO_DOWNLOADS=1 \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY vectispire-rust/security/tools.txt vectispire-rust/security/install-tools.sh security/
# The tools' layer is rebuilt only when their pins move, never on an edit of the code.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    rustup target add wasm32-unknown-unknown \
    && ./security/install-tools.sh dioxus-cli wasm-bindgen-cli
# A layer of its own, so that adding it left dx's, the longest to build, in the cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    ./security/install-tools.sh cargo-cyclonedx
COPY vectispire-rust/ ./
WORKDIR /src/crates/vectispire-ui
# `--debug-symbols false`: dx's own flag, true by default, which overrides Dioxus.toml — the standard library's DWARF
# would ship to every browser. The page and its files are copied out of the cache mount, which the next stage cannot
# read, then each given its `.br` and `.gz`, which the control plane serves to a browser that accepts them: the
# module is downloaded at about a quarter of its size, and nothing is compressed per request.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=vectispire-ui-target,sharing=locked \
    rm -rf /src/target/dx \
    && dx build --release --features web --locked --debug-symbols false \
    && cp -R /src/target/dx/vectispire-ui/release/web/public /ui \
    && /src/scripts/precompress-ui.sh /ui \
    && ls /ui/index.html /ui/vectispire.css /ui/assets/*.wasm /ui/assets/*.wasm.br /ui/assets/*.wasm.gz > /dev/null

# **Vectispire's own SBOMs, carried by the image** (`GET /api/v1/transparency/sbom/{part}`): an image scan names the
# Debian packages and not the crates a Rust binary is made of, so they are read from Cargo.lock — the command and
# the pinned version the release signs its SBOMs with — for the platform the image runs and for the browser's.
# Written beside each crate's manifest by cargo-cyclonedx, then moved out under the names the server reads.
ARG TARGETARCH
WORKDIR /src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu ;; \
      arm64) triple=aarch64-unknown-linux-gnu ;; \
      *) echo "no SBOM target for the platform $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && mkdir /sbom \
    && cargo cyclonedx --format json --spec-version 1.5 --describe binaries --no-build-deps --target "$triple" \
    && mv crates/vectispire-server/vectispire_bin.cdx.json /sbom/vectispire-control-plane.cdx.json \
    && mv crates/vectispire-verify/vectispire-verify_bin.cdx.json /sbom/vectispire-verifier.cdx.json \
    && find crates -name '*.cdx.json' -delete \
    && cargo cyclonedx --format json --spec-version 1.5 --describe binaries --no-build-deps --target wasm32-unknown-unknown \
    && mv crates/vectispire-ui/vectispire-ui_bin.cdx.json /sbom/vectispire-interface.cdx.json \
    && find crates -name '*.cdx.json' -delete

# --- The control plane -----------------------------------------------------------------------------------------------
# On the image's own platform: a native build, no cross linker to keep in step with the runtime's glibc.
FROM ${RUST_IMAGE} AS build
ENV CARGO_TERM_COLOR=never
WORKDIR /src
COPY vectispire-rust/ ./
# **The commit the binary names** (`GET /api/v1/build`, the footer of every screen): the context has no `.git`, so the
# build is told it — `--build-arg GITHUB_SHA=…`, which CI and the release pass. Left out, the image says it cannot
# tell (`commit: null`) rather than failing or guessing; `crates/vectispire-server/build.rs` reads it.
ARG GITHUB_SHA=
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=vectispire-server-target,sharing=locked \
    cargo build --release --locked -p vectispire-server --bin vectispire -p vectispire-verify --bin vectispire-verify \
    && cp target/release/vectispire /vectispire \
    && cp target/release/vectispire-verify /vectispire-verify

# --- The image that runs ---------------------------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE}

# `git` and `ssh` are what the built-in worker clones with (`vectispire_scanning::clone`: the binary, its arguments as
# a vector, never a shell; `ssh-keygen` checks a pinned host key) — unlike Java's JGit, Rust calls them, so they are
# here and nothing else is: no curl, no wget (the probe is the binary's own). `ca-certificates` for git's HTTPS; the
# process's own TLS carries its roots (webpki-roots).
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git openssh-client \
    && rm -rf /var/lib/apt/lists/*

# **1000:1000**, the user Java's published image runs as: the composition hands its scan directory to that id.
RUN groupadd --gid 1000 vectispire && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin vectispire
# **The audit mirror's directory, owned by that user.** The composition mounts a named volume there, and an empty
# volume takes the owner of the directory it lands on: missing from the image, it arrived root's, and every entry
# was written to the table and refused by the mirror ("Permission denied"), seen through the composition on
# 12/12/2026 — the deletion the mirror exists to reveal would have gone unseen.
RUN install -d -o 1000 -g 1000 -m 0750 /var/lib/vectispire/audit

WORKDIR /app
COPY --from=build /vectispire /usr/local/bin/vectispire
# The offline verifier an auditor is handed (`vectispire-verify`, no database driver linked): carried here so the
# release takes its bytes out of the image it signed, as it takes the control plane's.
COPY --from=build /vectispire-verify /usr/local/bin/vectispire-verify
COPY --from=ui /ui /app/ui
COPY --from=ui /sbom /app/sbom
# The image is a redistribution: Apache-2.0 clause 4 asks for the licence and the notice in every copy.
COPY LICENSE NOTICE ./

USER 1000:1000
ENV VECTISPIRE_UI_DIR=/app/ui \
    VECTISPIRE_SBOM_DIR=/app/sbom \
    VECTISPIRE_PORT=3180
EXPOSE 3180

# The probe is the binary asking its own `/actuator/health`, which is down while the database does not answer and
# while a background job is failing — not merely the port open.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD ["vectispire", "probe"]

ENTRYPOINT ["vectispire"]
