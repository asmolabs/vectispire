# Vectispire as one image: the Spring Boot control plane with the Angular interface inside it.
#
#   docker build -t vectispire .
#   docker run --rm -p 3180:3180 \
#     -e VECTISPIRE_DB_URL=jdbc:postgresql://db:5432/vectispire \
#     -e VECTISPIRE_DB_USER=vectispire -e VECTISPIRE_DB_PASSWORD=... \
#     -e ENCRYPTION_KEY=... \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     vectispire
#
# **One origin, and that is the reason for the shape.** The interface is served by the same
# process that serves the API, so there is no proxy to configure, no CORS, and no pair of
# artifacts that have to agree on a port. It also makes `connect-src 'self'` a true statement
# rather than an aspiration.
#
# See `docs/architecture/en/04-runtime-and-deployment.md` for the filtering-proxy configuration
# (`DOCKER_HOST`, one variable, no code change) and — more importantly — for why that proxy
# shrinks the blast radius without closing the escape.
#
# **The Docker socket is mounted, and that is the trade-off to know.** The built-in worker runs
# the scanners as sibling containers; reaching that socket is equivalent to root on the host.
# A deployment that cannot accept it should set `VECTISPIRE_EMBEDDED_WORKER=false` and give the
# work to a remote agent instead — which is the whole reason agents exist (decision 0003).

# **Every base image is pinned by digest, the tag kept for the reader and for Dependabot.** A tag is
# whatever its publisher pushed last: the same file built twice could run different bytes, and a
# compromised push would reach the next build unseen. The digest is the multi-architecture index's
# (`docker buildx imagetools inspect <image:tag>`), so amd64 and arm64 build the same release, and
# Dependabot's `docker` ecosystem moves tag and digest together in a pull request somebody reviews.

# --- The interface -----------------------------------------------------------------------
# Its own stage so the JDK image never needs Node. The alternative — one image with both —
# installs a toolchain into the build layer of something that has no other use for it.
FROM node:24-alpine@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85 AS ui

WORKDIR /src
# Manifests first: the install layer is rebuilt only when dependencies change, not on every
# edit to a component.
COPY package.json package-lock.json ./
COPY vectispire-angular/package.json vectispire-angular/
RUN npm ci --ignore-scripts

COPY vectispire-angular/ vectispire-angular/
RUN npm run build --workspace @vectispire/frontend

# --- The jar -----------------------------------------------------------------------------
FROM eclipse-temurin:25-jdk-alpine@sha256:22edbb1021420ae6e248519d1af07577742314d67d4c60fcbb2e285b7e47fa78 AS build

WORKDIR /src
# The wrapper and the build definition before the sources, for the same layering reason: the
# dependency resolution is what takes time, and it does not depend on the code.
COPY vectispire-java/gradle/ gradle/
# `gradle.properties` too, though it carries the version and moves this layer with each release: its
# retry settings are what carry this warm-up through Maven Central's 429s, and the warm-up was the
# step that failed without them.
COPY vectispire-java/gradlew vectispire-java/settings.gradle.kts vectispire-java/build.gradle.kts vectispire-java/gradle.properties ./
COPY vectispire-java/buildSrc/ buildSrc/
# The empty module directories exist only so that this warm-up can run: Gradle refuses to configure
# a project whose directory is missing. The list is read from `settings.gradle.kts` rather than
# written here, because it was written here — three names — and the fourth module,
# `vectispire-report-demo`, broke this image while every push pipeline stayed green: only the
# nightly builds this file. A read that finds nothing fails the build rather than warming up nothing.
RUN modules="$(grep -o '"vectispire-[a-z-]*"' settings.gradle.kts | tr -d '"')" \
    && test -n "$modules" && mkdir -p $modules && ./gradlew --no-daemon help

COPY vectispire-java/ ./
COPY --from=ui /src/vectispire-angular/dist/vectispire /ui

# `-PuiDist` rather than `-Pui`: the interface is already built, and asking Gradle to build it
# again here is what would drag Node into this stage.
RUN ./gradlew --no-daemon :vectispire-core:bootJar -PuiDist=/ui/browser -x test

# --- The image that runs -----------------------------------------------------------------
FROM eclipse-temurin:25-jre-alpine@sha256:69c2a26e9894016e274c880fa542956d005b3755f84db765145185e87405bd89

# `git` is what clones the repositories the built-in worker scans. The Docker *client* is not
# needed: the worker talks to the daemon over the mounted socket, from Java.
# **No `git`, no `openssh-client`, and that was measured.** Cloning goes through JGit
# (`org.eclipse.jgit`) and its own SSH transport; there is no `ProcessBuilder` anywhere in
# the production sources, so neither binary was ever called. Two unused executables in a
# container that reads code nobody controls are two more things to reach for — the built-in worker
# needs neither.
RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY --from=build /src/vectispire-core/build/libs/*.jar app.jar

# The image is a redistribution, so the licence and the notice travel with it: Apache-2.0
# clause 4 asks for both in every copy, and an image that carries the code without them is
# the non-compliance Vectispire exists to report on other people's containers.
COPY LICENSE NOTICE ./

# An unprivileged user. It still has to belong to the group that owns the Docker socket on the
# host, which the deployment grants with `--group-add`.
# **1000:1000, the published image's user.** Jib builds that one with a numeric user, and the
# composition hands its scan directory to 1000:1000 (`work-dir`); a system account picked by
# `adduser -S` got whatever id was free, and an image built from this file could then create no
# workspace in the directory the composition prepared for it.
RUN addgroup -S -g 1000 vectispire && adduser -S -u 1000 -G vectispire vectispire

# **Where the audit mirror lands, created here so the volume inherits its owner.**
# The mirror is off by default in `application.yaml` — writing to a path by default fails on a
# read-only filesystem, and an integrity control that warns on every start is one people learn to
# ignore. A container deployment is the case where a writable volume does exist, so `compose`
# switches it on by pointing `VECTISPIRE_AUDIT_MIRROR` here.
#
# The directory must exist *and* be owned by the unprivileged user before the volume is mounted:
# Docker initialises an empty named volume from what it finds at the mount point, ownership
# included. Without this the volume arrives root-owned, every append fails with a permission
# error, and the mirror is present in configuration and absent in fact — the one outcome worse
# than having no mirror.
RUN mkdir -p /var/lib/vectispire/audit && chown vectispire:vectispire /var/lib/vectispire/audit

USER vectispire

EXPOSE 3180

# No HEALTHCHECK on the API port alone: the process answers before it can serve anything
# useful if the database is unreachable. Actuator's health endpoint is the one that knows,
# and it is deliberately the only actuator path open without a token.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
    CMD wget -qO- http://localhost:3180/actuator/health || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]
