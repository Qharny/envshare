# envshare relay image. Build from the repository root (the relay depends on
# packages/envshare_core through the pub workspace):
#
#   docker build -f packages/envshare_relay/Dockerfile -t envshare-relay .

FROM dart:3.14.1 AS build
WORKDIR /src
# Resolve dependencies first so this layer is cached across code changes.
COPY pubspec.yaml pubspec.lock ./
COPY packages/envshare_core/pubspec.yaml packages/envshare_core/
COPY packages/envshare_cli/pubspec.yaml packages/envshare_cli/
COPY packages/envshare_relay/pubspec.yaml packages/envshare_relay/
RUN dart pub get
COPY packages/ packages/
RUN mkdir -p /out \
 && dart pub get --offline \
 && dart compile exe packages/envshare_relay/bin/server.dart -o /out/envshare-relay

# A distribution image rather than scratch: the relay runs
# `ssh-keygen -Y verify` to check attestations against github.com, so it needs
# OpenSSH 8.1+ (Ubuntu 24.04 LTS ships 9.6).
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin relay
COPY --from=build /out/envshare-relay /usr/local/bin/envshare-relay
USER relay
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/envshare-relay"]
