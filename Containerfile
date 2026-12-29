# Multi-stage zero-dependency ISO C23 static-PIE build (single source via Makefile)
# For air-gapped or pinned release builds, override ALPINE_IMAGE with an explicit @sha256 digest.
ARG ALPINE_IMAGE=docker.io/library/alpine:3.21
FROM ${ALPINE_IMAGE} AS build

RUN apk add --no-cache gcc musl-dev linux-headers make

WORKDIR /src
COPY Makefile ./
COPY include ./include
COPY src ./src

RUN make static-pie

# Zero-OS scratch runtime image: read-only root-owned 0555 binary executed as non-root UID 10001
FROM scratch AS runtime

COPY --from=build --chown=0:0 --chmod=0555 /src/build/pba-tls-tap /usr/local/bin/pba-tls-tap

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/pba-tls-tap"]
CMD ["--help"]
