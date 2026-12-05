# syntax=docker/dockerfile:1
# FreeBV server image: a static binary on a distroless base, running as a
# non-root user, with all data in /data.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev cmake make perl
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p freebv-srv \
 && cp target/release/freebv-srv /freebv-srv \
 && mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /freebv-srv /usr/local/bin/freebv-srv
COPY --from=build --chown=65532:65532 /data /data
ENV FREEBV_DATA_DIR=/data \
    FREEBV_LISTEN=0.0.0.0:8443 \
    FREEBV_CONFIG=/data/freebv-srv.toml
VOLUME /data
EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/freebv-srv"]
CMD ["serve"]
