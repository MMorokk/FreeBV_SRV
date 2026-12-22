# Docker

## One command

```sh
docker run -d --name freebv --restart unless-stopped \
  -p 8443:8443 -v freebv:/data ghcr.io/mmorokk/freebv-srv
docker logs freebv      # setup token and certificate fingerprint
```

Everything the server keeps (database, files, certificate, config) is in the
`/data` volume. The image runs as a non-root user and has no shell.

## docker compose

The repository has a ready [`docker-compose.yml`](../docker-compose.yml):

```sh
curl -O https://raw.githubusercontent.com/MMorokk/FreeBV_SRV/main/docker-compose.yml
docker compose up -d
docker compose logs freebv
```

## Settings

- Config file: put `freebv-srv.toml` in the volume (it is read from
  `/data/freebv-srv.toml`), see [configuration](configuration.md).
- Environment: `FREEBV_LISTEN` (default `0.0.0.0:8443`), `FREEBV_DATA_DIR`
  (default `/data`), `RUST_LOG` (`info`, `debug`).
- Commands: `docker exec freebv freebv-srv setup-token`,
  `docker exec freebv freebv-srv fingerprint`.

## Image tags

`latest` (newest release; alphas for now, until there is a stable version),
`1.2` (newest 1.2.x), `1.2.0` (exact), `edge` (newest build, maybe not
released). Images are built for amd64 and arm64,
signed with cosign and come with an SBOM:

```sh
cosign verify ghcr.io/mmorokk/freebv-srv:latest \
  --certificate-identity-regexp 'https://github.com/MMorokk/FreeBV_SRV/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Upgrading

```sh
docker pull ghcr.io/mmorokk/freebv-srv
docker rm -f freebv && docker run … (same command as above)
```

The database is upgraded automatically on start. Back up the volume first,
see [backups](backups.md).
