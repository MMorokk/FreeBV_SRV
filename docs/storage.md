# Storage

The server keeps files in one of two places. The database always stays on
the server's own disk.

## Local disk (default)

Files go to `data/blobs/`. Nothing to set up.

## S3-compatible bucket

Cheap object storage instead of a big disk. Create a **private** bucket and
an access key with read and write on it, then add to `freebv-srv.toml`:

```toml
[storage]
kind = "s3"
endpoint = "https://fsn1.your-objectstorage.com"   # provider's S3 endpoint
bucket = "my-freebv"
region = "fsn1"
access_key_id = "…"
secret_access_key = "…"
```

| Provider | endpoint | region |
| --- | --- | --- |
| Hetzner Object Storage | `https://<location>.your-objectstorage.com` (fsn1, nbg1, hel1) | the location |
| Backblaze B2 | `https://s3.<region>.backblazeb2.com` | for example `eu-central-003` |
| Cloudflare R2 | `https://<account id>.r2.cloudflarestorage.com` | `auto` |
| Wasabi | `https://s3.<region>.wasabisys.com` | for example `eu-central-1` |
| AWS S3 | leave out `endpoint` | your bucket's region |
| MinIO, Garage (self-hosted) | `https://minio.lan:9000` | as configured |

Keep the config file readable only by the server's user
(`chmod 600 freebv-srv.toml`): the key never leaves the server and is never
written to the log.

Files are sent through the server to FreeBV, so the bucket stays private.
Moving existing files between disk and a bucket from the admin panel is
planned; until then, copy the `blobs/` folder into the bucket with any S3
tool (for example `rclone copy data/blobs remote:my-freebv/blobs`) before
switching.
