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

## Moving files to another place

You can move every file between the server's disk and a bucket (or between
two folders, or two buckets) from the FreeBV app, while the server keeps
running: **Servers > your server > Admin… > Storage**. It needs the
`admin.storage` permission and two-factor sign-in.

1. Choose **A folder on the server** (a name inside the data folder, such
   as `blobs-2027`) or **An S3-compatible bucket** (the same fields as
   above), then click **Check**. The server writes, reads back and deletes
   a small test file there.
2. Click **Move files**. The server copies every file and reads each copy
   back to check its BLAKE3 hash. Files uploaded during the move go to
   both places, so none are missed. The panel shows the progress.
3. When every file is checked, the server switches to the new place. The
   old copies are **not** deleted: delete them yourself once you are happy
   (for example `rm -r data/blobs`).

**Cancel** stops a move at any point, and the server keeps using the old
place. A move that fails, for example because the bucket went away, does
the same and shows why.

The new place is saved in the database and from then on wins over
`[storage]` in the config file; the server logs a warning if both are set.
For a bucket, that means its key is stored in `freebv-srv.db`, which you
should back up and keep private like the config file. The key is never
shown in the app or written to the log.

## Files nothing uses

Once an hour the server tidies up:

- An upload that none of its sender's devices, synced notes or open
  submissions uses for a day stops counting toward their private space.
  So deleting a device, or taking a file out of it, frees that space.
- A stored file that nothing names any more (no device, no submission, no
  public note, no upload still counting) for an hour is deleted from
  storage. Uploading it again stores it again.

Nothing is deleted while files are being moved to another place. The log
says how much each run removed.
