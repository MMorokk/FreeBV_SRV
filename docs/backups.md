# Backups and upgrades

## What to back up

Everything is in the data directory (`/data` in Docker):

| Path | What |
| --- | --- |
| `freebv-srv.db` (+ `-wal`, `-shm`) | Users, settings, roles, notes, the list of files |
| `blobs/` | The files themselves (unless you use an S3 bucket, or moved them to another folder in the app: back up that folder instead) |
| `tls/` | The certificate; keep it so users don't see a fingerprint change |
| `freebv-srv.toml` | Your config, if you made one |

The database is SQLite. For a consistent copy while the server runs:

```sh
sqlite3 data/freebv-srv.db ".backup 'backup/freebv-srv.db'"
cp -r data/tls backup/
rsync -a data/blobs/ backup/blobs/      # files never change once written
```

Or stop the server and copy the whole data directory.

## Restoring

Stop the server, put the files back in the data directory, start it.

## Upgrading

Replace the program (or pull the new image) and start it. The database is
upgraded automatically. A server refuses to start on a database written by a
newer version, so downgrading needs the backup you made before upgrading.
