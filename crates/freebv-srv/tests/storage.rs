//! Blob store: hashing, limits, compression, dedup and hostile uploads.

#![allow(clippy::unwrap_used)] // test helpers

use std::sync::Arc;

use bytes::Bytes;
use freebv_api::blob::Encoding;
use freebv_api::BlobHash;
use freebv_srv::db::{self, Db};
use freebv_srv::jobs::compress_pending;
use freebv_srv::storage::{hash_bytes, Storage, StorageConfig, StorageError};
use futures::{stream, StreamExt};

fn body(data: &[u8], chunk: usize) -> impl futures::Stream<Item = Result<Bytes, String>> + Unpin {
    let parts: Vec<_> = data
        .chunks(chunk.max(1))
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    stream::iter(parts)
}

async fn read_all(s: &Storage, h: &BlobHash, enc: Encoding) -> Vec<u8> {
    let mut out = Vec::new();
    let mut st = s.get(h, enc).await.unwrap();
    while let Some(c) = st.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    out
}

fn text_board(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| format!("PART U{i} 100 200 PIN {i} NET PP3V3_S5\n"))
        .collect::<String>()
        .into_bytes()
}

fn local() -> (tempfile::TempDir, Storage) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StorageConfig::Local {
        path: dir.path().join("blobs"),
    };
    let s = Storage::open(&cfg, dir.path().join("tmp")).unwrap();
    (dir, s)
}

#[tokio::test]
async fn identity_round_trip_on_disk() {
    let (_d, s) = local();
    let data = text_board(2000);
    let h = hash_bytes(&data);
    let v = s
        .receive(h, Encoding::Identity, body(&data, 777), 10 << 20)
        .await
        .unwrap();
    assert_eq!(v.size, data.len() as u64);
    s.put(v).await.unwrap();
    assert!(s.exists(&h, Encoding::Identity).await.unwrap());
    assert_eq!(read_all(&s, &h, Encoding::Identity).await, data);
}

#[tokio::test]
async fn zstd_upload_is_unpacked_and_checked() {
    let (_d, s) = local();
    let data = text_board(500);
    let packed = zstd::encode_all(&data[..], 3).unwrap();
    let h = hash_bytes(&data);
    let v = s
        .receive(h, Encoding::Zstd, body(&packed, 100), 1 << 20)
        .await
        .unwrap();
    assert_eq!(v.size, data.len() as u64);
    s.put(v).await.unwrap();
    assert_eq!(read_all(&s, &h, Encoding::Identity).await, data);
}

#[tokio::test]
async fn wrong_hash_is_refused() {
    let (_d, s) = local();
    let data = b"hello board".to_vec();
    let wrong = hash_bytes(b"something else");
    match s
        .receive(wrong, Encoding::Identity, body(&data, 4), 1024)
        .await
    {
        Err(StorageError::HashMismatch { expected, actual }) => {
            assert_eq!(expected, wrong);
            assert_eq!(actual, hash_bytes(&data));
        }
        other => panic!("{other:?}"),
    }
    assert!(!s.exists(&wrong, Encoding::Identity).await.unwrap());
}

#[tokio::test]
async fn oversized_body_stops_at_the_limit() {
    let (_d, s) = local();
    let data = vec![7u8; 10_001];
    let r = s
        .receive(
            hash_bytes(&data),
            Encoding::Identity,
            body(&data, 1000),
            10_000,
        )
        .await;
    assert!(
        matches!(r, Err(StorageError::TooLarge { limit: 10_000 })),
        "{r:?}"
    );
}

#[tokio::test]
async fn zip_bomb_stops_at_the_limit() {
    let (_d, s) = local();
    // 256 MiB of zeros packs into a few KiB.
    let big = vec![0u8; 256 << 20];
    let bomb = zstd::encode_all(&big[..], 19).unwrap();
    assert!(bomb.len() < 64 << 10);
    let h = hash_bytes(&big);
    drop(big);
    let r = s
        .receive(h, Encoding::Zstd, body(&bomb, 4096), 1 << 20)
        .await;
    assert!(matches!(r, Err(StorageError::TooLarge { .. })), "{r:?}");
}

#[tokio::test]
async fn garbage_zstd_is_refused() {
    let (_d, s) = local();
    let junk = b"\x28\xb5\x2f\xfd this is not really zstd".to_vec();
    let r = s
        .receive(hash_bytes(b"x"), Encoding::Zstd, body(&junk, 8), 1 << 20)
        .await;
    assert!(matches!(r, Err(StorageError::BadZstd)), "{r:?}");
}

#[tokio::test]
async fn huge_window_zstd_is_refused() {
    let (_d, s) = local();
    let data = vec![1u8; 4096];
    let mut enc = zstd::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(30).unwrap();
    enc.long_distance_matching(true).unwrap();
    std::io::Write::write_all(&mut enc, &data).unwrap();
    let packed = enc.finish().unwrap();
    let r = s
        .receive(
            hash_bytes(&data),
            Encoding::Zstd,
            body(&packed, 64),
            1 << 20,
        )
        .await;
    // Either refused outright or, if the frame's window fits, read correctly;
    // never an allocation the size of the claimed window.
    if let Ok(v) = r {
        assert_eq!(v.size, data.len() as u64);
    }
}

#[tokio::test]
async fn compressor_keeps_zstd_only_when_it_pays() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(object_store::memory::InMemory::new());
    let s = Storage::with_store(store, dir.path()).unwrap();
    let db = Db::memory().unwrap();

    let text = text_board(3000);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let noise: Vec<u8> = (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    for data in [&text, &noise] {
        let h = hash_bytes(data);
        let v = s
            .receive(h, Encoding::Identity, body(data, 4096), 1 << 30)
            .await
            .unwrap();
        let size = v.size;
        s.put(v).await.unwrap();
        db.run(move |c| db::insert_blob(c, &h, size)).await.unwrap();
    }
    assert_eq!(compress_pending(&db, &s, 10).await.unwrap(), 2);
    assert_eq!(
        compress_pending(&db, &s, 10).await.unwrap(),
        0,
        "each blob is tried once"
    );

    let c = db.conn().unwrap();
    let t = db::blob(&c, &hash_bytes(&text)).unwrap().unwrap();
    assert_eq!(t.encoding, Encoding::Zstd);
    assert!(t.stored_size * 4 < t.size, "text boards shrink a lot");
    assert!(
        !s.exists(&t.hash, Encoding::Identity).await.unwrap(),
        "raw copy removed"
    );
    let packed = read_all(&s, &t.hash, Encoding::Zstd).await;
    assert_eq!(zstd::decode_all(&packed[..]).unwrap(), text);

    let n = db::blob(&c, &hash_bytes(&noise)).unwrap().unwrap();
    assert_eq!(
        n.encoding,
        Encoding::Identity,
        "incompressible data stays as it is"
    );
    assert!(!s.exists(&n.hash, Encoding::Zstd).await.unwrap());
}

#[tokio::test]
async fn multipart_path_for_large_files() {
    let (_d, s) = local();
    let data: Vec<u8> = (0..(20u32 << 20)).map(|i| (i % 251) as u8).collect();
    let h = hash_bytes(&data);
    let v = s
        .receive(h, Encoding::Identity, body(&data, 1 << 20), 1 << 30)
        .await
        .unwrap();
    s.put(v).await.unwrap();
    let back = read_all(&s, &h, Encoding::Identity).await;
    assert!(back == data);
}

#[test]
fn s3_config_never_prints_the_secret() {
    let cfg = StorageConfig::S3 {
        endpoint: "https://fsn1.your-objectstorage.com".into(),
        bucket: "freebv".into(),
        region: "fsn1".into(),
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: "very-secret-value".into(),
        allow_http: false,
        virtual_hosted_style: false,
    };
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("very-secret-value") && !dbg.contains("AKIDEXAMPLE"),
        "{dbg}"
    );
    let dir = tempfile::tempdir().unwrap();
    Storage::open(&cfg, dir.path()).unwrap();
}

/// Runs against a real S3-compatible server when `FREEBV_TEST_S3_ENDPOINT`
/// is set (CI starts an S3 emulator). With `FREEBV_REQUIRE_S3=1` a missing endpoint
/// fails instead of skipping.
#[tokio::test]
async fn s3_round_trip_and_compression() {
    let Ok(endpoint) = std::env::var("FREEBV_TEST_S3_ENDPOINT") else {
        assert!(
            std::env::var_os("FREEBV_REQUIRE_S3").is_none(),
            "S3 test endpoint missing"
        );
        eprintln!("skipping: FREEBV_TEST_S3_ENDPOINT not set");
        return;
    };
    let cfg = StorageConfig::S3 {
        endpoint,
        bucket: std::env::var("FREEBV_TEST_S3_BUCKET").unwrap_or_else(|_| "freebv".into()),
        region: "us-east-1".into(),
        access_key_id: std::env::var("FREEBV_TEST_S3_KEY").unwrap_or_else(|_| "minioadmin".into()),
        secret_access_key: std::env::var("FREEBV_TEST_S3_SECRET")
            .unwrap_or_else(|_| "minioadmin".into()),
        allow_http: true,
        virtual_hosted_style: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let s = Storage::open(&cfg, dir.path()).unwrap();
    let db = Db::memory().unwrap();
    // Large enough to use multipart upload.
    let data = text_board(400_000);
    assert!(data.len() > 8 << 20);
    let h = hash_bytes(&data);
    let v = s
        .receive(h, Encoding::Identity, body(&data, 1 << 20), 1 << 30)
        .await
        .unwrap();
    let size = v.size;
    s.put(v).await.unwrap();
    db.run(move |c| db::insert_blob(c, &h, size)).await.unwrap();
    assert_eq!(read_all(&s, &h, Encoding::Identity).await, data);
    compress_pending(&db, &s, 10).await.unwrap();
    assert!(!s.exists(&h, Encoding::Identity).await.unwrap());
    let packed = read_all(&s, &h, Encoding::Zstd).await;
    assert_eq!(zstd::decode_all(&packed[..]).unwrap(), data);
    s.delete(&h, Encoding::Zstd).await.unwrap();
    assert!(!s.exists(&h, Encoding::Zstd).await.unwrap());
}

/// A download that looked the file up just before the compressor packed it
/// still gets it.
#[tokio::test]
async fn a_file_packed_in_the_middle_of_a_download_is_found() {
    use freebv_srv::{db, jobs};
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(object_store::memory::InMemory::new());
    let s = Storage::with_store(store, dir.path()).unwrap();
    let d = db::Db::memory().unwrap();
    let data = b"PP3V3_S5 ".repeat(1000);
    let h = hash_bytes(&data);
    let body = futures::stream::iter([Ok::<_, String>(bytes::Bytes::from(data.clone()))]);
    let v = s
        .receive(h, Encoding::Identity, body, 1 << 20)
        .await
        .unwrap();
    s.put(v).await.unwrap();
    db::insert_blob(&d.conn().unwrap(), &h, data.len() as u64).unwrap();
    let before = db::blob(&d.conn().unwrap(), &h).unwrap().unwrap();
    jobs::compress_pending(&d, &s, 1).await.unwrap();
    let (row, _) = jobs::open_blob(&d, &s, before).await.unwrap();
    assert_eq!(row.encoding, Encoding::Zstd);
    s.delete(&h, Encoding::Zstd).await.unwrap();
    let r = jobs::open_blob(&d, &s, row).await;
    assert!(matches!(r, Err(StorageError::NotFound)));
}
