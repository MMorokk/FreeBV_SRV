//! Blob path benchmarks. CI compares these against `main` and fails a PR
//! that makes any of them more than 10% slower.

#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use freebv_api::blob::Encoding;
use freebv_srv::storage::{hash_bytes, Storage, StorageConfig};
use futures::stream;

fn board(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| {
            format!(
                "PART U{i} {} {} PIN {i} NET PP3V3_S5_{}\n",
                i * 7,
                i * 13,
                i % 97
            )
        })
        .collect::<String>()
        .into_bytes()
}

fn chunks(data: &[u8]) -> impl futures::Stream<Item = Result<Bytes, String>> + Unpin {
    let v: Vec<_> = data
        .chunks(64 << 10)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    stream::iter(v)
}

fn benches(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    // Spool files go to RAM where possible, so the numbers measure this
    // code rather than the CI machine's shared disk, which varied by more
    // than 10% between back-to-back runs.
    let shm = std::path::Path::new("/dev/shm");
    let dir = if shm.is_dir() { tempfile::tempdir_in(shm) } else { tempfile::tempdir() }.unwrap();
    let cfg = StorageConfig::Local {
        path: dir.path().join("blobs"),
    };
    let s = Storage::open(&cfg, dir.path().join("tmp")).unwrap();

    let data = board(100_000); // about 5 MB, a large text boardview
    let h = hash_bytes(&data);
    let packed = zstd::encode_all(&data[..], 19).unwrap();

    let mut g = c.benchmark_group("blob");
    g.throughput(Throughput::Bytes(data.len() as u64));
    g.sample_size(30);
    g.measurement_time(std::time::Duration::from_secs(8));
    g.bench_function("hash_5mb", |b| b.iter(|| hash_bytes(&data)));
    g.bench_function("receive_identity_5mb", |b| {
        b.iter(|| {
            rt.block_on(s.receive(h, Encoding::Identity, chunks(&data), 1 << 30))
                .unwrap()
        })
    });
    g.bench_function("receive_zstd_5mb", |b| {
        b.iter(|| {
            rt.block_on(s.receive(h, Encoding::Zstd, chunks(&packed), 1 << 30))
                .unwrap()
        })
    });
    g.bench_function("unpack_zstd_5mb", |b| {
        b.iter(|| zstd::decode_all(&packed[..]).unwrap())
    });
    g.finish();
}

criterion_group!(blob, benches);
criterion_main!(blob);
