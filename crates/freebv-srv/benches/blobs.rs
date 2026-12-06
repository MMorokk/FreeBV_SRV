//! Blob path, search and sync benchmarks. CI compares these against `main` and fails a PR
//! that makes any of them more than 10% slower.

#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use freebv_api::blob::Encoding;
use freebv_api::device::{Device, FileKind, Visibility};
use freebv_srv::extract::Summary;
use freebv_srv::search::Search;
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
    let dir = tempfile::tempdir().unwrap();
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

/// 300 devices of 2,000 parts and 800 nets each, plus a page of PDF text.
fn search_index() -> Search {
    let s = Search::in_memory().unwrap();
    for d in 0..300 {
        let dev = Device::new(&format!("Laptop model {d} board 820-{d:05}"));
        let sum = Summary {
            parts: (0..2000).map(|i| format!("U{d}{i}")).collect(),
            values: (0..200)
                .map(|i| format!("CD{}", 3000 + (d * 7 + i) % 997))
                .collect(),
            nets: (0..800)
                .map(|i| format!("PP{}V_S{}_{d}", i % 13, i))
                .collect(),
            ..Summary::default()
        };
        let pdf = Summary {
            text: format!(
                "Power sequencing for board {d}. The CD{} charger feeds PPBUS. {}",
                3000 + d,
                "Lorem ipsum dolor sit amet. ".repeat(80)
            ),
            ..Summary::default()
        };
        let owner = format!("user{}", d % 10);
        let vis = if d % 4 == 0 {
            Visibility::Private
        } else {
            Visibility::Public
        };
        s.put(
            &dev,
            vis,
            Some(&owner),
            &[],
            &[(FileKind::Boardview, sum), (FileKind::Schematic, pdf)],
        )
        .unwrap();
    }
    s.commit().unwrap();
    s
}

fn search_benches(c: &mut Criterion) {
    let s = search_index();
    let mut g = c.benchmark_group("search");
    g.bench_function("query_part_300_devices", |b| {
        b.iter(|| s.search("U1501234", Some("user3"), &[], 20).unwrap())
    });
    g.bench_function("query_two_words_300_devices", |b| {
        b.iter(|| s.search("charger cd3100", None, &[], 20).unwrap())
    });
    g.sample_size(10);
    g.bench_function("index_300_devices", |b| b.iter(search_index));
    g.finish();
}

fn sync_items(n: usize, text: &str) -> Vec<freebv_srv::sync::Incoming> {
    use freebv_api::freebv_proto::{Note, Target};
    use freebv_api::sync::{SyncItem, SyncRecord};
    (0..n)
        .map(|i| {
            let n = Note::new(
                Target::Net {
                    net: format!("PP3V3_S{i}"),
                },
                &format!("{text} {i}"),
            );
            freebv_srv::sync::check(SyncItem {
                board: freebv_api::BlobHash::from_bytes([1; 32]),
                record: SyncRecord::Note(n),
            })
            .unwrap()
        })
        .collect()
}

/// A user with 20,000 synced notes: pushing 1,000 more and pulling a page.
fn sync_benches(c: &mut Criterion) {
    use freebv_srv::db::{self, Db, UserRow};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let db = Db::memory().unwrap();
    rt.block_on(db.run(|c| {
        db::insert_user(
            c,
            &UserRow {
                id: "u1".into(),
                username: "ana".into(),
                password_hash: String::new(),
                role: "reader".into(),
                private_files_quota: None,
                private_notes_quota: None,
                bonus_bytes: 0,
                suspended: false,
                trusted: false,
                created: 0,
                totp_enabled: false,
            },
        )?;
        Ok(())
    }))
    .unwrap();
    for _ in 0..20 {
        let items = sync_items(1000, "replaced the cap next to");
        rt.block_on(db.run(move |c| freebv_srv::sync::store(c, "u1", items, u64::MAX)))
            .unwrap()
            .unwrap();
    }
    let mut g = c.benchmark_group("sync");
    g.sample_size(20);
    // The same 1,000 notes edited again each time, so the table stays the
    // same size from run to run.
    let base: Vec<_> = sync_items(1000, "reflowed");
    let edit = std::cell::Cell::new(0u64);
    g.bench_function("push_1000_edited_notes", |b| {
        b.iter_batched(
            || {
                edit.set(edit.get() + 1);
                base.iter()
                    .map(|i| {
                        let mut item = i.item().clone();
                        if let freebv_api::sync::SyncRecord::Note(n) = &mut item.record {
                            n.meta.updated_ms += edit.get();
                        }
                        freebv_srv::sync::check(item).unwrap()
                    })
                    .collect::<Vec<_>>()
            },
            |items| {
                rt.block_on(db.run(move |c| freebv_srv::sync::store(c, "u1", items, u64::MAX)))
                    .unwrap()
                    .unwrap()
            },
            criterion::BatchSize::LargeInput,
        )
    });
    g.bench_function("pull_500_of_20000", |b| {
        b.iter(|| {
            rt.block_on(db.run(|c| db::records_since(c, "u1", 10_000, 500)))
                .unwrap()
        })
    });
    g.finish();
}

criterion_group!(blob, benches, search_benches, sync_benches);
criterion_main!(blob);
