//! The search index (Tantivy), one document per device, kept in
//! `<data>/index`. It can always be rebuilt from the database: delete the
//! folder and restart.

use std::path::Path;
use std::sync::Mutex;

use freebv_api::device::{Device, FileKind, Visibility};
use tantivy::collector::TopDocs;
use tantivy::query::{BooleanQuery, Occur, Query, QueryParser, TermQuery};
use tantivy::schema::{Field, IndexRecordOption, Schema, Value, STORED, STRING, TEXT};
use tantivy::{Index, IndexReader, IndexWriter, TantivyDocument, Term};

use crate::extract::Summary;

/// Bump when the schema or what goes into it changes: the index is then
/// rebuilt on start.
pub const VERSION: &str = "2";

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("search index: {0}")]
    Tantivy(#[from] tantivy::TantivyError),
    #[error("search index: {0}")]
    Dir(#[from] tantivy::directory::error::OpenDirectoryError),
    #[error("search index: {0}")]
    Io(#[from] std::io::Error),
}

struct Fields {
    id: Field,
    visibility: Field,
    owner: Field,
    /// Groups the device is shared with.
    groups: Field,
    meta: Field,
    parts: Field,
    nets: Field,
    text: Field,
}

pub struct Search {
    index: Index,
    reader: IndexReader,
    writer: Mutex<IndexWriter>,
    f: Fields,
    /// The index was empty when opened, so every device must be added.
    pub fresh: bool,
}

impl std::fmt::Debug for Search {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Search")
    }
}

fn schema() -> (Schema, Fields) {
    let mut b = Schema::builder();
    let f = Fields {
        id: b.add_text_field("id", STRING | STORED),
        visibility: b.add_text_field("visibility", STRING),
        owner: b.add_text_field("owner", STRING),
        groups: b.add_text_field("groups", STRING),
        meta: b.add_text_field("meta", TEXT),
        parts: b.add_text_field("parts", TEXT),
        nets: b.add_text_field("nets", TEXT),
        text: b.add_text_field("text", TEXT),
    };
    (b.build(), f)
}

impl Search {
    /// Opens the index in `dir`, making it (or remaking it, if it is from
    /// another version or broken) as needed.
    pub fn open(dir: &Path) -> Result<Self, SearchError> {
        let (schema, f) = schema();
        let stamp = dir.join("freebv-version");
        let current = std::fs::read_to_string(&stamp).ok();
        let mut fresh = false;
        let index = match (current.as_deref() == Some(VERSION))
            .then(|| Index::open_in_dir(dir).ok())
            .flatten()
        {
            Some(i) if i.schema() == schema => i,
            _ => {
                let _ = std::fs::remove_dir_all(dir);
                std::fs::create_dir_all(dir)?;
                fresh = true;
                let i = Index::create_in_dir(dir, schema)?;
                std::fs::write(&stamp, VERSION)?;
                i
            }
        };
        Self::with_index(index, f, fresh)
    }

    /// An index in memory, for tests.
    pub fn in_memory() -> Result<Self, SearchError> {
        let (schema, f) = schema();
        Self::with_index(Index::create_in_ram(schema), f, true)
    }

    fn with_index(index: Index, f: Fields, fresh: bool) -> Result<Self, SearchError> {
        // One thread and a small buffer: indexing is rare and must not
        // cost much memory on a Raspberry Pi.
        let writer = index.writer_with_num_threads(1, 15_000_000)?;
        let reader = index.reader()?;
        Ok(Self {
            index,
            reader,
            writer: Mutex::new(writer),
            f,
            fresh,
        })
    }

    /// Adds or replaces a device; searchable after [`Self::commit`]. `files` are the summaries of its files
    /// that have been read, with each file's kind.
    pub fn put(
        &self,
        d: &Device,
        visibility: Visibility,
        owner: Option<&str>,
        groups: &[String],
        files: &[(FileKind, Summary)],
    ) -> Result<(), SearchError> {
        let id = d.id.to_string();
        let mut doc = TantivyDocument::default();
        doc.add_text(self.f.id, &id);
        doc.add_text(self.f.visibility, visibility.as_str());
        if let Some(o) = owner {
            doc.add_text(self.f.owner, o);
        }
        for g in groups {
            doc.add_text(self.f.groups, g);
        }
        doc.add_text(self.f.meta, freebv_api::device::search_text(d));
        for (_, s) in files {
            if !s.parts.is_empty() || !s.values.is_empty() {
                doc.add_text(self.f.parts, s.parts.join(" "));
                doc.add_text(self.f.parts, s.values.join(" "));
            }
            if !s.nets.is_empty() {
                doc.add_text(self.f.nets, s.nets.join(" "));
            }
            if !s.text.is_empty() {
                doc.add_text(self.f.text, &s.text);
            }
        }
        let w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        w.delete_term(Term::from_field_text(self.f.id, &id));
        w.add_document(doc)?;
        Ok(())
    }

    /// Takes a device out. Like [`Self::put`], seen after [`Self::commit`].
    pub fn remove(&self, id: &str) -> Result<(), SearchError> {
        let w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        w.delete_term(Term::from_field_text(self.f.id, id));
        Ok(())
    }

    /// Makes every `put` and `remove` since the last commit searchable.
    /// One commit per batch keeps a full rebuild fast.
    pub fn commit(&self) -> Result<(), SearchError> {
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        w.commit()?;
        drop(w);
        self.reader.reload()?;
        Ok(())
    }

    /// Drops changes since the last commit (after a failed batch).
    pub fn rollback(&self) {
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = w.rollback() {
            tracing::warn!("search index rollback failed: {e}");
        }
    }

    /// Device ids matching `q` that `viewer` (in `groups`) may list, best
    /// first.
    pub fn search(
        &self,
        q: &str,
        viewer: Option<&str>,
        groups: &[String],
        limit: usize,
    ) -> Result<Vec<(f32, String)>, SearchError> {
        let mut p = QueryParser::for_index(
            &self.index,
            vec![self.f.meta, self.f.parts, self.f.nets, self.f.text],
        );
        p.set_conjunction_by_default();
        p.set_field_boost(self.f.meta, 3.0);
        p.set_field_boost(self.f.parts, 2.0);
        p.set_field_boost(self.f.nets, 2.0);
        let (user_q, _) = p.parse_query_lenient(q);
        let term = |f: Field, v: &str| -> Box<dyn Query> {
            Box::new(TermQuery::new(
                Term::from_field_text(f, v),
                IndexRecordOption::Basic,
            ))
        };
        let mut who = vec![(Occur::Should, term(self.f.visibility, "public"))];
        if let Some(v) = viewer {
            who.push((Occur::Should, term(self.f.owner, v)));
            for g in groups.iter().take(1000) {
                who.push((Occur::Should, term(self.f.groups, g)));
            }
        }
        let query = BooleanQuery::new(vec![
            (Occur::Must, user_q),
            (Occur::Must, Box::new(BooleanQuery::new(who))),
        ]);
        let searcher = self.reader.searcher();
        let top = searcher.search(&query, &TopDocs::with_limit(limit).order_by_score())?;
        let mut out = Vec::with_capacity(top.len());
        for (score, addr) in top {
            let doc: TantivyDocument = searcher.doc(addr)?;
            if let Some(id) = doc.get_first(self.f.id).and_then(|v| v.as_str()) {
                out.push((score, id.to_owned()));
            }
        }
        Ok(out)
    }
}

/// The lowercase words of a search, split the way the index splits text.
pub fn words(q: &str) -> Vec<String> {
    q.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .take(16)
        .collect()
}

/// Names (parts, nets, values) containing a word of the search, at most
/// `max`.
pub fn matching(names: &[String], words: &[String], max: usize) -> Vec<String> {
    names
        .iter()
        .filter(|n| {
            let l = n.to_lowercase();
            words.iter().any(|w| l.contains(w.as_str()))
        })
        .take(max)
        .cloned()
        .collect()
}

/// About 160 characters of `text` around the first word of the search it
/// contains.
pub fn snippet(text: &str, words: &[String]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let at = words.iter().filter_map(|w| lower.find(w.as_str())).min()?;
    let mut start = at.saturating_sub(70);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (at + 90).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    let mut s = String::new();
    if start > 0 {
        s.push('…');
    }
    s.push_str(text[start..end].trim());
    if end < text.len() {
        s.push('…');
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_inside_files_and_respects_visibility() {
        let s = Search::in_memory().unwrap();
        let mut a = Device::new("MacBook Pro A2338");
        a.board_number = "820-02020".into();
        let sum = Summary {
            parts: vec!["U3100".into()],
            values: vec!["CD3217".into()],
            nets: vec!["PP3V3_S5".into()],
            ..Summary::default()
        };
        s.put(
            &a,
            Visibility::Public,
            Some("u1"),
            &[],
            &[(FileKind::Boardview, sum)],
        )
        .unwrap();
        let b = Device::new("Secret laptop");
        let pdf = Summary {
            text: "the CD3217 USB-C controller".into(),
            ..Summary::default()
        };
        s.put(
            &b,
            Visibility::Private,
            Some("u2"),
            &["g1".to_owned()],
            &[(FileKind::Schematic, pdf)],
        )
        .unwrap();
        assert!(
            s.search("cd3217", None, &[], 10).unwrap().is_empty(),
            "not committed yet"
        );
        s.commit().unwrap();
        let ids = |q: &str, v: Option<&str>| -> Vec<String> {
            s.search(q, v, &[], 10)
                .unwrap()
                .into_iter()
                .map(|x| x.1)
                .collect()
        };
        assert_eq!(ids("cd3217", None), [a.id.to_string()]);
        assert_eq!(ids("CD3217", Some("u2")).len(), 2);
        assert_eq!(ids("pp3v3_s5", None), [a.id.to_string()]);
        assert_eq!(ids("u3100 macbook", None), [a.id.to_string()]);
        assert!(
            ids("u3100 nothing", None).is_empty(),
            "all words must match"
        );
        assert!(ids("secret", Some("u1")).is_empty());
        // u1 in group g1 sees the device shared with it.
        assert_eq!(
            s.search("secret", Some("u1"), &["g1".to_owned()], 10)
                .unwrap()
                .len(),
            1
        );
        assert!(s
            .search("secret", None, &["g1".to_owned()], 10)
            .unwrap()
            .is_empty());
        assert_eq!(ids("820-02020", None), [a.id.to_string()]);
        // Odd input never fails.
        for q in ["\"", "(", "a:b", "*", "AND", ""] {
            s.search(q, None, &[], 10).unwrap();
        }
        s.remove(&a.id.to_string()).unwrap();
        s.commit().unwrap();
        assert!(ids("cd3217", None).is_empty());
    }

    #[test]
    fn snippets_and_matches() {
        let w = words("cd3217 PP3V3");
        assert_eq!(w, ["cd3217", "pp3v3"]);
        let names = vec!["PP3V3_S5".to_string(), "GND".into(), "PP3V3_G3H".into()];
        assert_eq!(matching(&names, &w, 1), ["PP3V3_S5"]);
        let t = format!("{} the CD3217 part {}", "x".repeat(200), "é".repeat(100));
        let s = snippet(&t, &w).unwrap();
        assert!(
            s.contains("CD3217") && s.starts_with('…') && s.ends_with('…'),
            "{s}"
        );
        assert!(snippet("nothing here", &w).is_none());
    }
}
