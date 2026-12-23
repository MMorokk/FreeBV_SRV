//! The search index (Tantivy), one document per device and one per
//! community note, kept in `<data>/index`. It can always be rebuilt from the database: delete the
//! folder and restart.

use std::path::Path;
use std::sync::Mutex;

use freebv_api::device::{Device, FileKind, Visibility};
use tantivy::collector::TopDocs;
use tantivy::query::{BooleanQuery, BoostQuery, Occur, Query, QueryParser, TermQuery};
use tantivy::schema::{Field, IndexRecordOption, Schema, Value, STORED, STRING, TEXT};
use tantivy::{Index, IndexReader, IndexWriter, TantivyDocument, Term};

use crate::extract::Summary;

/// Bump when the schema or what goes into it changes: the index is then
/// rebuilt on start.
pub const VERSION: &str = "3";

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
    // Only on documents of notes. These have none of the fields above but
    // `id` (their device's), so the two searches never mix.
    record: Field,
    board: Field,
    note: Field,
    about: Field,
}

/// A note to index.
pub struct NoteEntry {
    pub id: String,
    /// The board file it is about, in hex.
    pub board: String,
    /// Its text and what it is on.
    pub text: String,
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
        record: b.add_text_field("record", STRING | STORED),
        board: b.add_text_field("board", STRING),
        note: b.add_text_field("note", TEXT),
        about: b.add_text_field("about", TEXT),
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

    /// Adds a public device's notes. Call after [`Self::put`], which takes
    /// the old ones out. Never call it for a device that is not public.
    pub fn put_notes(&self, d: &Device, notes: &[NoteEntry]) -> Result<(), SearchError> {
        let id = d.id.to_string();
        let about = format!("{} {} {} {}", d.name, d.brand, d.model, d.board_number);
        let w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        for n in notes {
            let mut doc = TantivyDocument::default();
            doc.add_text(self.f.id, &id);
            doc.add_text(self.f.record, &n.id);
            doc.add_text(self.f.board, &n.board);
            doc.add_text(self.f.note, &n.text);
            doc.add_text(self.f.about, &about);
            w.add_document(doc)?;
        }
        Ok(())
    }

    /// Takes a device and its notes out. Like [`Self::put`], seen after [`Self::commit`].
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

    /// Community notes with any word of `q`, best first, as device and note
    /// ids. Notes on `board` come first, or are the only ones with
    /// `board_only`.
    pub fn notes(
        &self,
        q: &str,
        board: Option<&str>,
        board_only: bool,
        limit: usize,
    ) -> Result<Vec<(String, String)>, SearchError> {
        let words = words(q).join(" ");
        let on_board = board.map(|b| -> Box<dyn Query> {
            Box::new(TermQuery::new(
                Term::from_field_text(self.f.board, b),
                IndexRecordOption::Basic,
            ))
        });
        let mut parts: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        match on_board {
            Some(b) if board_only => parts.push((Occur::Must, b)),
            Some(b) => parts.push((Occur::Should, Box::new(BoostQuery::new(b, 5.0)))),
            None if board_only => return Ok(Vec::new()),
            None => {}
        }
        if !words.is_empty() {
            // Plain words only: no search syntax here.
            let mut p = QueryParser::for_index(&self.index, vec![self.f.note, self.f.about]);
            p.set_field_boost(self.f.note, 3.0);
            parts.push((Occur::Must, p.parse_query_lenient(&words).0));
        } else if !board_only {
            return Ok(Vec::new());
        }
        let searcher = self.reader.searcher();
        let top = searcher.search(
            &BooleanQuery::new(parts),
            &TopDocs::with_limit(limit).order_by_score(),
        )?;
        let mut out = Vec::with_capacity(top.len());
        for (_, addr) in top {
            let doc: TantivyDocument = searcher.doc(addr)?;
            let get = |f| doc.get_first(f).and_then(|v| v.as_str()).map(str::to_owned);
            if let (Some(d), Some(n)) = (get(self.f.id), get(self.f.record)) {
                out.push((d, n));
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
    let lower = text.to_lowercase();
    let mut at = words.iter().filter_map(|w| lower.find(w.as_str())).min()?;
    if !text.is_ascii() {
        // Some letters change length in lowercase: find the place in `text`.
        let mut seen = 0;
        at = text
            .char_indices()
            .find(|(_, c)| {
                seen += c.to_lowercase().map(char::len_utf8).sum::<usize>();
                seen > at
            })?
            .0;
    }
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
    fn notes_are_found_apart_from_devices() {
        let s = Search::in_memory().unwrap();
        let mut d = Device::new("MacBook Pro A2338");
        d.board_number = "820-02020".into();
        let n = |id: &str, board: &str, text: &str| NoteEntry {
            id: id.into(),
            board: board.into(),
            text: text.into(),
        };
        let put = |notes: &[NoteEntry]| {
            s.put(&d, Visibility::Public, None, &[], &[]).unwrap();
            s.put_notes(&d, notes).unwrap();
            s.commit().unwrap();
        };
        put(&[
            n("n1", "aa", "PP3V3_S5 C7020 shorts to ground"),
            n("n2", "bb", "U7000 gets hot when C7020 is short"),
        ]);
        let ids = |q: &str, b: Option<&str>, only: bool| -> Vec<String> {
            let v = s.notes(q, b, only, 10).unwrap();
            v.into_iter().map(|x| x.1).collect()
        };
        assert_eq!(ids("pp3v3_s5", None, false), ["n1"]);
        assert_eq!(ids("hot nonsense", None, false), ["n2"], "any word");
        assert_eq!(ids("c7020", Some("bb"), false), ["n2", "n1"]);
        assert_eq!(ids("c7020", Some("aa"), false), ["n1", "n2"]);
        assert_eq!(ids("c7020", Some("aa"), true), ["n1"]);
        assert_eq!(ids("", Some("bb"), true), ["n2"]);
        assert_eq!(ids("820-02020", None, false).len(), 2);
        assert!(ids("", None, false).is_empty() && ids("x", None, true).is_empty());
        for q in ["\"", "(", "note:c7020 OR", "*", "visibility:public"] {
            s.notes(q, None, false, 10).unwrap();
        }
        // Device search shows the device once, not its notes.
        assert_eq!(s.search("a2338", None, &[], 10).unwrap().len(), 1);
        assert!(s.search("shorts", None, &[], 10).unwrap().is_empty());
        // Indexing again replaces the notes; removing the device drops them.
        put(&[n("n1", "aa", "fixed")]);
        assert!(ids("c7020", None, false).is_empty());
        s.remove(&d.id.to_string()).unwrap();
        s.commit().unwrap();
        assert!(ids("fixed", None, false).is_empty());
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
        let s = snippet("Контролер ЖИВЛЕННЯ CD3217", &words("живлення")).unwrap();
        assert!(s.contains("ЖИВЛЕННЯ"), "{s}");
        // Lowercase letters can be longer than their capitals.
        let t = format!("{}Ä CD3217", "İ".repeat(300));
        assert!(snippet(&t, &w).unwrap().contains("CD3217"));
    }
}
