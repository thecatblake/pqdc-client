//! Where the node keeps what must survive a restart: a few ordered tables of
//! bytes. [`MemoryDb`] is for tests, [`RedbDb`] is a file on disk.

use redb::{ReadableDatabase, ReadableTable};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::Mutex,
};

/// The tables of the node. Keys are ordered bytewise within a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    /// Single values, such as the genesis state.
    Meta,
    /// Signed beacon blocks, by big-endian slot followed by block root.
    Blocks,
    /// Signed execution payload envelopes, by big-endian slot followed by beacon block root.
    Envelopes,
    /// What each key signed: by public key, then a record name or a leaf.
    Protection,
}

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "store: {}", self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = core::result::Result<T, E>;

pub trait Database: Send {
    fn put(&self, table: Table, key: &[u8], value: &[u8]) -> Result<()>;

    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// The entries with `start <= key < end`, in key order.
    fn range(&self, table: Table, start: &[u8], end: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
}

/// A database that lives as long as the value.
#[derive(Default)]
pub struct MemoryDb(Mutex<BTreeMap<(Table, Vec<u8>), Vec<u8>>>);

impl MemoryDb {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Database for MemoryDb {
    fn put(&self, table: Table, key: &[u8], value: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert((table, key.to_vec()), value.to_vec());
        Ok(())
    }

    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(&(table, key.to_vec())).cloned())
    }

    fn range(&self, table: Table, start: &[u8], end: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let map = self.0.lock().unwrap();
        Ok(map
            .range((table, start.to_vec())..(table, end.to_vec()))
            .map(|((_, key), value)| (key.clone(), value.clone()))
            .collect())
    }
}

/// A database in one file, with every write committed before `put` returns.
pub struct RedbDb(redb::Database);

fn definition(table: Table) -> redb::TableDefinition<'static, &'static [u8], &'static [u8]> {
    redb::TableDefinition::new(match table {
        Table::Meta => "meta",
        Table::Blocks => "blocks",
        Table::Envelopes => "envelopes",
        Table::Protection => "protection",
    })
}

fn error(e: impl std::fmt::Display) -> Error {
    Error(e.to_string())
}

impl RedbDb {
    /// Open the database at `path`, creating it if it does not exist.
    pub fn open(path: &Path) -> Result<Self> {
        let db = redb::Database::create(path).map_err(error)?;
        // Create the tables, so that reads of an empty database succeed.
        let write = db.begin_write().map_err(error)?;
        for table in [Table::Meta, Table::Blocks, Table::Envelopes, Table::Protection] {
            write.open_table(definition(table)).map_err(error)?;
        }
        write.commit().map_err(error)?;
        Ok(Self(db))
    }
}

impl Database for RedbDb {
    fn put(&self, table: Table, key: &[u8], value: &[u8]) -> Result<()> {
        let write = self.0.begin_write().map_err(error)?;
        write.open_table(definition(table)).map_err(error)?.insert(key, value).map_err(error)?;
        write.commit().map_err(error)
    }

    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read = self.0.begin_read().map_err(error)?;
        let table = read.open_table(definition(table)).map_err(error)?;
        let value = table.get(key).map_err(error)?.map(|value| value.value().to_vec());
        Ok(value)
    }

    fn range(&self, table: Table, start: &[u8], end: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read = self.0.begin_read().map_err(error)?;
        let table = read.open_table(definition(table)).map_err(error)?;
        let mut entries = Vec::new();
        for entry in table.range(start..end).map_err(error)? {
            let (key, value) = entry.map_err(error)?;
            entries.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(db: &dyn Database) {
        assert_eq!(db.get(Table::Meta, b"genesis").unwrap(), None);
        assert!(db.range(Table::Blocks, &[0], &[0xff]).unwrap().is_empty());
        db.put(Table::Meta, b"genesis", b"state").unwrap();
        db.put(Table::Blocks, &[0, 2, 9], b"c").unwrap();
        db.put(Table::Blocks, &[0, 1], b"a").unwrap();
        db.put(Table::Blocks, &[0, 2], b"b").unwrap();
        db.put(Table::Envelopes, &[0, 1], b"other table").unwrap();
        // Overwriting keeps one entry.
        db.put(Table::Blocks, &[0, 1], b"a2").unwrap();
        assert_eq!(db.get(Table::Meta, b"genesis").unwrap().as_deref(), Some(&b"state"[..]));
        assert_eq!(db.get(Table::Blocks, &[0, 1]).unwrap().as_deref(), Some(&b"a2"[..]));
        let all = db.range(Table::Blocks, &[0], &[0xff]).unwrap();
        assert_eq!(
            all,
            [(vec![0, 1], b"a2".to_vec()), (vec![0, 2], b"b".to_vec()), (vec![0, 2, 9], b"c".to_vec())]
        );
        // The end is exclusive.
        assert_eq!(db.range(Table::Blocks, &[0, 1], &[0, 2]).unwrap().len(), 1);
    }

    #[test]
    fn memory_db() {
        exercise(&MemoryDb::new());
    }

    #[test]
    fn redb_db_keeps_its_content_across_reopening() {
        let path = std::env::temp_dir().join(format!("pqdc-store-test-{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        exercise(&RedbDb::open(&path).unwrap());
        let reopened = RedbDb::open(&path).unwrap();
        assert_eq!(reopened.get(Table::Blocks, &[0, 2]).unwrap().as_deref(), Some(&b"b"[..]));
        assert_eq!(reopened.range(Table::Blocks, &[0], &[0xff]).unwrap().len(), 3);
        drop(reopened);
        std::fs::remove_file(&path).unwrap();
    }
}
