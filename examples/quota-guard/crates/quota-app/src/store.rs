//! A blob store bounded by a byte quota and a free-space floor that keeps the newest entries.
//!
//! This is the S2C ("spec to code") wrapper of the example: it holds the data and performs the
//! side effects, and asks `quota_verified::quota` for every decision. It must never compare,
//! add or subtract the quota, the floor or the free space itself, keep a running byte total,
//! scan from the newest entry or evict in a loop — `scripts/pdd-s2c-guard.py` rejects each.
use std::collections::VecDeque;
use std::fmt;

use quota_verified::quota::{self, Decision};

/// One stored blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Caller-chosen identifier.
    pub id: String,
    /// Payload size in bytes.
    pub bytes: u64,
}

/// Why a write was refused. A refused write never deletes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutError {
    /// The disk would drop below the configured free-space floor.
    DiskFull,
    /// The blob alone is larger than the quota.
    TooLarge,
}

impl fmt::Display for PutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DiskFull => "the write would cross the free-space floor",
            Self::TooLarge => "the blob alone exceeds the quota",
        })
    }
}

impl std::error::Error for PutError {}

/// Oldest-first blob store bounded by a byte quota and a free-space floor.
#[derive(Debug)]
pub struct BlobStore {
    quota_bytes: u64,
    floor_bytes: u64,
    entries: VecDeque<Entry>,
}

impl BlobStore {
    /// An empty store. `quota_bytes` bounds the stored payload; `floor_bytes` must stay free
    /// on the disk after every write.
    #[must_use]
    pub fn new(quota_bytes: u64, floor_bytes: u64) -> Self {
        Self {
            quota_bytes,
            floor_bytes,
            entries: VecDeque::new(),
        }
    }

    /// Stored entries, oldest first.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    /// Number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes that can be written now without crossing the free-space floor.
    #[must_use]
    pub fn headroom(&self, free_disk: u64) -> u64 {
        quota::headroom(free_disk, self.floor_bytes)
    }

    /// Stores `id` with `bytes` bytes, first deleting exactly the oldest entries the verified
    /// kernel selects. Returns the deleted entries, oldest first.
    ///
    /// # Errors
    ///
    /// [`PutError::DiskFull`] when the write would cross the free-space floor and
    /// [`PutError::TooLarge`] when the blob alone exceeds the quota. Nothing is deleted then.
    pub fn put(
        &mut self,
        id: impl Into<String>,
        bytes: u64,
        free_disk: u64,
    ) -> Result<Vec<Entry>, PutError> {
        let sizes: Vec<u64> = self.entries.iter().map(|e| e.bytes).collect();
        match quota::decide(free_disk, &sizes, bytes, self.quota_bytes, self.floor_bytes) {
            Decision::StopDiskFull => Err(PutError::DiskFull),
            Decision::TooLarge => Err(PutError::TooLarge),
            Decision::Write { evict } => {
                let evicted = self.entries.drain(..evict).collect();
                self.entries.push_back(Entry {
                    id: id.into(),
                    bytes,
                });
                Ok(evicted)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BlobStore, PutError};

    // Test code may re-derive the decision as an oracle: the guard strips `#[cfg(test)]` items.
    fn stored_bytes(store: &BlobStore) -> u64 {
        let mut total = 0;
        for e in store.entries() {
            total += e.bytes;
        }
        total
    }

    #[test]
    fn keeps_the_newest_entries_within_the_quota() {
        let mut store = BlobStore::new(12, 0);
        for (i, bytes) in [4, 4, 4].into_iter().enumerate() {
            store
                .put(format!("b{i}"), bytes, u64::MAX)
                .expect("fits after eviction");
        }
        let evicted = store.put("b3", 5, u64::MAX).expect("fits after eviction");
        let ids: Vec<_> = evicted.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["b0", "b1"], "exactly the two oldest are deleted");
        assert!(stored_bytes(&store) <= 12, "quota holds after the write");
        assert_eq!(store.len(), 2, "b2 and b3 remain");
    }

    #[test]
    fn refused_writes_delete_nothing() {
        let mut store = BlobStore::new(10, 100);
        store.put("a", 4, 1_000).expect("plenty of space");
        assert_eq!(
            store.put("b", 5, 104),
            Err(PutError::DiskFull),
            "floor + incoming > free"
        );
        assert_eq!(
            store.put("c", 11, 1_000),
            Err(PutError::TooLarge),
            "blob alone too large"
        );
        assert_eq!(store.len(), 1, "nothing was deleted");
        assert_eq!(store.headroom(40), 0, "below the floor saturates at zero");
    }
}
