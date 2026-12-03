//! Production side of the quota-guard example.
//!
//! [`store::BlobStore`] owns the data (ids, sizes, order) and performs the side effects
//! (deleting and appending entries). Every *decision* — whether the disk keeps its free-space
//! floor, whether the write fits the quota, how many of the oldest entries to delete — is
//! delegated to the Verus-verified `quota_verified::quota` kernel. `scripts/pdd-s2c-guard.py`
//! fails the build if this wrapper stops calling the kernel or grows its own copy of the logic.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod store;
