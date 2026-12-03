//! Quota guard kernel: oldest-first eviction planning under a byte quota, and a saturating
//! free-space floor. Intent: `docs/pdd/INTENT-001-quota-guard.md`.
//!
//! Entries are given oldest first as a slice of byte sizes. Before a write of `incoming`
//! bytes the kernel decides, in this order:
//!
//! 1. whether the disk keeps at least `floor` bytes free after the write (otherwise
//!    [`Decision::StopDiskFull`], and nothing is deleted);
//! 2. whether the write alone fits in `quota` (otherwise [`Decision::TooLarge`]);
//! 3. the smallest number of oldest entries to delete so that the kept entries plus the write
//!    fit in `quota` ([`Decision::Write`]).
#[cfg(not(verus_keep_ghost))]
use vstd::prelude::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {

/// Bytes kept when the `k` oldest entries of `sizes` are deleted: the sum of `sizes[k..]`
/// over unbounded integers.
pub open spec fn kept_bytes(sizes: Seq<u64>, k: nat) -> int
    decreases sizes.len() - k,
{
    if k >= sizes.len() {
        0
    } else {
        sizes[k as int] + kept_bytes(sizes, k + 1)
    }
}

/// A write of `incoming` bytes fits in `quota` once the `k` oldest entries are deleted.
pub open spec fn fits_after(sizes: Seq<u64>, k: nat, incoming: u64, quota: u64) -> bool {
    kept_bytes(sizes, k) + incoming <= quota
}

/// Contract of [`plan_evictions`].
pub open spec fn valid_eviction(sizes: Seq<u64>, incoming: u64, quota: u64, plan: Option<usize>) -> bool {
    match plan {
        None => incoming > quota,
        Some(k) => {
            &&& k <= sizes.len()
            &&& fits_after(sizes, k as nat, incoming, quota)
            &&& k == 0 || !fits_after(sizes, (k - 1) as nat, incoming, quota)
        },
    }
}

/// Deleting more of the oldest entries never keeps more bytes.
pub proof fn lemma_kept_bytes_antitone(sizes: Seq<u64>, j: nat, i: nat)
    requires
        j <= i,
    ensures
        kept_bytes(sizes, j) >= kept_bytes(sizes, i),
    decreases i - j,
{
    if j < i {
        lemma_kept_bytes_antitone(sizes, j + 1, i);
    }
}

/// Number of oldest entries to delete before writing `incoming` bytes under `quota`, or
/// `None` when the write alone exceeds the quota. `sizes` lists the stored entries oldest
/// first. Scans from the newest entry, so the running total never exceeds `quota` and no
/// arithmetic can overflow for any input.
#[must_use]
pub fn plan_evictions(sizes: &[u64], incoming: u64, quota: u64) -> (plan: Option<usize>)
    ensures
        valid_eviction(sizes@, incoming, quota, plan),
{
    if incoming > quota {
        return None;
    }
    let mut kept: u64 = incoming;
    let mut k: usize = sizes.len();
    while k > 0
        invariant
            k <= sizes.len(),
            kept == incoming + kept_bytes(sizes@, k as nat),
            kept <= quota,
        decreases k,
    {
        let size = sizes[k - 1];
        if size > quota - kept {
            return Some(k);
        }
        kept += size;
        k -= 1;
    }
    Some(0)
}

/// Bytes that can still be written while `floor` bytes stay free: `0` once free space is at
/// or below the floor (saturating, never wraps).
#[must_use]
pub fn headroom(free: u64, floor: u64) -> (room: u64)
    ensures
        room == if free > floor { free - floor } else { 0 },
{
    free.saturating_sub(floor)
}

/// Whether writing `incoming` bytes leaves at least `floor` bytes free on a disk that has
/// `free` bytes available. Exact for every `u64` triple (no `floor + incoming` overflow).
#[must_use]
pub fn admits_write(free: u64, incoming: u64, floor: u64) -> (ok: bool)
    ensures
        ok == (free >= floor + incoming),
{
    free >= floor && incoming <= headroom(free, floor)
}

/// What to do before a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Delete the `evict` oldest entries, then write.
    Write {
        /// Number of oldest entries to delete first.
        evict: usize,
    },
    /// The disk would drop below the free-space floor: delete nothing, write nothing.
    StopDiskFull,
    /// The write alone exceeds the quota: delete nothing, write nothing.
    TooLarge,
}

/// Contract of [`decide`].
pub open spec fn valid_decision(
    free: u64,
    sizes: Seq<u64>,
    incoming: u64,
    quota: u64,
    floor: u64,
    d: Decision,
) -> bool {
    match d {
        Decision::StopDiskFull => free < floor + incoming,
        Decision::TooLarge => free >= floor + incoming && incoming > quota,
        Decision::Write { evict } => free >= floor + incoming && valid_eviction(sizes, incoming, quota, Some(evict)),
    }
}

/// The admission decision for one write: the free-space floor first, then the quota.
#[must_use]
pub fn decide(free: u64, sizes: &[u64], incoming: u64, quota: u64, floor: u64) -> (d: Decision)
    ensures
        valid_decision(free, sizes@, incoming, quota, floor, d),
{
    if !admits_write(free, incoming, floor) {
        return Decision::StopDiskFull;
    }
    match plan_evictions(sizes, incoming, quota) {
        None => Decision::TooLarge,
        Some(evict) => Decision::Write { evict },
    }
}

// INTENT-001 restated for callers, without `valid_eviction` / `valid_decision`. Each theorem is
// proved from the contract alone, so weakening a contract is a verification error here and not
// only a weaker promise. These are the `witness`es of the contract-weakening mutants.

/// I-1..I-3: `None` exactly when the write alone is too large; otherwise the kept entries plus
/// the write fit, and deleting any fewer of the oldest entries would not fit.
pub proof fn lemma_eviction_result(sizes: Seq<u64>, incoming: u64, quota: u64, plan: Option<usize>)
    requires
        valid_eviction(sizes, incoming, quota, plan),
    ensures
        plan is None <==> incoming > quota,
        plan matches Some(k) ==> {
            &&& k <= sizes.len()
            &&& kept_bytes(sizes, k as nat) + incoming <= quota
            &&& forall|j: nat| j < k ==> kept_bytes(sizes, j) + incoming > quota
        },
{
    if let Some(k) = plan {
        lemma_kept_bytes_antitone(sizes, k as nat, sizes.len());
        assert forall|j: nat| j < k implies kept_bytes(sizes, j) + incoming > quota by {
            lemma_kept_bytes_antitone(sizes, j, (k - 1) as nat);
        }
    }
}

/// I-4..I-6: each outcome has exactly one cause, and entries are deleted only for a write that
/// keeps the free-space floor.
pub proof fn lemma_decision_result(
    free: u64,
    sizes: Seq<u64>,
    incoming: u64,
    quota: u64,
    floor: u64,
    d: Decision,
)
    requires
        valid_decision(free, sizes, incoming, quota, floor, d),
    ensures
        d is StopDiskFull <==> free < floor + incoming,
        d is TooLarge <==> (free >= floor + incoming && incoming > quota),
        d matches Decision::Write { evict } ==> {
            &&& free >= floor + incoming
            &&& evict <= sizes.len()
            &&& kept_bytes(sizes, evict as nat) + incoming <= quota
            &&& forall|j: nat| j < evict ==> kept_bytes(sizes, j) + incoming > quota
        },
{
    if let Decision::Write { evict } = d {
        lemma_eviction_result(sizes, incoming, quota, Some(evict));
    }
}

/// Worked example of INTENT-001: entries of 4, 4 and 4 bytes (oldest first), a 5-byte write
/// and a 10-byte quota. Every plan that meets the contract deletes exactly the two oldest.
pub proof fn example_eviction_result(plan: Option<usize>)
    requires
        valid_eviction(seq![4u64, 4u64, 4u64], 5, 10, plan),
    ensures
        plan == Some(2usize),
{
    let s = seq![4u64, 4u64, 4u64];
    assert(s.len() == 3 && s[0] == 4 && s[1] == 4 && s[2] == 4);
    assert(kept_bytes(s, 3) == 0);
    assert(kept_bytes(s, 2) == 4);
    assert(kept_bytes(s, 1) == 8);
    assert(kept_bytes(s, 0) == 12);
    if let Some(k) = plan {
        assert(k == 0 || k == 1 || k == 2 || k == 3);
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::{Decision, admits_write, decide, headroom, plan_evictions};

    #[test]
    fn worked_example_deletes_the_two_oldest() {
        assert_eq!(
            plan_evictions(&[4, 4, 4], 5, 10),
            Some(2),
            "INTENT-001 worked example"
        );
        assert_eq!(
            plan_evictions(&[], 11, 10),
            None,
            "write alone exceeds the quota"
        );
        assert_eq!(
            plan_evictions(&[3, 3], 4, 10),
            Some(0),
            "everything still fits"
        );
    }

    #[test]
    fn floor_is_saturating_and_exact_at_the_extremes() {
        assert_eq!(headroom(5, 9), 0, "below the floor saturates at zero");
        assert!(
            admits_write(u64::MAX, u64::MAX, 0),
            "full-range write with no floor"
        );
        assert!(
            !admits_write(u64::MAX, u64::MAX, 1),
            "floor + incoming exceeds u64"
        );
    }

    #[test]
    fn disk_floor_is_checked_before_the_quota() {
        assert_eq!(
            decide(10, &[4, 4, 4], 5, 10, 6),
            Decision::StopDiskFull,
            "floor first"
        );
        assert_eq!(
            decide(100, &[4], 11, 10, 0),
            Decision::TooLarge,
            "then the quota"
        );
        assert_eq!(
            decide(100, &[4, 4, 4], 5, 10, 0),
            Decision::Write { evict: 2 },
            "then the plan"
        );
    }
}
