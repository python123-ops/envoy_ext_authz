///|
/// Stopping a waiter records live progress at that instant. It does not
/// imply that the captured evaluations have all exited.
#derive(Eq, Debug)
pub(all) enum StaleDrainOutcome {
  Finished(StaleDrain)
  Stopped(StaleProgress)
}

///|
/// An immutable report. revision is the installed revision at task start.
#derive(Eq, Debug)
pub struct StaleDrainRecord {
  id : UInt64
  revision : UInt64
  outcome : StaleDrainOutcome
}

///|
/// Bounded terminal reports for one sequential drain controller. Holds
/// counts only, with no references to tasks, policies, or check batches.
pub struct StaleDrainHistory {
  priv limit : Int32
  priv records : Array[StaleDrainRecord]
  priv mut oldest : Int32
  priv mut last_id : UInt64
}

///|
/// Accept 1 to 4096 reports. The buffer grows on demand.
pub fn StaleDrainHistory::new(limit~ : Int32 = 32) -> StaleDrainHistory? {
  guard limit > 0 && limit <= 4096 else { return None }
  Some({ limit, records: [], oldest: 0, last_id: 0UL, })
}

///|
/// Append in increasing task ID order. Zero, duplicate and out-of-order
/// IDs return false without replacing an existing record or evicting one.
pub fn StaleDrainHistory::record(
  self : StaleDrainHistory,
  id : UInt64,
  revision~ : UInt64,
  outcome : StaleDrainOutcome,
) -> Bool {
  guard id > self.last_id else { return false }
  let entry : StaleDrainRecord = { id, revision, outcome, }
  if self.records.length() < self.limit {
    self.records.push(entry)
  } else {
    self.records[self.oldest] = entry
    self.oldest = (self.oldest + 1) % self.limit
  }
  self.last_id = id
  true
}

///|
/// Search the bounded buffer in logical ID order, including after wraparound.
pub fn StaleDrainHistory::get(
  self : StaleDrainHistory,
  id : UInt64,
) -> StaleDrainRecord? {
  let mut low = 0
  let mut high = self.records.length()
  while low < high {
    let mid = (low + high) / 2
    let entry = self.records[(self.oldest + mid) % self.limit]
    if entry.id == id {
      return Some(entry)
    }
    if entry.id < id {
      low = mid + 1
    } else {
      high = mid
    }
  }
  None
}

///|
/// Copy the retained reports in reverse submission order.
pub fn StaleDrainHistory::recent(
  self : StaleDrainHistory,
) -> Array[StaleDrainRecord] {
  let n = self.records.length()
  Array::makei(n, i => self.records[(self.oldest + n - 1 - i) % self.limit])
}
