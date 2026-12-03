// SPDX-License-Identifier: MIT
//! Is this node's clock right? An estimate of how far it is off, from the
//! signed send times in the presence messages of the other members, so an
//! Owner whose clock runs far ahead doesn't remove every member for
//! looking idle (INTEGRATION_NOTES.md, "Idle members", "Clock check").
//!
//! For each member the share loop keeps the presence with the latest
//! signed send time (`ClockSamples::record`), with the monotonic time it
//! arrived. At a check, each sample gives the member's clock now (its send
//! time plus the monotonic time since), minus this node's wall clock: the
//! member's offset. The estimate is the median over members, so one member
//! with a wrong clock doesn't sway it once three or more are online.
//!
//! Network delay makes every offset a little low (seconds); the tolerance
//! is minutes. Announces don't count: their signed timestamp is the
//! version's time, re-sent unchanged every tick, not a send time.

use crate::announce::MAX_CLOCK_SKEW_MINUTES;
use crate::auth::MemberId;
use crate::lastseen::Ts;
use std::collections::BTreeMap;
use std::time::Duration;

/// How far this node's clock may be off, by the other members' clocks,
/// before an Owner's daemon stops removing idle members: 10 minutes, the
/// bound announces and presence messages already use for a send time in
/// the future (`announce::MAX_CLOCK_SKEW_MINUTES`). Far above network
/// delay and NTP error, far below the shortest idle timeout (7 days), so
/// it never blocks a healthy node and no skew it lets through matters.
pub const CLOCK_TOLERANCE_SECS: i64 = MAX_CLOCK_SKEW_MINUTES * 60;

/// How long a sample counts, by the monotonic clock: 15 presence rounds.
/// A member offline for longer no longer vouches for this node's clock.
pub const SAMPLE_MAX_AGE: Duration = Duration::from_secs(15 * 60);

/// How many members must have sent a fresh sample: 2 when the share has
/// at least 3 other members, else 1. "Other members" includes the ones
/// that would be removed, which are offline by definition; asking for 2
/// with only 2 others would mean a share of three could never remove its
/// idle member. With no sample at all nothing is removed.
pub fn min_peers(others: usize) -> usize {
    if others >= 3 {
        2
    } else {
        1
    }
}

/// What this node knows about its own clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estimate {
    /// The members' clocks agree with this one within the tolerance.
    /// `offset` is theirs minus ours, in seconds.
    Within { offset: i64, peers: usize },
    /// This clock is off by more than the tolerance: ahead if `offset` is
    /// negative, behind if positive.
    Skewed { offset: i64, peers: usize },
    /// Too few members online to tell.
    TooFew { peers: usize, need: usize },
}

impl Estimate {
    /// The estimated offset (theirs minus ours), if there is one.
    pub fn offset(&self) -> Option<i64> {
        match *self {
            Estimate::Within { offset, .. } | Estimate::Skewed { offset, .. } => Some(offset),
            Estimate::TooFew { .. } => None,
        }
    }

    /// A row for D-Bus: `(state, offset, peers, need)`, the state one of
    /// `within`, `skewed` or `too-few`.
    pub fn to_wire(&self) -> WireEstimate {
        match *self {
            Estimate::Within { offset, peers } => ("within".into(), offset, peers as u32, 0),
            Estimate::Skewed { offset, peers } => ("skewed".into(), offset, peers as u32, 0),
            Estimate::TooFew { peers, need } => ("too-few".into(), 0, peers as u32, need as u32),
        }
    }

    pub fn from_wire(w: &WireEstimate) -> anyhow::Result<Self> {
        let (peers, need) = (w.2 as usize, w.3 as usize);
        match w.0.as_str() {
            "within" => Ok(Estimate::Within { offset: w.1, peers }),
            "skewed" => Ok(Estimate::Skewed { offset: w.1, peers }),
            "too-few" => Ok(Estimate::TooFew { peers, need }),
            other => Err(anyhow::anyhow!("unknown clock state {other:?}")),
        }
    }
}

/// `Estimate` on D-Bus.
pub type WireEstimate = (String, i64, u32, u32);

/// "3h 5m ahead of" (negative offset: this clock is ahead), "12m behind".
pub fn describe_offset(offset: i64) -> String {
    let secs = offset.unsigned_abs();
    let span = if secs >= 86_400 {
        format!("{}d {}h", secs / 86_400, secs % 86_400 / 3600)
    } else if secs >= 3600 {
        format!("{}h {}m", secs / 3600, secs % 3600 / 60)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    };
    if offset < 0 {
        format!("{span} ahead of")
    } else {
        format!("{span} behind")
    }
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    /// The member's signed send time.
    sent_at: Ts,
    /// This node's monotonic time when it arrived.
    received: Duration,
}

/// The latest clock sample from each member, in memory only: a sample
/// from a past run says nothing about this clock now.
#[derive(Debug, Default, Clone)]
pub struct ClockSamples {
    latest: BTreeMap<MemberId, Sample>,
}

impl ClockSamples {
    /// A presence signed by `peer` at `sent_at` arrived at monotonic time
    /// `mono_now`. The caller has checked the signature and that `peer` is
    /// a current member. A sample older (by its send time) than a fresh
    /// one already held is a replay or a late delivery and is dropped: it
    /// could only make this clock look ahead.
    pub fn record(&mut self, peer: MemberId, sent_at: Ts, mono_now: Duration) {
        if let Some(held) = self.latest.get(&peer) {
            let fresh = mono_now.saturating_sub(held.received) <= SAMPLE_MAX_AGE;
            if fresh && sent_at < held.sent_at {
                return;
            }
        }
        self.latest.insert(
            peer,
            Sample {
                sent_at,
                received: mono_now,
            },
        );
    }

    /// Drop samples of anyone no longer a member.
    pub fn retain_members(&mut self, members: &[MemberId]) {
        self.latest.retain(|m, _| members.contains(m));
    }

    /// The estimate at wall time `wall_now` and monotonic time `mono_now`,
    /// from the fresh samples of `others` (the current members but this
    /// node). Each sample is carried forward on the monotonic clock, so a
    /// jump of the wall clock since it arrived shows at once.
    pub fn estimate(&self, others: &[MemberId], wall_now: Ts, mono_now: Duration) -> Estimate {
        let need = min_peers(others.len());
        let mut offsets: Vec<i64> = others
            .iter()
            .filter_map(|m| self.latest.get(m))
            .filter_map(|s| {
                let age = mono_now.saturating_sub(s.received);
                (age <= SAMPLE_MAX_AGE).then(|| {
                    let age = i64::try_from(age.as_secs()).unwrap_or(i64::MAX);
                    s.sent_at.saturating_add(age).saturating_sub(wall_now)
                })
            })
            .collect();
        let peers = offsets.len();
        if peers < need {
            return Estimate::TooFew { peers, need };
        }
        let offset = median(&mut offsets);
        if offset.unsigned_abs() > CLOCK_TOLERANCE_SECS.unsigned_abs() {
            Estimate::Skewed { offset, peers }
        } else {
            Estimate::Within { offset, peers }
        }
    }
}

/// The median; of an even count, whichever middle value is further from
/// zero, so one member out of two can't hide a skew the other shows.
fn median(v: &mut [i64]) -> i64 {
    v.sort_unstable();
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        let (a, b) = (v[n / 2 - 1], v[n / 2]);
        if a.unsigned_abs() >= b.unsigned_abs() {
            a
        } else {
            b
        }
    }
}

/// This node's wall clock in Unix seconds, as the idle timeout reads it.
/// In a build with the `idle-test-hooks` feature (never the RPM),
/// `PEERDUP_TEST_CLOCK_OFFSET=<seconds>` shifts it, so
/// `tests/e2e-idle.sh` can run an Owner with a fast clock.
pub fn wall_now() -> Ts {
    let now = chrono::Utc::now().timestamp();
    #[cfg(feature = "idle-test-hooks")]
    {
        if let Some(shift) = test_clock_offset() {
            return now.saturating_add(shift);
        }
    }
    now
}

/// `PEERDUP_TEST_CLOCK_OFFSET`, in a test build only.
#[cfg(feature = "idle-test-hooks")]
pub fn test_clock_offset() -> Option<i64> {
    std::env::var("PEERDUP_TEST_CLOCK_OFFSET")
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Ts = 1_800_000_000;
    const MIN: i64 = 60;
    const HOUR: i64 = 3600;

    fn id(n: u8) -> MemberId {
        MemberId([n; 32])
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// Samples taken at monotonic time 1000 s, `offsets[i]` for member i+1.
    fn samples(offsets: &[i64]) -> (ClockSamples, Vec<MemberId>) {
        let mut c = ClockSamples::default();
        let mut ids = Vec::new();
        for (i, off) in offsets.iter().enumerate() {
            let m = id(i as u8 + 1);
            c.record(m, NOW + off, secs(1000));
            ids.push(m);
        }
        (c, ids)
    }

    #[test]
    fn the_estimate_is_the_median_over_members() {
        // One member with a wild clock doesn't sway three.
        let (c, ids) = samples(&[-5, 3, 400 * 86_400]);
        assert_eq!(
            c.estimate(&ids, NOW, secs(1000)),
            Estimate::Within {
                offset: 3,
                peers: 3
            }
        );
        // This clock is three hours ahead: every member looks behind.
        let (c, ids) = samples(&[-3 * HOUR, -3 * HOUR + 2, -3 * HOUR - 4]);
        assert_eq!(
            c.estimate(&ids, NOW, secs(1000)),
            Estimate::Skewed {
                offset: -3 * HOUR,
                peers: 3
            }
        );
        // Of two, the one further from zero: a single member can't hide
        // what the other shows.
        let (c, ids) = samples(&[0, -3 * HOUR]);
        assert_eq!(c.estimate(&ids, NOW, secs(1000)).offset(), Some(-3 * HOUR));
        let (c, ids) = samples(&[20 * MIN, 1]);
        assert_eq!(c.estimate(&ids, NOW, secs(1000)).offset(), Some(20 * MIN));
    }

    #[test]
    fn the_tolerance_is_ten_minutes_either_way() {
        for (off, skewed) in [
            (10 * MIN, false),
            (-10 * MIN, false),
            (10 * MIN + 1, true),
            (-10 * MIN - 1, true),
        ] {
            let (c, ids) = samples(&[off]);
            let e = c.estimate(&ids, NOW, secs(1000));
            assert_eq!(matches!(e, Estimate::Skewed { .. }), skewed, "{off}: {e:?}");
        }
    }

    #[test]
    fn each_member_counts_once_with_its_latest_sample() {
        let mut c = ClockSamples::default();
        let (a, b) = (id(1), id(2));
        // A's clock was 2h behind, then fixed: its latest sample counts.
        c.record(a, NOW - 2 * HOUR, secs(100));
        c.record(a, NOW + 30, secs(130));
        c.record(b, NOW + 30, secs(130));
        assert_eq!(
            c.estimate(&[a, b], NOW + 30, secs(130)),
            Estimate::Within {
                offset: 0,
                peers: 2
            }
        );
        // A replayed (or late) presence with an older send time is dropped.
        c.record(a, NOW - 5 * HOUR, secs(140));
        c.record(b, NOW - 5 * HOUR, secs(140));
        assert_eq!(
            c.estimate(&[a, b], NOW + 40, secs(140)).offset(),
            Some(0),
            "replays don't move it"
        );
        // Once the held sample is stale, a lower send time is taken again:
        // a member whose fast clock was fixed isn't stuck.
        let later = secs(140) + SAMPLE_MAX_AGE + secs(1);
        c.record(a, NOW, later);
        assert_eq!(c.latest[&a].sent_at, NOW);
    }

    #[test]
    fn samples_of_non_members_and_this_node_are_ignored() {
        let (c, _) = samples(&[-3 * HOUR, -3 * HOUR, 0]);
        // Members 1 and 2 left; only 3 is still a member besides us.
        assert_eq!(
            c.estimate(&[id(3)], NOW, secs(1000)),
            Estimate::Within {
                offset: 0,
                peers: 1
            }
        );
        let mut c = c;
        c.retain_members(&[id(3)]);
        assert_eq!(c.latest.len(), 1);
        // A member with no sample yet counts toward the need, not the
        // estimate.
        assert_eq!(
            c.estimate(&[id(3), id(4), id(5)], NOW, secs(1000)),
            Estimate::TooFew { peers: 1, need: 2 }
        );
    }

    #[test]
    fn too_few_samples_means_no_estimate() {
        assert_eq!(min_peers(0), 1);
        assert_eq!(min_peers(1), 1);
        assert_eq!(min_peers(2), 1);
        assert_eq!(min_peers(3), 2);
        assert_eq!(min_peers(50), 2);
        let c = ClockSamples::default();
        assert_eq!(
            c.estimate(&[], NOW, secs(1)),
            Estimate::TooFew { peers: 0, need: 1 }
        );
        assert_eq!(
            c.estimate(&[id(1), id(2)], NOW, secs(1)),
            Estimate::TooFew { peers: 0, need: 1 }
        );
        let (c, ids) = samples(&[0, 0, 0]);
        assert_eq!(
            c.estimate(&ids[..1], NOW, secs(1000)),
            Estimate::Within {
                offset: 0,
                peers: 1
            }
        );
        // Stale samples don't count.
        let late = secs(1000) + SAMPLE_MAX_AGE + secs(1);
        assert_eq!(
            c.estimate(&ids, NOW + 901, late),
            Estimate::TooFew { peers: 0, need: 2 }
        );
    }

    #[test]
    fn a_wall_clock_jump_shows_at_once() {
        let (c, ids) = samples(&[0, 0, 0]);
        // 60 s later on the monotonic clock, the wall clock reads a year
        // ahead: the samples, carried forward, say so.
        let e = c.estimate(&ids, NOW + 365 * 86_400, secs(1060));
        assert_eq!(e.offset(), Some(60 - 365 * 86_400));
        assert!(matches!(e, Estimate::Skewed { .. }));
        // Without a jump they stay in step.
        assert_eq!(c.estimate(&ids, NOW + 60, secs(1060)).offset(), Some(0));
    }

    #[test]
    fn estimates_survive_the_wire_and_read_well() {
        for e in [
            Estimate::Within {
                offset: -4,
                peers: 2,
            },
            Estimate::Skewed {
                offset: -3 * HOUR,
                peers: 3,
            },
            Estimate::TooFew { peers: 1, need: 2 },
        ] {
            assert_eq!(Estimate::from_wire(&e.to_wire()).unwrap(), e);
        }
        assert!(Estimate::from_wire(&("late".into(), 0, 0, 0)).is_err());
        assert_eq!(describe_offset(-3 * HOUR - 5 * MIN), "3h 5m ahead of");
        assert_eq!(describe_offset(12 * MIN), "12m behind");
        assert_eq!(describe_offset(-(2 * 86_400 + 3 * HOUR)), "2d 3h ahead of");
        assert_eq!(describe_offset(-40), "40s ahead of");
    }
}
