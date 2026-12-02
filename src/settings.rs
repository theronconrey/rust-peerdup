// SPDX-License-Identifier: MIT
//! Share settings: values an Owner sets for the whole share. Today that
//! is only the idle timeout (`share-add --idle-timeout`, `share-set`).
//!
//! The settings travel as one record signed by an Owner over the share's
//! group id ([`SignedSettings`]). Every member re-sends the record it holds
//! on each announce tick (wire v5, `ShareMsg::Settings`), keeps it in
//! `<share>/settings.bin`, and an invite ticket carries it, so a joiner
//! sees it before joining. Last writer wins, ordered by `(counter,
//! author)`. A record is accepted only if its author is a current Owner
//! when it arrives (INTEGRATION_NOTES.md, "Idle members").

use crate::auth::{AuthRole, AuthState, MemberId, SIGNATURE_LEN};
use anyhow::{anyhow, Context, Result};
use p2panda_core::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Domain tag of the signed bytes; bump it if their layout changes.
const DOMAIN: &[u8] = b"peerdup-share-settings-v1";

pub const DAY: u64 = 24 * 60 * 60;

/// The shortest idle timeout: a week, so a member away for a long weekend
/// or a short trip isn't removed.
pub const MIN_IDLE_TIMEOUT: u64 = 7 * DAY;

/// The longest idle timeout, ten years: keeps the arithmetic far from
/// overflow.
pub const MAX_IDLE_TIMEOUT: u64 = 10 * 365 * DAY;

/// Largest settings counter accepted, as for clock values
/// (`announce::MAX_CLOCK_VALUE`).
pub const MAX_COUNTER: u64 = 1 << 40;

/// Largest `settings.bin` read; a record is about 120 bytes.
const MAX_SETTINGS_BYTES: usize = 4096;

/// How often and how soon the idle timeout acts. `PRODUCTION` everywhere
/// but in a test build (below).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Shortest idle timeout `share-set` accepts, in seconds.
    pub min_timeout: u64,
    /// Shortest `share-prune --idle`, in seconds.
    pub min_prune: u64,
    /// How much longer than the timeout an Owner other than the
    /// designated one waits before it removes a member itself, in seconds.
    pub owner_grace: u64,
    /// How often an Owner's daemon looks for idle members.
    pub check_every: Duration,
    /// How long a daemon runs before it removes anyone: long enough to
    /// hear several presence messages from every member online.
    pub warmup: Duration,
    /// How often a daemon sends its presence (and last-seen view).
    pub presence_every: Duration,
    /// How often `last_seen.json` is written.
    pub save_every: Duration,
    /// Last-seen times are sent rounded down to this many seconds.
    pub view_granularity: i64,
    /// Durations may be given in seconds (`45s`).
    pub seconds_unit: bool,
}

pub const PRODUCTION: Timing = Timing {
    min_timeout: MIN_IDLE_TIMEOUT,
    min_prune: DAY,
    owner_grace: DAY,
    check_every: Duration::from_secs(60 * 60),
    warmup: Duration::from_secs(5 * 60),
    presence_every: Duration::from_secs(60),
    save_every: Duration::from_secs(60),
    view_granularity: 60 * 60,
    seconds_unit: false,
};

/// Only in a build with the `idle-test-hooks` feature (never the RPM),
/// and only with `PEERDUP_TEST_IDLE_UNIT=seconds`: lets
/// `tests/e2e-idle.sh` run in minutes.
#[cfg(feature = "idle-test-hooks")]
pub const TEST_SECONDS: Timing = Timing {
    min_timeout: 20,
    min_prune: 1,
    owner_grace: 30,
    check_every: Duration::from_secs(2),
    warmup: Duration::from_secs(15),
    presence_every: Duration::from_secs(10),
    save_every: Duration::from_secs(5),
    view_granularity: 1,
    seconds_unit: true,
};

/// The timing in effect for this process.
pub fn timing() -> Timing {
    #[cfg(feature = "idle-test-hooks")]
    {
        if std::env::var("PEERDUP_TEST_IDLE_UNIT").as_deref() == Ok("seconds") {
            return TEST_SECONDS;
        }
    }
    PRODUCTION
}

/// Parse a duration: a whole number and a unit, `d` (days), `w` (weeks),
/// `m` (months of 30 days) or `y` (years of 365 days); `s` (seconds) only
/// with test timing. Returns seconds.
pub fn parse_duration(s: &str, t: &Timing) -> Result<u64> {
    let s = s.trim();
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| anyhow!("{s:?} has no unit; write it like 30d, 12w or 6m"))?;
    let (num, unit) = s.split_at(split);
    if num.is_empty() {
        return Err(anyhow!(
            "{s:?} doesn't start with a number; write it like 30d"
        ));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow!("{s:?}: the number is too large"))?;
    let per = match unit.to_ascii_lowercase().as_str() {
        "d" => DAY,
        "w" => 7 * DAY,
        "m" => 30 * DAY,
        "y" => 365 * DAY,
        "s" if t.seconds_unit => 1,
        _ => {
            return Err(anyhow!(
                "{s:?}: unknown unit {unit:?}; use d (days), w (weeks), m (30 days) or y (365 days)"
            ))
        }
    };
    n.checked_mul(per)
        .ok_or_else(|| anyhow!("{s:?} is too long"))
}

/// Parse an idle timeout: a duration of at least `t.min_timeout`, or `off`.
pub fn parse_idle_timeout(s: &str, t: &Timing) -> Result<Option<u64>> {
    if s.trim().eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let secs = parse_duration(s, t)?;
    check_idle_timeout(secs, t)?;
    Ok(Some(secs))
}

/// Parse `share-prune --idle`: a duration of at least `t.min_prune`.
pub fn parse_prune_idle(s: &str, t: &Timing) -> Result<u64> {
    let secs = parse_duration(s, t)?;
    if secs < t.min_prune {
        return Err(anyhow!(
            "--idle must be at least {}",
            format_duration(t.min_prune)
        ));
    }
    if secs > MAX_IDLE_TIMEOUT {
        return Err(anyhow!(
            "--idle must be at most {}",
            format_duration(MAX_IDLE_TIMEOUT)
        ));
    }
    Ok(secs)
}

/// An idle timeout must lie between `t.min_timeout` and
/// `MAX_IDLE_TIMEOUT`.
pub fn check_idle_timeout(secs: u64, t: &Timing) -> Result<()> {
    if secs < t.min_timeout {
        return Err(anyhow!(
            "the idle timeout must be at least {} (got {})",
            format_duration(t.min_timeout),
            format_duration(secs)
        ));
    }
    if secs > MAX_IDLE_TIMEOUT {
        return Err(anyhow!(
            "the idle timeout must be at most {} (got {})",
            format_duration(MAX_IDLE_TIMEOUT),
            format_duration(secs)
        ));
    }
    Ok(())
}

/// `30d` for whole days, `45s` otherwise (test timing).
pub fn format_duration(secs: u64) -> String {
    if secs >= DAY && secs.is_multiple_of(DAY) {
        format!("{}d", secs / DAY)
    } else {
        format!("{secs}s")
    }
}

/// An idle timeout for people: `30d` or `off`.
pub fn describe(idle_timeout: Option<u64>) -> String {
    idle_timeout.map_or_else(|| "off".to_string(), format_duration)
}

/// The share's settings, signed by the Owner who set them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SignedSettings {
    /// Raised by one on every change; with `author`, orders the records.
    pub counter: u64,
    /// The Owner who signed this record.
    pub author: MemberId,
    /// Members not seen for longer than this many seconds are removed;
    /// `None` is off.
    pub idle_timeout_secs: Option<u64>,
    #[serde(with = "crate::auth::serde_bytes_64")]
    pub signature: [u8; SIGNATURE_LEN],
}

fn signed_bytes(group: &MemberId, counter: u64, author: &MemberId, idle: Option<u64>) -> Vec<u8> {
    bincode::serde::encode_to_vec(
        (DOMAIN, group, counter, author, idle),
        bincode::config::standard(),
    )
    .expect("encoding in-memory settings never fails")
}

impl SignedSettings {
    pub fn sign(
        identity: &SigningKey,
        group: MemberId,
        counter: u64,
        idle_timeout_secs: Option<u64>,
    ) -> Self {
        let author = MemberId(*identity.verifying_key().as_bytes());
        let signature = identity
            .sign(&signed_bytes(&group, counter, &author, idle_timeout_secs))
            .to_bytes();
        SignedSettings {
            counter,
            author,
            idle_timeout_secs,
            signature,
        }
    }

    /// The signature (bound to `group`) and the bounds. Whether the author
    /// may set the share's settings is `accept`'s question.
    pub fn verify(&self, group: MemberId) -> Result<()> {
        if self.counter == 0 || self.counter > MAX_COUNTER {
            return Err(anyhow!(
                "settings counter {} is outside 1..={MAX_COUNTER}",
                self.counter
            ));
        }
        if let Some(secs) = self.idle_timeout_secs {
            check_idle_timeout(secs, &timing())?;
        }
        let key = VerifyingKey::from_bytes(&self.author.0)
            .map_err(|e| anyhow!("bad settings author key: {e:?}"))?;
        let signature = Signature::from_bytes(&self.signature);
        let bytes = signed_bytes(&group, self.counter, &self.author, self.idle_timeout_secs);
        if !key.verify(&bytes, &signature) {
            return Err(anyhow!("settings signature does not verify"));
        }
        Ok(())
    }

    fn rank(&self) -> (u64, MemberId) {
        (self.counter, self.author)
    }
}

/// Whether `incoming` replaces `held`. An error if it doesn't verify or
/// its author isn't a current Owner in `auth` (the receiver's own view at
/// receipt). Otherwise it replaces a record it ranks above by `(counter,
/// author)`, and also one whose author is no longer an Owner: such a
/// record stays in force where it was accepted, but nobody who hasn't
/// accepted it yet would, so any current Owner's record takes over.
pub fn accept(
    held: Option<&SignedSettings>,
    incoming: &SignedSettings,
    auth: &AuthState,
    group: MemberId,
) -> Result<bool> {
    incoming.verify(group)?;
    if auth.role_of(group, incoming.author) != Some(AuthRole::Owner) {
        return Err(anyhow!(
            "share settings signed by {}, who is not an Owner of the share",
            incoming.author.to_hex()
        ));
    }
    Ok(match held {
        None => true,
        Some(h) if h == incoming => false,
        Some(h) => {
            incoming.rank() > h.rank() || auth.role_of(group, h.author) != Some(AuthRole::Owner)
        }
    })
}

/// A new record setting the idle timeout, signed by `identity`, which must
/// be an Owner. Its counter is one above `held`'s.
pub fn set_idle_timeout(
    auth: &AuthState,
    group: MemberId,
    identity: &SigningKey,
    held: Option<&SignedSettings>,
    idle_timeout_secs: Option<u64>,
) -> Result<SignedSettings> {
    let me = MemberId(*identity.verifying_key().as_bytes());
    if auth.role_of(group, me) != Some(AuthRole::Owner) {
        return Err(anyhow!(
            "only an Owner of this share can change its settings"
        ));
    }
    if let Some(secs) = idle_timeout_secs {
        check_idle_timeout(secs, &timing())?;
    }
    let counter = held.map_or(1, |h| h.counter + 1);
    if counter > MAX_COUNTER {
        return Err(anyhow!("the share's settings counter is used up"));
    }
    Ok(SignedSettings::sign(
        identity,
        group,
        counter,
        idle_timeout_secs,
    ))
}

/// `held` signed again by `identity` (with the next counter and the same
/// value) if its author is no longer an Owner and `identity` is one: a
/// joiner, or a member that missed the record, would refuse it. `None`
/// when nothing needs doing.
pub fn resign_if_stale(
    held: Option<&SignedSettings>,
    auth: &AuthState,
    group: MemberId,
    identity: &SigningKey,
) -> Option<SignedSettings> {
    let h = held?;
    if auth.role_of(group, h.author) == Some(AuthRole::Owner) {
        return None;
    }
    let me = MemberId(*identity.verifying_key().as_bytes());
    if auth.role_of(group, me) != Some(AuthRole::Owner) || h.counter >= MAX_COUNTER {
        return None;
    }
    Some(SignedSettings::sign(
        identity,
        group,
        h.counter + 1,
        h.idle_timeout_secs,
    ))
}

pub fn path(data_dir: &Path, share_id: &str) -> PathBuf {
    crate::data_dir::shares_dir(data_dir)
        .join(share_id)
        .join("settings.bin")
}

/// The share's settings record, or `None` if it has none (the defaults:
/// no idle timeout). Its signature is checked again.
pub fn load(data_dir: &Path, share_id: &str) -> Result<Option<SignedSettings>> {
    let p = path(data_dir, share_id);
    if !p.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&p).with_context(|| format!("reading {p:?}"))?;
    if bytes.len() > MAX_SETTINGS_BYTES {
        return Err(anyhow!("{p:?} is {} bytes, too large", bytes.len()));
    }
    let (s, _): (SignedSettings, _) = bincode::serde::decode_from_slice(
        &bytes,
        bincode::config::standard().with_limit::<MAX_SETTINGS_BYTES>(),
    )
    .with_context(|| format!("decoding {p:?}"))?;
    s.verify(crate::auth::group_id_for(share_id))
        .with_context(|| format!("checking {p:?}"))?;
    Ok(Some(s))
}

/// Write the share's settings record (atomically, 0600).
pub fn save(data_dir: &Path, share_id: &str, s: &SignedSettings) -> Result<()> {
    let p = path(data_dir, share_id);
    let bytes = bincode::serde::encode_to_vec(s, bincode::config::standard())
        .context("encoding share settings")?;
    crate::data_dir::write_private_atomic(&p, &bytes).with_context(|| format!("writing {p:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::group_id_for;

    fn me(k: &SigningKey) -> MemberId {
        MemberId(*k.verifying_key().as_bytes())
    }

    #[test]
    fn durations_parse_with_a_unit() {
        let t = PRODUCTION;
        assert_eq!(parse_duration("30d", &t).unwrap(), 30 * DAY);
        assert_eq!(parse_duration("12w", &t).unwrap(), 84 * DAY);
        assert_eq!(parse_duration("6m", &t).unwrap(), 180 * DAY);
        assert_eq!(parse_duration("1y", &t).unwrap(), 365 * DAY);
        assert_eq!(parse_duration(" 2W ", &t).unwrap(), 14 * DAY);
        for bad in ["", "30", "d", "30x", "3.5d", "-3d", "30 d", "30days"] {
            assert!(parse_duration(bad, &t).is_err(), "{bad:?} parsed");
        }
        assert!(parse_duration("99999999999999999999d", &t).is_err());
        assert!(parse_duration("999999999999999w", &t).is_err());
        // Seconds only with test timing.
        assert!(parse_duration("45s", &t).is_err());
        let test = Timing {
            seconds_unit: true,
            ..PRODUCTION
        };
        assert_eq!(parse_duration("45s", &test).unwrap(), 45);
    }

    #[test]
    fn the_idle_timeout_is_a_week_or_more_or_off() {
        let t = PRODUCTION;
        assert_eq!(parse_idle_timeout("off", &t).unwrap(), None);
        assert_eq!(parse_idle_timeout("OFF", &t).unwrap(), None);
        assert_eq!(parse_idle_timeout("7d", &t).unwrap(), Some(7 * DAY));
        assert_eq!(parse_idle_timeout("1w", &t).unwrap(), Some(7 * DAY));
        let err = parse_idle_timeout("6d", &t).unwrap_err().to_string();
        assert!(err.contains("at least 7d"), "{err}");
        assert!(parse_idle_timeout("11y", &t).is_err());
        assert_eq!(
            parse_idle_timeout("10y", &t).unwrap(),
            Some(MAX_IDLE_TIMEOUT)
        );
        // share-prune may go down to a day.
        assert_eq!(parse_prune_idle("1d", &t).unwrap(), DAY);
        assert!(parse_prune_idle("0d", &t).is_err());
        assert_eq!(format_duration(30 * DAY), "30d");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(describe(None), "off");
        assert_eq!(describe(Some(14 * DAY)), "14d");
    }

    #[test]
    fn the_shipped_timing_is_production_without_the_test_feature() {
        // The env var is ignored unless the binary was built with the
        // idle-test-hooks feature (the RPM never is).
        if cfg!(not(feature = "idle-test-hooks")) {
            assert_eq!(timing(), PRODUCTION);
        }
    }

    struct Share {
        group: MemberId,
        state: AuthState,
        a: SigningKey,
        b: SigningKey,
        w: SigningKey,
    }

    /// Owners A and B, Writer W.
    fn share() -> Share {
        let (a, b, w) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        let group = group_id_for("settings-test");
        let mut state = AuthState::empty_for(group);
        state.create_group(&a, group).unwrap();
        state
            .add_member(&a, group, me(&b), AuthRole::Owner)
            .unwrap();
        state
            .add_member(&a, group, me(&w), AuthRole::Writer)
            .unwrap();
        Share {
            group,
            state,
            a,
            b,
            w,
        }
    }

    #[test]
    fn last_writer_wins_by_counter_then_author() {
        let s = share();
        let a1 = SignedSettings::sign(&s.a, s.group, 1, Some(30 * DAY));
        let b1 = SignedSettings::sign(&s.b, s.group, 1, Some(60 * DAY));
        let a2 = SignedSettings::sign(&s.a, s.group, 2, None);
        assert!(accept(None, &a1, &s.state, s.group).unwrap());
        assert!(!accept(Some(&a1), &a1, &s.state, s.group).unwrap());
        // Same counter: the higher author id wins, on every node.
        let (hi, lo) = if me(&s.a) > me(&s.b) {
            (&a1, &b1)
        } else {
            (&b1, &a1)
        };
        assert!(accept(Some(lo), hi, &s.state, s.group).unwrap());
        assert!(!accept(Some(hi), lo, &s.state, s.group).unwrap());
        // A higher counter wins whoever signed it.
        assert!(accept(Some(&b1), &a2, &s.state, s.group).unwrap());
        assert!(!accept(Some(&a2), &b1, &s.state, s.group).unwrap());
        // set_idle_timeout counts up from what it replaces.
        let next = set_idle_timeout(&s.state, s.group, &s.b, Some(&a2), Some(14 * DAY)).unwrap();
        assert_eq!(next.counter, 3);
        assert!(accept(Some(&a2), &next, &s.state, s.group).unwrap());
    }

    #[test]
    fn only_owners_set_the_share_settings() {
        let s = share();
        let w1 = SignedSettings::sign(&s.w, s.group, 1, Some(30 * DAY));
        let err = accept(None, &w1, &s.state, s.group)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not an Owner"), "{err}");
        let stranger = SigningKey::generate();
        let x = SignedSettings::sign(&stranger, s.group, 9, None);
        assert!(accept(None, &x, &s.state, s.group).is_err());
        let err = set_idle_timeout(&s.state, s.group, &s.w, None, Some(30 * DAY))
            .unwrap_err()
            .to_string();
        assert!(err.contains("only an Owner"), "{err}");
        // Below the minimum, even from an Owner.
        assert!(set_idle_timeout(&s.state, s.group, &s.a, None, Some(DAY)).is_err());
        let short = SignedSettings::sign(&s.a, s.group, 1, Some(DAY));
        assert!(accept(None, &short, &s.state, s.group).is_err());
    }

    #[test]
    fn tampered_or_another_shares_settings_are_refused() {
        let s = share();
        let mut a1 = SignedSettings::sign(&s.a, s.group, 1, Some(30 * DAY));
        let other = group_id_for("another-share");
        assert!(accept(None, &a1, &s.state, other).is_err());
        a1.idle_timeout_secs = Some(300 * DAY);
        assert!(accept(None, &a1, &s.state, s.group).is_err());
        let zero = SignedSettings::sign(&s.a, s.group, 0, None);
        assert!(accept(None, &zero, &s.state, s.group).is_err());
        let huge = SignedSettings::sign(&s.a, s.group, MAX_COUNTER + 1, None);
        assert!(accept(None, &huge, &s.state, s.group).is_err());
    }

    #[test]
    fn a_removed_owners_record_gives_way_and_is_signed_again() {
        let mut s = share();
        let a5 = SignedSettings::sign(&s.a, s.group, 5, Some(30 * DAY));
        assert!(accept(None, &a5, &s.state, s.group).unwrap());
        assert!(resign_if_stale(Some(&a5), &s.state, s.group, &s.b).is_none());
        let a_id = me(&s.a);
        s.state.remove_member(&s.b, s.group, a_id).unwrap();
        // A's record is no longer accepted anywhere new...
        assert!(accept(None, &a5, &s.state, s.group).is_err());
        // ...and any current Owner's record replaces it, whatever its rank.
        let b1 = SignedSettings::sign(&s.b, s.group, 1, None);
        assert!(accept(Some(&a5), &b1, &s.state, s.group).unwrap());
        // The Owner signs the same value again, with the next counter.
        let again = resign_if_stale(Some(&a5), &s.state, s.group, &s.b).unwrap();
        assert_eq!(again.counter, 6);
        assert_eq!(again.author, me(&s.b));
        assert_eq!(again.idle_timeout_secs, Some(30 * DAY));
        assert!(accept(Some(&a5), &again, &s.state, s.group).unwrap());
        // A non-Owner can't.
        assert!(resign_if_stale(Some(&a5), &s.state, s.group, &s.w).is_none());
    }

    #[test]
    fn settings_persist_and_reload() {
        let dir = std::env::temp_dir().join(format!("peerdup-set-{:016x}", rand::random::<u64>()));
        let id = "0123456789abcdef";
        std::fs::create_dir_all(crate::data_dir::shares_dir(&dir).join(id)).unwrap();
        assert_eq!(load(&dir, id).unwrap(), None);
        let k = SigningKey::generate();
        let rec = SignedSettings::sign(&k, group_id_for(id), 3, Some(30 * DAY));
        save(&dir, id, &rec).unwrap();
        assert_eq!(load(&dir, id).unwrap(), Some(rec));
        // A record for another share doesn't load here.
        let wrong = SignedSettings::sign(&k, group_id_for("fedcba9876543210"), 3, None);
        save(&dir, id, &wrong).unwrap();
        assert!(load(&dir, id).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
