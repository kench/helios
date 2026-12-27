//! The encoder's bitrate cap from the uplinks' shaping (LLD 3, section 11.11.7): an srtla
//! stream whose bonded uplinks are all shaped sends at most 85% of the sum of their current
//! rates, so its encoder follows an automatic rate down rather than losing packets in Helios's
//! queue. The cap is the video's, so the audio's bitrate comes off it first: at a single
//! uplink's lowest rates, 128 kbit/s of AAC is most of what's left. `helios net routes` writes each uplink's applied rate to its status file
//! (`/run/helios-routes/shaping.json`).
//!
//! - Never a raise: the cap only lowers the stream's own bitrate (the profile's or a command's).
//! - An encoder that takes a new range on SIGHUP (belacoder, ceracoder) follows a move of 5% or
//!   more, at most once a second.
//! - ffmpeg restarts for a new bitrate (a few seconds without picture), so it moves slowly: down
//!   once the cap has been 15% or more below its bitrate for 10 s, up once it has been above
//!   for 60 s, by at most a quarter at a time, and not within a minute of the last move.

use std::time::{Duration, Instant};

use serde_json::{Map, Value};

/// The share of the bond's rates the stream may use: room for SRT's and MPEG-TS's overhead and
/// SRT's retransmissions. Above the 75% at which the controller raises a busy link's rate, so a
/// capped stream still lets the rate, and then the cap, climb back.
pub(crate) const SHARE_PERCENT: u64 = 85;
/// The audio's bitrate, kbit/s: Helios encodes AAC at 128 kbit/s (ffmpeg's `-b:a 128k`,
/// belacoder's `voaacenc bitrate=128000`); a copied track is taken to be the same.
pub(crate) const AUDIO_KBPS: u32 = 128;
/// The lowest cap: some picture, however little room the audio leaves.
pub(crate) const MIN_VIDEO_KBPS: u32 = 100;
/// How often a reloading encoder's cap may move.
const RELOAD_EVERY: Duration = Duration::from_secs(1);
/// How long ffmpeg's cap must be well below its bitrate before it restarts lower.
const FFMPEG_DOWN_AFTER: Duration = Duration::from_secs(10);
/// How long ffmpeg's cap must be above its bitrate before it restarts higher, and the least
/// time between restarts for the cap.
const FFMPEG_UP_AFTER: Duration = Duration::from_secs(60);

/// The video's cap for a stream bonding `bond` (interfaces) at `bitrate_kbps` with `audio_kbps`
/// of audio, from `status` (by interface, `{state, rate_kbps}`): 85% of the bond's rates, less
/// the audio, when every one is applied with a rate, if that's below the bitrate; at least
/// [`MIN_VIDEO_KBPS`]. `None` with no bond or an unshaped uplink in it, whose capacity is
/// unknown.
pub(crate) fn target(
    status: &Map<String, Value>,
    bond: &[String],
    bitrate_kbps: u32,
    audio_kbps: u32,
) -> Option<u32> {
    if bond.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    for interface in bond {
        let applied = status.get(interface)?;
        if applied.get("state").and_then(Value::as_str) != Some("applied") {
            return None;
        }
        total += applied.get("rate_kbps").and_then(Value::as_u64)?;
    }
    let cap = u32::try_from(total * SHARE_PERCENT / 100)
        .unwrap_or(u32::MAX)
        .saturating_sub(audio_kbps)
        .max(MIN_VIDEO_KBPS);
    (cap < bitrate_kbps).then_some(cap)
}

/// When a stream's cap moves.
#[derive(Debug, Clone, Default)]
pub(crate) struct Follow {
    /// Since when ffmpeg's cap has wanted to go down (`true`) or up.
    pending: Option<(bool, Instant)>,
    moved_at: Option<Instant>,
}

impl Follow {
    /// The cap to set now, if it should move: from `current` towards `target` (both `None` for
    /// none), for a stream at `bitrate_kbps` whose encoder `reloads` or restarts.
    pub(crate) fn decide(
        &mut self,
        current: Option<u32>,
        target: Option<u32>,
        bitrate_kbps: u32,
        reloads: bool,
        now: Instant,
    ) -> Option<Option<u32>> {
        let from = u64::from(current.unwrap_or(bitrate_kbps));
        let to = u64::from(target.unwrap_or(bitrate_kbps));
        if current == target || from == to {
            self.pending = None;
            return None;
        }
        let moved_at = self.moved_at;
        let since_move =
            |after: Duration| moved_at.is_none_or(|at| now.duration_since(at) >= after);
        let decision = if reloads {
            // Smaller moves than 5% aren't worth a reload, but going back to no cap always is:
            // else a cap just below the bitrate would stay for good.
            ((target.is_none() || from.abs_diff(to) * 20 >= from) && since_move(RELOAD_EVERY))
                .then_some(target)
        } else if to * 100 <= from * 85 {
            let since = self.since(true, now);
            (now.duration_since(since) >= FFMPEG_DOWN_AFTER).then_some(target)
        } else if to > from {
            let since = self.since(false, now);
            let step = to.min(from + from / 4);
            let next = u32::try_from(step).ok().filter(|kbps| *kbps < bitrate_kbps);
            (now.duration_since(since) >= FFMPEG_UP_AFTER && since_move(FFMPEG_UP_AFTER))
                .then_some(next)
        } else {
            // A little below: not worth a restart.
            self.pending = None;
            None
        };
        if decision.is_some() {
            self.pending = None;
            self.moved_at = Some(now);
        }
        decision
    }

    /// Since when the cap has wanted to move this way.
    fn since(&mut self, down: bool, now: Instant) -> Instant {
        match self.pending {
            Some((way, since)) if way == down => since,
            _ => {
                self.pending = Some((down, now));
                now
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{AUDIO_KBPS, Follow, MIN_VIDEO_KBPS, target};

    #[test]
    fn the_cap_is_85_percent_of_a_fully_shaped_bond() {
        let status = json!({
            "wwan0": {"state": "applied", "rate_kbps": 3000},
            "usb0": {"state": "applied", "rate_kbps": 1000},
            "eth0": {"state": "foreign_qdisc", "error": "cake is already the root qdisc"},
        });
        let status = status.as_object().cloned().unwrap_or_default();
        let bond = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            target(&status, &bond(&["wwan0", "usb0"]), 6000, 0),
            Some(3400)
        );
        // Not a raise.
        assert_eq!(target(&status, &bond(&["wwan0", "usb0"]), 3000, 0), None);
        // An unshaped or unknown uplink in the bond: no cap.
        assert_eq!(target(&status, &bond(&["wwan0", "eth0"]), 6000, 0), None);
        assert_eq!(target(&status, &bond(&["wwan0", "wlan0"]), 6000, 0), None);
        assert_eq!(target(&status, &[], 6000, 0), None);
        // An older helios-routes, with no rates: no cap.
        let old = json!({"wwan0": {"state": "applied"}});
        let old = old.as_object().cloned().unwrap_or_default();
        assert_eq!(target(&old, &bond(&["wwan0"]), 6000, 0), None);
    }

    #[test]
    fn the_audio_comes_off_the_cap() {
        let status = json!({
            "eth0": {"state": "applied", "rate_kbps": 500},
            "wwan0": {"state": "applied", "rate_kbps": 100},
        });
        let status = status.as_object().cloned().unwrap_or_default();
        let bond = |name: &str| vec![name.to_owned()];
        // The Raspberry Pi's test: 425 kbit/s of video and 128 of AAC overfilled 500 kbit/s.
        assert_eq!(target(&status, &bond("eth0"), 2500, AUDIO_KBPS), Some(297));
        assert_eq!(target(&status, &bond("eth0"), 2500, 0), Some(425));
        // No room for the audio: the lowest cap.
        assert_eq!(
            target(&status, &bond("wwan0"), 2500, AUDIO_KBPS),
            Some(MIN_VIDEO_KBPS)
        );
        // Still never a raise.
        assert_eq!(target(&status, &bond("eth0"), 250, AUDIO_KBPS), None);
    }

    #[test]
    fn a_reloading_encoder_follows_moves_of_5_percent_once_a_second() {
        let mut follow = Follow::default();
        let now = Instant::now();
        assert_eq!(
            follow.decide(None, Some(4000), 6000, true, now),
            Some(Some(4000))
        );
        // Too soon, and too small.
        let soon = now + Duration::from_millis(500);
        assert_eq!(
            follow.decide(Some(4000), Some(3000), 6000, true, soon),
            None
        );
        let later = now + Duration::from_secs(2);
        assert_eq!(
            follow.decide(Some(4000), Some(3900), 6000, true, later),
            None
        );
        assert_eq!(
            follow.decide(Some(4000), Some(3000), 6000, true, later),
            Some(Some(3000))
        );
        // Back to none: the stream's own bitrate, however close the cap was to it.
        let close = now + Duration::from_secs(3);
        assert_eq!(
            follow.decide(Some(5900), Some(5800), 6000, true, close),
            None,
            "under 5%"
        );
        assert_eq!(
            follow.decide(Some(5900), None, 6000, true, close),
            Some(None)
        );
        let then = now + Duration::from_secs(5);
        assert_eq!(
            follow.decide(Some(3000), None, 6000, true, then),
            Some(None)
        );
        assert_eq!(follow.decide(None, None, 6000, true, then), None);
    }

    #[test]
    fn ffmpeg_moves_down_after_10_seconds_and_up_slowly() {
        let mut follow = Follow::default();
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        // 10% below: not worth a restart.
        assert_eq!(follow.decide(None, Some(5400), 6000, false, at(0)), None);
        // 30% below, for 10 s.
        assert_eq!(follow.decide(None, Some(4200), 6000, false, at(1)), None);
        assert_eq!(follow.decide(None, Some(4200), 6000, false, at(6)), None);
        assert_eq!(
            follow.decide(None, Some(4200), 6000, false, at(11)),
            Some(Some(4200))
        );
        // Back up: after 60 s, a quarter at a time.
        assert_eq!(follow.decide(Some(4200), None, 6000, false, at(20)), None);
        assert_eq!(follow.decide(Some(4200), None, 6000, false, at(79)), None);
        assert_eq!(
            follow.decide(Some(4200), None, 6000, false, at(80)),
            Some(Some(5250))
        );
        // The next step waits another minute, and reaching the bitrate means no cap.
        assert_eq!(follow.decide(Some(5250), None, 6000, false, at(100)), None);
        assert_eq!(follow.decide(Some(5250), None, 6000, false, at(159)), None);
        assert_eq!(
            follow.decide(Some(5250), None, 6000, false, at(160)),
            Some(None)
        );
        // A dip that recovers resets the wait.
        assert_eq!(follow.decide(None, Some(3000), 6000, false, at(300)), None);
        assert_eq!(follow.decide(None, None, 6000, false, at(305)), None);
        assert_eq!(follow.decide(None, Some(3000), 6000, false, at(306)), None);
        assert_eq!(follow.decide(None, Some(3000), 6000, false, at(312)), None);
        assert_eq!(
            follow.decide(None, Some(3000), 6000, false, at(316)),
            Some(Some(3000))
        );
    }
}
