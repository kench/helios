//! Uplink shaping's netlink side (LLD 3, section 11.4): reading each interface's root qdisc and
//! its counters, and putting Helios's queue on an interface or taking it off. Built and parsed
//! in-tree on rustix, like the source routing in [`super::super::routes::kernel`]; no `unsafe`.
//!
//! Helios's queue is the root qdisc with handle [`HANDLE_MAJOR`]`:`, and nothing else is
//! touched: a root qdisc with another handle is someone else's ([`Queue::Foreign`]), and handle
//! `0:` is the kernel's default, which Helios may replace.
//!
//! - CAKE: `bandwidth <rate> diffserv4 fwmark 0xff`. The mark chooses the tin: CAKE's
//!   `diffserv4` tins by mark are 1 Bulk, 2 Best Effort, 3 Video, 4 Voice, and Helios's own
//!   traffic is marked [`CONTROL_MARK`] (Voice). Unmarked traffic (the streams) goes by its
//!   DSCP, which is 0: Best Effort.
//! - HTB, where the kernel has no CAKE: class `1:` at the rate, Helios's own class
//!   `4:` (a tenth of the rate guaranteed, priority 0) and the streams' `2:` (the rest,
//!   priority 1, the default), both able to borrow up to the whole rate, each with fq_codel,
//!   and a `u32` filter sending mark [`CONTROL_MARK`] to `4:`. Not `fw`: the Orange Pi's
//!   Armbian vendor kernel (6.1) has no `cls_fw`, but has `cls_u32` with its mark match
//!   (`CONFIG_CLS_U32_MARK`). A kernel without that match would drop the mark and send
//!   everything to `4:`, so the filter is read back after it's made ([`marks_control`]).

use std::collections::BTreeMap;
use std::io;

use serde_json::{Value, json};

use super::super::netlink::{NLM_F_REQUEST, attributes, invalid, messages};
use super::super::routes::kernel::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, attribute, dump_with, request,
};
use super::{CONTROL_MARK, HANDLE_MAJOR, MARK_MASK};

const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWTCLASS: u16 = 40;
const RTM_GETTCLASS: u16 = 42;
const RTM_NEWTFILTER: u16 = 44;
const RTM_GETTFILTER: u16 = 46;
/// `struct tcmsg`.
const TCMSG_LEN: usize = 20;
const TC_H_ROOT: u32 = 0xffff_ffff;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_STATS2: u16 = 7;
const TCA_STATS_BASIC: u16 = 1;
const TCA_STATS_QUEUE: u16 = 3;
const TCA_STATS_APP: u16 = 4;
const TCA_CAKE_BASE_RATE64: u16 = 2;
const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
const TCA_CAKE_FWMARK: u16 = 18;
const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;
const TCA_CAKE_STATS_TIN_STATS: u16 = 10;
const TCA_CAKE_TIN_STATS_SENT_BYTES64: u16 = 3;
const TCA_CAKE_TIN_STATS_DROPPED_PACKETS: u16 = 4;
const TCA_CAKE_TIN_STATS_BACKLOG_BYTES: u16 = 11;
const TCA_CAKE_TIN_STATS_AVG_DELAY_US: u16 = 19;
const TCA_HTB_PARMS: u16 = 1;
const TCA_HTB_INIT: u16 = 2;
const TCA_U32_CLASSID: u16 = 1;
const TCA_U32_SEL: u16 = 5;
const TCA_U32_MARK: u16 = 10;
/// `struct tc_u32_sel` with no keys: `flags`, `offshift`, `nkeys`, then 13 more bytes.
const U32_SEL_LEN: usize = 16;
/// The selector ends the search: a match classifies the packet.
const TC_U32_TERMINAL: u8 = 1;
const ETH_P_ALL: u16 = 3;
const TC_LINKLAYER_ETHERNET: u8 = 1;
/// `TC_HTB_PROTOVER`.
const HTB_VERSION: u32 = 3;
/// HTB's classes: the parent, the streams' (the default) and Helios's own.
const HTB_PARENT: u32 = 1;
const HTB_STREAM: u32 = 2;
const HTB_CONTROL: u32 = CONTROL_MARK;
/// The fq_codel qdiscs under HTB's two leaf classes.
const LEAF_CONTROL: u32 = HANDLE_MAJOR + 1;
const LEAF_STREAM: u32 = HANDLE_MAJOR + 2;

/// Which queue Helios puts on an uplink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Cake,
    Htb,
}

impl Kind {
    /// As the `net` shadow names it.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Cake => "cake",
            Self::Htb => "htb",
        }
    }
}

/// One class's counters: what it sent, what waits in it, what it dropped (packets), and for
/// CAKE the average queueing delay of its busiest tin (µs; 0 where the kernel doesn't say).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ClassStats {
    pub(crate) sent_bytes: u64,
    pub(crate) backlog_bytes: u64,
    pub(crate) drops: u64,
    pub(crate) delay_us: u64,
}

impl ClassStats {
    pub(crate) fn report(&self) -> Value {
        json!({
            "sent_bytes": self.sent_bytes,
            "backlog_bytes": self.backlog_bytes,
            "drops": self.drops,
        })
    }

    fn add(&mut self, other: &Self) {
        self.sent_bytes = self.sent_bytes.saturating_add(other.sent_bytes);
        self.backlog_bytes = self.backlog_bytes.saturating_add(other.backlog_bytes);
        self.drops = self.drops.saturating_add(other.drops);
        self.delay_us = self.delay_us.max(other.delay_us);
    }
}

/// An interface's root qdisc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Queue {
    /// Helios's, with its rate when it's set as Helios sets it (`None` means it must be set
    /// again), and its classes' counters.
    Ours {
        /// `None` for a qdisc of another kind with Helios's handle.
        kind: Option<Kind>,
        rate_kbps: Option<u32>,
        control: ClassStats,
        stream: ClassStats,
    },
    /// Someone else's, of this kind: left alone.
    Foreign(String),
    /// The kernel's default.
    Default,
}

/// The kernel's qdiscs, for [`super`]; a fake in tests.
pub(crate) trait QueueKernel: Send + Sync {
    /// Each interface's root qdisc, by interface index. Needs no capability.
    ///
    /// # Errors
    ///
    /// Netlink errors.
    fn queues(&self) -> io::Result<BTreeMap<u32, Queue>>;

    /// Puts Helios's queue at `rate_kbps` on interface `index`, whose root qdisc is `current`:
    /// the first of `kinds` the kernel has. Returns the kind used.
    ///
    /// # Errors
    ///
    /// Netlink errors, such as `EPERM` without `CAP_NET_ADMIN`; [`missing`] when the kernel has
    /// none of `kinds`.
    fn set(&self, index: u32, rate_kbps: u32, current: &Queue, kinds: &[Kind]) -> io::Result<Kind>;

    /// Takes Helios's queue off interface `index`; the kernel's default takes its place.
    ///
    /// # Errors
    ///
    /// Netlink errors.
    fn remove(&self, index: u32) -> io::Result<()>;
}

/// The error when the kernel has none of the queues.
pub(crate) fn missing(kinds: &[Kind]) -> io::Error {
    let names: Vec<String> = kinds
        .iter()
        .map(|kind| format!("sch_{}", kind.name()))
        .collect();
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("no {} in the kernel", names.join(" or ")),
    )
}

/// The real kernel.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Tc;

impl QueueKernel for Tc {
    fn queues(&self) -> io::Result<BTreeMap<u32, Queue>> {
        let mut queues = BTreeMap::new();
        let mut htb = Vec::new();
        for datagram in dump_with(RTM_GETQDISC, &tcmsg(0, 0, 0, 0))? {
            for message in messages(&datagram)? {
                if message.kind != RTM_NEWQDISC {
                    continue;
                }
                if let Some((index, queue)) = parse_root(message.payload)? {
                    if matches!(
                        queue,
                        Queue::Ours {
                            kind: Some(Kind::Htb),
                            ..
                        }
                    ) {
                        htb.push(index);
                    }
                    queues.insert(index, queue);
                }
            }
        }
        for index in htb {
            let mut classes = Vec::new();
            for datagram in dump_with(RTM_GETTCLASS, &tcmsg(index, 0, 0, 0))? {
                for message in messages(&datagram)? {
                    if message.kind == RTM_NEWTCLASS {
                        classes.extend(parse_class(message.payload)?);
                    }
                }
            }
            if let Some(queue) = queues.get_mut(&index) {
                *queue = htb_queue(&classes);
            }
        }
        Ok(queues)
    }

    fn set(&self, index: u32, rate_kbps: u32, current: &Queue, kinds: &[Kind]) -> io::Result<Kind> {
        if let Queue::Ours {
            kind: Some(Kind::Cake),
            ..
        } = current
            && kinds.contains(&Kind::Cake)
        {
            // CAKE changes its rate in place.
            request(
                RTM_NEWQDISC,
                NLM_F_REQUEST | NLM_F_ACK,
                &cake_body(index, rate_kbps),
            )?;
            return Ok(Kind::Cake);
        }
        if let Queue::Ours {
            kind: Some(Kind::Htb),
            rate_kbps: Some(_),
            ..
        } = current
            && kinds.contains(&Kind::Htb)
        {
            // A complete HTB changes its classes' rates in place, with no packets lost: an
            // automatic rule's changes (section 11.11).
            for body in htb_classes(index, rate_kbps) {
                request(RTM_NEWTCLASS, NLM_F_REQUEST | NLM_F_ACK, &body)?;
            }
            return Ok(Kind::Htb);
        }
        if matches!(current, Queue::Ours { .. }) {
            self.remove(index)?;
        }
        for &kind in kinds {
            let result = match kind {
                Kind::Cake => request(
                    RTM_NEWQDISC,
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                    &cake_body(index, rate_kbps),
                ),
                Kind::Htb => set_htb(index, rate_kbps),
            };
            match result {
                Ok(()) => return Ok(kind),
                // ENOENT: "Specified qdisc kind is unknown"; EOPNOTSUPP from some kernels.
                Err(error) if unknown_kind(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Err(missing(kinds))
    }

    fn remove(&self, index: u32) -> io::Result<()> {
        request(
            RTM_DELQDISC,
            NLM_F_REQUEST | NLM_F_ACK,
            &tcmsg(index, HANDLE_MAJOR << 16, TC_H_ROOT, 0),
        )
    }
}

fn unknown_kind(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == rustix::io::Errno::NOENT.raw_os_error()
            || code == rustix::io::Errno::OPNOTSUPP.raw_os_error()
    )
}

/// HTB with its classes, leaves and filter; taken off again if any step fails.
fn set_htb(index: u32, rate_kbps: u32) -> io::Result<()> {
    request(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &htb_body(index),
    )?;
    let rest = || -> io::Result<()> {
        let create = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        for body in htb_classes(index, rate_kbps) {
            request(RTM_NEWTCLASS, create, &body)?;
        }
        for (leaf, class) in [(LEAF_CONTROL, HTB_CONTROL), (LEAF_STREAM, HTB_STREAM)] {
            // Without fq_codel the class keeps the kernel's pfifo: worse, but still shaped.
            if let Err(error) = request(RTM_NEWQDISC, create, &leaf_body(index, leaf, class)) {
                tracing::warn!(%error, index, "no fq_codel under Helios's HTB class");
            }
        }
        request(RTM_NEWTFILTER, create, &filter_body(index))?;
        let mut marked = false;
        for datagram in dump_with(RTM_GETTFILTER, &tcmsg(index, 0, HANDLE_MAJOR << 16, 0))? {
            for message in messages(&datagram)? {
                marked |= message.kind == RTM_NEWTFILTER && marks_control(message.payload)?;
            }
        }
        if marked {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the kernel's u32 filter can't match marks (no CONFIG_CLS_U32_MARK)",
            ))
        }
    };
    rest().inspect_err(|_| {
        let _ = Tc.remove(index);
    })
}

/// `struct tcmsg`: `AF_UNSPEC`, the interface, the handle, the parent and `tcm_info`.
pub(crate) fn tcmsg(index: u32, handle: u32, parent: u32, info: u32) -> Vec<u8> {
    let mut out = vec![0u8; 4];
    out.extend_from_slice(&index.to_ne_bytes());
    out.extend_from_slice(&handle.to_ne_bytes());
    out.extend_from_slice(&parent.to_ne_bytes());
    out.extend_from_slice(&info.to_ne_bytes());
    out
}

fn kind_attribute(out: &mut Vec<u8>, kind: &str) {
    let mut name = kind.as_bytes().to_vec();
    name.push(0);
    attribute(out, TCA_KIND, &name);
}

/// kbit/s as bytes per second.
fn bytes_per_second(rate_kbps: u32) -> u64 {
    u64::from(rate_kbps) * 125
}

/// The root CAKE qdisc.
pub(crate) fn cake_body(index: u32, rate_kbps: u32) -> Vec<u8> {
    let mut out = tcmsg(index, HANDLE_MAJOR << 16, TC_H_ROOT, 0);
    kind_attribute(&mut out, Kind::Cake.name());
    let mut options = Vec::new();
    attribute(
        &mut options,
        TCA_CAKE_BASE_RATE64,
        &bytes_per_second(rate_kbps).to_ne_bytes(),
    );
    attribute(
        &mut options,
        TCA_CAKE_DIFFSERV_MODE,
        &CAKE_DIFFSERV_DIFFSERV4.to_ne_bytes(),
    );
    attribute(&mut options, TCA_CAKE_FWMARK, &MARK_MASK.to_ne_bytes());
    attribute(&mut out, TCA_OPTIONS, &options);
    out
}

/// The root HTB qdisc: `struct tc_htb_glob`, unclassified traffic to the streams' class.
pub(crate) fn htb_body(index: u32) -> Vec<u8> {
    let mut out = tcmsg(index, HANDLE_MAJOR << 16, TC_H_ROOT, 0);
    kind_attribute(&mut out, Kind::Htb.name());
    let mut glob = Vec::with_capacity(20);
    for value in [HTB_VERSION, 10, HTB_STREAM, 0, 0] {
        glob.extend_from_slice(&value.to_ne_bytes());
    }
    let mut options = Vec::new();
    attribute(&mut options, TCA_HTB_INIT, &glob);
    attribute(&mut out, TCA_OPTIONS, &options);
    out
}

/// HTB's three classes, parent first.
pub(crate) fn htb_classes(index: u32, rate_kbps: u32) -> [Vec<u8>; 3] {
    let control = (rate_kbps / 10).max(32);
    let stream = rate_kbps - control;
    let handle = |minor: u32| (HANDLE_MAJOR << 16) | minor;
    [
        class_body(
            index,
            handle(HTB_PARENT),
            HANDLE_MAJOR << 16,
            rate_kbps,
            rate_kbps,
            0,
        ),
        class_body(
            index,
            handle(HTB_CONTROL),
            handle(HTB_PARENT),
            control,
            rate_kbps,
            0,
        ),
        class_body(
            index,
            handle(HTB_STREAM),
            handle(HTB_PARENT),
            stream,
            rate_kbps,
            1,
        ),
    ]
}

/// One HTB class: `struct tc_htb_opt`.
fn class_body(index: u32, handle: u32, parent: u32, rate: u32, ceil: u32, prio: u32) -> Vec<u8> {
    let mut out = tcmsg(index, handle, parent, 0);
    kind_attribute(&mut out, Kind::Htb.name());
    let mut opt = Vec::with_capacity(44);
    ratespec(&mut opt, rate);
    ratespec(&mut opt, ceil);
    opt.extend_from_slice(&buffer_ticks(rate).to_ne_bytes());
    opt.extend_from_slice(&buffer_ticks(ceil).to_ne_bytes());
    // quantum (0: from the rate), level, prio.
    for value in [0, 0, prio] {
        opt.extend_from_slice(&value.to_ne_bytes());
    }
    let mut options = Vec::new();
    attribute(&mut options, TCA_HTB_PARMS, &opt);
    attribute(&mut out, TCA_OPTIONS, &options);
    out
}

/// `struct tc_ratespec`, with the link layer set so the kernel needs no rate table.
fn ratespec(out: &mut Vec<u8>, rate_kbps: u32) {
    out.push(0); // cell_log
    out.push(TC_LINKLAYER_ETHERNET);
    out.extend_from_slice(&0u16.to_ne_bytes()); // overhead
    out.extend_from_slice(&0i16.to_ne_bytes()); // cell_align
    out.extend_from_slice(&0u16.to_ne_bytes()); // mpu
    let rate = u32::try_from(bytes_per_second(rate_kbps)).unwrap_or(u32::MAX);
    out.extend_from_slice(&rate.to_ne_bytes());
}

/// The burst a class may send at once, as the kernel takes it: the time to send 10 ms of
/// traffic (at least 3200 bytes) at its rate, in 64 ns ticks (`PSCHED_SHIFT`).
pub(crate) fn buffer_ticks(rate_kbps: u32) -> u32 {
    let rate = bytes_per_second(rate_kbps).max(1);
    let burst = (rate / 100).max(3200);
    let nanos = burst * 1_000_000_000 / rate;
    u32::try_from(nanos >> 6).unwrap_or(u32::MAX)
}

fn leaf_body(index: u32, leaf: u32, class: u32) -> Vec<u8> {
    let mut out = tcmsg(index, leaf << 16, (HANDLE_MAJOR << 16) | class, 0);
    kind_attribute(&mut out, "fq_codel");
    out
}

/// `u32`: mark [`CONTROL_MARK`] (in [`MARK_MASK`]) to Helios's class, any protocol. A
/// selector with no keys and the terminal flag matches on the mark alone, like
/// `tc filter add ... u32 match mark 4 0xff flowid 4845:4`; the kernel picks the handle.
pub(crate) fn filter_body(index: u32) -> Vec<u8> {
    let info = (1 << 16) | u32::from(ETH_P_ALL.to_be());
    let mut out = tcmsg(index, 0, HANDLE_MAJOR << 16, info);
    kind_attribute(&mut out, "u32");
    let mut options = Vec::new();
    attribute(
        &mut options,
        TCA_U32_CLASSID,
        &((HANDLE_MAJOR << 16) | HTB_CONTROL).to_ne_bytes(),
    );
    let mut selector = [0u8; U32_SEL_LEN];
    selector[0] = TC_U32_TERMINAL;
    attribute(&mut options, TCA_U32_SEL, &selector);
    // `struct tc_u32_mark`: the value, the mask and the kernel's hit counter.
    let mark = [CONTROL_MARK, MARK_MASK, 0].map(u32::to_ne_bytes).concat();
    attribute(&mut options, TCA_U32_MARK, &mark);
    attribute(&mut out, TCA_OPTIONS, &options);
    out
}

/// Whether a filter (`RTM_NEWTFILTER`) is Helios's, read back with its mark: a `u32` filter to
/// Helios's class that kept mark [`CONTROL_MARK`] in [`MARK_MASK`].
pub(crate) fn marks_control(payload: &[u8]) -> io::Result<bool> {
    let (_, attrs) = header(payload)?;
    if find(&attrs, TCA_KIND).map(kind_of).as_deref() != Some("u32") {
        return Ok(false);
    }
    let Some(options) = find(&attrs, TCA_OPTIONS) else {
        return Ok(false);
    };
    let options = attributes(options)?;
    let to_control = find(&options, TCA_U32_CLASSID).and_then(|v| u32_at(v, 0))
        == Some((HANDLE_MAJOR << 16) | HTB_CONTROL);
    let mark = find(&options, TCA_U32_MARK).map(|v| (u32_at(v, 0), u32_at(v, 4)));
    Ok(to_control && mark == Some((Some(CONTROL_MARK), Some(MARK_MASK))))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_ne_bytes)
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_ne_bytes)
}

fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs
        .iter()
        .find(|(found, _)| *found == kind)
        .map(|(_, value)| *value)
}

fn kind_of(value: &[u8]) -> String {
    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

/// A `struct tcmsg`'s `(index, handle, parent)`.
type Ids = (u32, u32, u32);

/// A netlink message's attributes: `(type, payload)`.
type Attributes<'a> = Vec<(u16, &'a [u8])>;

/// The `(index, handle, parent)` of a `struct tcmsg`, and its attributes.
fn header(payload: &[u8]) -> io::Result<(Ids, Attributes<'_>)> {
    let fields = (u32_at(payload, 4), u32_at(payload, 8), u32_at(payload, 12));
    let (Some(index), Some(handle), Some(parent)) = fields else {
        return Err(invalid("tcmsg too short"));
    };
    Ok(((index, handle, parent), attributes(&payload[TCMSG_LEN..])?))
}

/// A root qdisc (`RTM_NEWQDISC`), or `None` for any other.
pub(crate) fn parse_root(payload: &[u8]) -> io::Result<Option<(u32, Queue)>> {
    let ((index, handle, parent), attrs) = header(payload)?;
    if parent != TC_H_ROOT {
        return Ok(None);
    }
    let kind = find(&attrs, TCA_KIND).map(kind_of).unwrap_or_default();
    if handle >> 16 != HANDLE_MAJOR {
        let queue = if handle == 0 {
            Queue::Default
        } else {
            Queue::Foreign(kind)
        };
        return Ok(Some((index, queue)));
    }
    let queue = match kind.as_str() {
        "cake" => cake_queue(&attrs)?,
        // Its rate and counters are in its classes.
        "htb" => Queue::Ours {
            kind: Some(Kind::Htb),
            rate_kbps: None,
            control: ClassStats::default(),
            stream: ClassStats::default(),
        },
        _ => Queue::Ours {
            kind: None,
            rate_kbps: None,
            control: ClassStats::default(),
            stream: ClassStats::default(),
        },
    };
    Ok(Some((index, queue)))
}

/// CAKE's rate (if it's set as Helios sets it: `diffserv4`, `fwmark 0xff`) and its tins'
/// counters: the Voice tin, the one mark [`CONTROL_MARK`] chooses, is Helios's, the rest the
/// streams'.
fn cake_queue(attrs: &[(u16, &[u8])]) -> io::Result<Queue> {
    let options = find(attrs, TCA_OPTIONS).map(attributes).transpose()?;
    let options = options.unwrap_or_default();
    let rate = find(&options, TCA_CAKE_BASE_RATE64).and_then(|v| u64_at(v, 0));
    let diffserv = find(&options, TCA_CAKE_DIFFSERV_MODE).and_then(|v| u32_at(v, 0));
    let mark = find(&options, TCA_CAKE_FWMARK).and_then(|v| u32_at(v, 0));
    let rate_kbps = match (rate, diffserv, mark) {
        (Some(rate), Some(CAKE_DIFFSERV_DIFFSERV4), Some(MARK_MASK)) if rate % 125 == 0 => {
            u32::try_from(rate / 125).ok()
        }
        _ => None,
    };
    let (mut control, mut stream) = (ClassStats::default(), ClassStats::default());
    if let Some(stats) = find(attrs, TCA_STATS2) {
        let stats = attributes(stats)?;
        if let Some(app) = find(&stats, TCA_STATS_APP) {
            let app = attributes(app)?;
            if let Some(tins) = find(&app, TCA_CAKE_STATS_TIN_STATS) {
                for (number, tin) in attributes(tins)? {
                    let tin = attributes(tin)?;
                    let counters = ClassStats {
                        sent_bytes: find(&tin, TCA_CAKE_TIN_STATS_SENT_BYTES64)
                            .and_then(|v| u64_at(v, 0))
                            .unwrap_or(0),
                        backlog_bytes: find(&tin, TCA_CAKE_TIN_STATS_BACKLOG_BYTES)
                            .and_then(|v| u32_at(v, 0))
                            .map_or(0, u64::from),
                        drops: find(&tin, TCA_CAKE_TIN_STATS_DROPPED_PACKETS)
                            .and_then(|v| u32_at(v, 0))
                            .map_or(0, u64::from),
                        delay_us: find(&tin, TCA_CAKE_TIN_STATS_AVG_DELAY_US)
                            .and_then(|v| u32_at(v, 0))
                            .map_or(0, u64::from),
                    };
                    if u32::from(number) == CONTROL_MARK {
                        control.add(&counters);
                    } else {
                        stream.add(&counters);
                    }
                }
            }
        }
    }
    Ok(Queue::Ours {
        kind: Some(Kind::Cake),
        rate_kbps,
        control,
        stream,
    })
}

/// One of Helios's HTB classes: its minor number, its rate (kbit/s) and counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Class {
    pub(crate) minor: u32,
    pub(crate) rate_kbps: Option<u32>,
    pub(crate) stats: ClassStats,
}

/// A class (`RTM_NEWTCLASS`) of Helios's HTB, or `None` for any other.
pub(crate) fn parse_class(payload: &[u8]) -> io::Result<Option<Class>> {
    let ((_, handle, _), attrs) = header(payload)?;
    if handle >> 16 != HANDLE_MAJOR {
        return Ok(None);
    }
    let options = find(&attrs, TCA_OPTIONS).map(attributes).transpose()?;
    // tc_htb_opt starts with the rate's tc_ratespec, whose rate is at offset 8.
    let rate = options
        .as_deref()
        .and_then(|options| find(options, TCA_HTB_PARMS))
        .and_then(|opt| u32_at(opt, 8))
        .filter(|rate| rate % 125 == 0)
        .map(|rate| rate / 125);
    let mut stats = ClassStats::default();
    if let Some(stats2) = find(&attrs, TCA_STATS2) {
        let stats2 = attributes(stats2)?;
        if let Some(basic) = find(&stats2, TCA_STATS_BASIC) {
            stats.sent_bytes = u64_at(basic, 0).unwrap_or(0);
        }
        if let Some(queue) = find(&stats2, TCA_STATS_QUEUE) {
            stats.backlog_bytes = u32_at(queue, 4).map_or(0, u64::from);
            stats.drops = u32_at(queue, 8).map_or(0, u64::from);
        }
    }
    Ok(Some(Class {
        minor: handle & 0xffff,
        rate_kbps: rate,
        stats,
    }))
}

/// Helios's HTB from its classes: the rate is the parent's, when all three are there.
pub(crate) fn htb_queue(classes: &[Class]) -> Queue {
    let class = |minor: u32| classes.iter().find(|class| class.minor == minor);
    let complete = class(HTB_CONTROL).is_some() && class(HTB_STREAM).is_some();
    Queue::Ours {
        kind: Some(Kind::Htb),
        rate_kbps: class(HTB_PARENT)
            .and_then(|parent| parent.rate_kbps)
            .filter(|_| complete),
        control: class(HTB_CONTROL).map(|c| c.stats).unwrap_or_default(),
        stream: class(HTB_STREAM).map(|c| c.stats).unwrap_or_default(),
    }
}
