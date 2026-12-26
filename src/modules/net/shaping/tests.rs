use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

use serde_json::{Map, json};

use super::kernel::{
    Class, ClassStats, Kind, Queue, QueueKernel, buffer_ticks, cake_body, filter_body, htb_body,
    htb_classes, htb_queue, marks_control, missing, parse_class, parse_root, tcmsg,
};
use super::plan::{Change, changes, reconcile, remove};
use super::{
    Effective, Rule, Saved, Source, check, check_delay, effective, report, rule_for, rules_report,
    save, status,
};
use crate::modules::net::routes::kernel::attribute;

pub(crate) fn rule(pattern: &str, rate_kbps: u32) -> Rule {
    Rule::fixed(pattern, rate_kbps)
}

/// An automatic rule.
pub(crate) fn automatic(pattern: &str, rate_kbps: Option<u32>) -> Rule {
    Rule {
        auto: true,
        rate_kbps,
        ..Rule::fixed(pattern, 0)
    }
}

/// Saved rules with no threshold.
fn saved(rules: &[Rule]) -> Saved {
    Saved {
        rules: rules.to_vec(),
        delay_threshold_ms: None,
    }
}

#[test]
fn rules_are_checked_as_the_contract_checks_them() {
    for good in [
        "*",
        "eth0",
        "enx*",
        "wwan0",
        "a.b-c_d",
        "abcdefghijklmno",
        "abcdefghijklmn*",
    ] {
        assert_eq!(rule(good, 3000).problem(), None, "{good}");
    }
    for bad in ["", "abcdefghijklmnop", "en*0", "en**", "a/b", "a b", "**"] {
        assert!(rule(bad, 3000).problem().is_some(), "{bad}");
    }
    assert!(rule("eth0", 99).problem().is_some());
    assert!(rule("eth0", 1_000_001).problem().is_some());
    assert_eq!(rule("eth0", 100).problem(), None);
    assert_eq!(rule("eth0", 1_000_000).problem(), None);
    let many = |n| std::iter::repeat_n(rule("*", 1000), n).collect::<Vec<_>>();
    assert!(check(&many(17)).is_err());
    assert!(check(&many(16)).is_ok());
}

#[test]
fn automatic_rules_are_checked_too() {
    assert_eq!(automatic("wwan*", None).problem(), None);
    assert_eq!(automatic("wwan*", Some(4000)).problem(), None);
    let with = |min: Option<u32>, rate: Option<u32>, max: Option<u32>| Rule {
        min_kbps: min,
        max_kbps: max,
        ..automatic("wwan0", rate)
    };
    assert_eq!(with(Some(1000), Some(3000), Some(9000)).problem(), None);
    assert_eq!(with(Some(3000), Some(3000), Some(3000)).problem(), None);
    assert!(with(Some(4000), Some(3000), None).problem().is_some());
    assert!(with(None, Some(3000), Some(2000)).problem().is_some());
    assert!(with(Some(5000), None, Some(4000)).problem().is_some());
    assert!(with(Some(99), None, None).problem().is_some());
    // A fixed rule needs a rate, and none of the automatic fields.
    let mut fixed = rule("eth0", 3000);
    fixed.rate_kbps = None;
    assert!(fixed.problem().is_some());
    for change in [
        |r: &mut Rule| r.min_kbps = Some(1000),
        |r: &mut Rule| r.max_kbps = Some(9000),
        |r: &mut Rule| r.start_from_stream = true,
    ] {
        let mut fixed = rule("eth0", 3000);
        change(&mut fixed);
        assert!(fixed.problem().is_some(), "{fixed:?}");
    }
    assert!(check_delay(30).is_ok());
    assert!(check_delay(9).is_err() && check_delay(501).is_err());
}

#[test]
fn automatic_rules_fill_in_their_defaults() {
    let bare = automatic("wwan*", None);
    assert_eq!(bare.bounds(), (500, 100_000));
    assert_eq!(bare.base_kbps(), 500);
    assert!(bare.follows_stream());
    let reported = bare.reported();
    assert_eq!(reported.rate_kbps, Some(500));
    assert!(reported.start_from_stream);
    // A rate outside the defaults widens them.
    assert_eq!(automatic("x", Some(300)).bounds(), (300, 100_000));
    assert_eq!(automatic("x", Some(200_000)).bounds(), (500, 200_000));
    assert!(!automatic("x", Some(3000)).follows_stream());
    assert_eq!(
        serde_json::to_value(automatic("wwan*", Some(3000))).ok(),
        Some(json!({"match": "wwan*", "rate_kbps": 3000, "auto": true}))
    );
    let parsed: Rule = toml::from_str("match = \"wwan*\"\nauto = true\nmax_kbps = 20000\n")
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(parsed.max_kbps, Some(20000));
    assert_eq!(parsed.rate_kbps, None);
}

#[test]
fn the_first_matching_rule_applies() {
    let rules = [rule("wwan0", 4000), rule("ww*", 2000), rule("*", 1000)];
    assert_eq!(rule_for(&rules, "wwan0").map(Rule::base_kbps), Some(4000));
    assert_eq!(rule_for(&rules, "wwan1").map(Rule::base_kbps), Some(2000));
    assert_eq!(rule_for(&rules, "eth0").map(Rule::base_kbps), Some(1000));
    assert_eq!(rule_for(&rules[..1], "eth0"), None);
}

#[test]
fn saved_rules_win_until_they_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("net/shaping.json");
    let configured = [rule("eth0", 2000)];
    assert_eq!(
        effective(&configured, 30, &store).unwrap(),
        Effective::configured(&configured, 30)
    );
    save(&store, Some(&saved(&[rule("wwan*", 3000)]))).unwrap();
    let now = effective(&configured, 30, &store).unwrap();
    assert_eq!(
        (
            now.rules,
            now.source,
            now.delay_threshold_ms,
            now.delay_source
        ),
        (
            vec![rule("wwan*", 3000)],
            Source::Control,
            30,
            Source::Config
        )
    );
    // The threshold set with them wins too.
    let with_delay = Saved {
        delay_threshold_ms: Some(45),
        ..saved(&[automatic("wwan*", Some(3000))])
    };
    save(&store, Some(&with_delay)).unwrap();
    let now = effective(&configured, 30, &store).unwrap();
    assert_eq!(
        (now.delay_threshold_ms, now.delay_source),
        (45, Source::Control)
    );
    assert!(now.rules[0].auto);
    // Saving none is still saving: the Control API's empty list turns shaping off.
    save(&store, Some(&saved(&[]))).unwrap();
    assert_eq!(
        effective(&configured, 30, &store).unwrap().rules,
        Vec::<Rule>::new()
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&store).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    save(&store, None).unwrap();
    save(&store, None).unwrap();
    assert_eq!(
        effective(&configured, 30, &store).unwrap().source,
        Source::Config
    );
    std::fs::write(
        &store,
        r#"{"version": 1, "rules": [{"match": "x", "rate_kbps": 5}]}"#,
    )
    .unwrap();
    assert!(effective(&configured, 30, &store).is_err());
}

#[test]
fn the_rules_report_names_their_source() {
    assert_eq!(
        rules_report(&Effective {
            rules: vec![rule("enx*", 5000)],
            source: Source::Control,
            delay_threshold_ms: 40,
            delay_source: Source::Control,
        }),
        json!({
            "rules": [{"match": "enx*", "rate_kbps": 5000}], "source": "control",
            "delay_threshold_ms": 40, "delay_threshold_source": "control",
        })
    );
    assert_eq!(
        rules_report(&Effective::configured(&[automatic("wwan*", None)], 30)),
        json!({
            "rules": [{
                "match": "wwan*", "rate_kbps": 500, "auto": true, "start_from_stream": true,
            }],
            "source": "config", "delay_threshold_ms": 30, "delay_threshold_source": "config",
        })
    );
}

pub(crate) fn ours(kind: Kind, rate_kbps: Option<u32>) -> Queue {
    Queue::Ours {
        kind: Some(kind),
        rate_kbps,
        control: ClassStats::default(),
        stream: ClassStats::default(),
    }
}

#[test]
fn plans_set_replace_and_remove_but_leave_foreign_queues() {
    let links: Vec<(u32, String)> = [
        (2, "eth0"),
        (3, "wwan0"),
        (4, "usb0"),
        (5, "wlan0"),
        (6, "enx1"),
    ]
    .into_iter()
    .map(|(index, name)| (index, name.to_owned()))
    .collect();
    let rules = [
        rule("eth0", 5000),
        rule("wwan0", 4000),
        rule("usb0", 3000),
        rule("enx*", 2000),
    ];
    let queues = BTreeMap::from([
        (2, ours(Kind::Cake, Some(5000))),
        (3, Queue::Foreign("cake".into())),
        (4, ours(Kind::Htb, Some(2500))),
        (5, ours(Kind::Cake, Some(1000))),
    ]);
    let (planned, steady) = changes(&links, &rules, &queues, &BTreeMap::new());
    assert_eq!(
        planned,
        [
            Change::Set {
                index: 4,
                name: "usb0".into(),
                rate_kbps: 3000
            },
            Change::Remove {
                index: 5,
                name: "wlan0".into()
            },
            Change::Set {
                index: 6,
                name: "enx1".into(),
                rate_kbps: 2000
            },
        ]
    );
    assert_eq!(steady["eth0"].state, "applied");
    assert_eq!(steady["wwan0"].state, "foreign_qdisc");
    assert_eq!(steady.len(), 2);
}

/// A kernel with CAKE or not.
pub(crate) struct Fake {
    pub(crate) queues: Mutex<BTreeMap<u32, Queue>>,
    cake: bool,
    htb: bool,
}

impl Fake {
    pub(crate) fn new(cake: bool, htb: bool, queues: BTreeMap<u32, Queue>) -> Self {
        Self {
            queues: Mutex::new(queues),
            cake,
            htb,
        }
    }
}

impl QueueKernel for Fake {
    fn queues(&self) -> io::Result<BTreeMap<u32, Queue>> {
        Ok(self.queues.lock().unwrap().clone())
    }

    fn set(&self, index: u32, rate_kbps: u32, _: &Queue, kinds: &[Kind]) -> io::Result<Kind> {
        for &kind in kinds {
            if (kind == Kind::Cake && self.cake) || (kind == Kind::Htb && self.htb) {
                self.queues
                    .lock()
                    .unwrap()
                    .insert(index, ours(kind, Some(rate_kbps)));
                return Ok(kind);
            }
        }
        Err(missing(kinds))
    }

    fn remove(&self, index: u32) -> io::Result<()> {
        self.queues.lock().unwrap().insert(index, Queue::Default);
        Ok(())
    }
}

#[test]
fn reconciles_with_cake_falls_back_to_htb_and_reports_a_missing_queue() {
    let links = vec![(2, "eth0".to_owned())];
    let rules = [rule("*", 5000)];
    let both = [Kind::Cake, Kind::Htb];
    let cake = Fake::new(true, true, BTreeMap::new());
    let outcome = reconcile(&cake, &links, &rules, &both, &BTreeMap::new()).unwrap();
    assert_eq!(outcome.applied[0].1, Some(Kind::Cake));
    assert_eq!(outcome.status["eth0"].state, "applied");
    // Nothing more to do the second time.
    assert!(
        reconcile(&cake, &links, &rules, &both, &BTreeMap::new())
            .unwrap()
            .applied
            .is_empty()
    );

    let htb = Fake::new(false, true, BTreeMap::new());
    let outcome = reconcile(&htb, &links, &rules, &both, &BTreeMap::new()).unwrap();
    assert_eq!(outcome.applied[0].1, Some(Kind::Htb));

    let neither = Fake::new(false, false, BTreeMap::new());
    let outcome = reconcile(&neither, &links, &rules, &both, &BTreeMap::new()).unwrap();
    assert!(outcome.applied.is_empty());
    assert_eq!(outcome.status["eth0"].state, "failed");
    assert_eq!(
        outcome.status["eth0"].error.as_deref(),
        Some("no sch_cake or sch_htb in the kernel")
    );

    let removed = remove(&cake).unwrap();
    assert_eq!(removed.applied.len(), 1);
    assert_eq!(cake.queues().unwrap()[&2], Queue::Default);
}

#[test]
fn cake_round_trips_through_its_message() {
    let body = cake_body(7, 4000);
    let (index, queue) = parse_root(&body).unwrap().unwrap();
    assert_eq!(index, 7);
    assert_eq!(queue, ours(Kind::Cake, Some(4000)));
    // tcmsg: the handle 4845: and the root parent.
    assert_eq!(&body[8..12], &0x4845_0000u32.to_ne_bytes());
    assert_eq!(&body[12..16], &u32::MAX.to_ne_bytes());
}

#[test]
fn root_qdiscs_are_ours_foreign_or_the_default() {
    let root = |handle: u32, kind: &str| {
        let mut body = tcmsg(3, handle, u32::MAX, 0);
        let mut name = kind.as_bytes().to_vec();
        name.push(0);
        attribute(&mut body, 1, &name);
        parse_root(&body).unwrap().unwrap().1
    };
    assert_eq!(root(0, "mq"), Queue::Default);
    assert_eq!(root(0x8001_0000, "cake"), Queue::Foreign("cake".into()));
    assert_eq!(root(0x4845_0000, "htb"), ours(Kind::Htb, None));
    assert_eq!(
        root(0x4845_0000, "fq_codel"),
        Queue::Ours {
            kind: None,
            rate_kbps: None,
            control: ClassStats::default(),
            stream: ClassStats::default(),
        }
    );
    // A child qdisc isn't a root.
    let child = tcmsg(3, 0x4846_0000, 0x4845_0004, 0);
    assert_eq!(parse_root(&child).unwrap(), None);
    assert!(parse_root(&[0; 8]).is_err());
}

/// A nested attribute.
fn nest(kind: u16, children: &[(u16, Vec<u8>)]) -> (u16, Vec<u8>) {
    let mut value = Vec::new();
    for (child, bytes) in children {
        attribute(&mut value, *child, bytes);
    }
    (kind, value)
}

#[test]
fn cake_counters_split_helios_from_the_streams() {
    let tin = |sent: u64, backlog: u32, drops: u32, delay: u32| {
        vec![
            (3, sent.to_ne_bytes().to_vec()),
            (4, drops.to_ne_bytes().to_vec()),
            (11, backlog.to_ne_bytes().to_vec()),
            (19, delay.to_ne_bytes().to_vec()),
        ]
    };
    let tins = nest(
        10,
        &[
            nest(1, &tin(10, 0, 1, 300)),
            nest(2, &tin(900, 4000, 7, 12_000)),
            nest(3, &tin(90, 0, 0, 0)),
            nest(4, &tin(800, 0, 0, 150)),
        ],
    );
    let app = nest(4, &[tins]);
    let stats2 = nest(7, &[app]);
    let mut body = cake_body(2, 3000);
    attribute(&mut body, stats2.0, &stats2.1);
    let (_, queue) = parse_root(&body).unwrap().unwrap();
    assert_eq!(
        queue,
        Queue::Ours {
            kind: Some(Kind::Cake),
            rate_kbps: Some(3000),
            control: ClassStats {
                sent_bytes: 800,
                backlog_bytes: 0,
                drops: 0,
                delay_us: 150,
            },
            // The busiest stream tin's delay.
            stream: ClassStats {
                sent_bytes: 1000,
                backlog_bytes: 4000,
                drops: 8,
                delay_us: 12_000,
            },
        }
    );
}

#[test]
fn htb_round_trips_through_its_classes() {
    let classes: Vec<Class> = htb_classes(2, 5000)
        .iter()
        .map(|body| parse_class(body).unwrap().unwrap())
        .collect();
    assert_eq!(
        classes
            .iter()
            .map(|c| (c.minor, c.rate_kbps))
            .collect::<Vec<_>>(),
        [(1, Some(5000)), (4, Some(500)), (2, Some(4500))]
    );
    assert_eq!(htb_queue(&classes), ours(Kind::Htb, Some(5000)));
    // Without its leaf classes, it must be set again.
    assert_eq!(htb_queue(&classes[..1]), ours(Kind::Htb, None));
    // The smallest rate still leaves the streams a rate.
    let small: Vec<Class> = htb_classes(2, 100)
        .iter()
        .map(|body| parse_class(body).unwrap().unwrap())
        .collect();
    assert_eq!(small[1].rate_kbps, Some(32));
    assert_eq!(small[2].rate_kbps, Some(68));
}

#[test]
fn htb_class_counters_come_from_its_stats() {
    let mut body = htb_classes(2, 5000)[2].clone();
    let mut basic = 1234u64.to_ne_bytes().to_vec();
    basic.extend_from_slice(&9u32.to_ne_bytes());
    basic.extend_from_slice(&[0; 4]);
    let mut queue = Vec::new();
    for value in [3u32, 4500, 12, 0, 0] {
        queue.extend_from_slice(&value.to_ne_bytes());
    }
    let stats2 = nest(7, &[(1, basic), (3, queue)]);
    attribute(&mut body, stats2.0, &stats2.1);
    let class = parse_class(&body).unwrap().unwrap();
    assert_eq!(
        class.stats,
        ClassStats {
            sent_bytes: 1234,
            backlog_bytes: 4500,
            drops: 12,
            delay_us: 0,
        }
    );
}

#[test]
fn htb_and_its_filter_carry_what_the_kernel_needs() {
    let root = htb_body(2);
    // tcmsg, then TCA_KIND "htb\0", then TCA_OPTIONS { TCA_HTB_INIT: version 3, r2q 10, default 2 }.
    assert_eq!(&root[20..28], &[8, 0, 1, 0, b'h', b't', b'b', 0]);
    let glob = &root[root.len() - 20..];
    assert_eq!(
        &glob[..12],
        [3u32, 10, 2].map(u32::to_ne_bytes).concat().as_slice()
    );
    let filter = filter_body(2);
    assert_eq!(
        &filter[8..12],
        &0u32.to_ne_bytes(),
        "the kernel picks the handle"
    );
    assert_eq!(&filter[12..16], &0x4845_0000u32.to_ne_bytes());
    assert_eq!(&filter[20..28], &[8, 0, 1, 0, b'u', b'3', b'2', 0]);
    let info = u32::from_ne_bytes(filter[16..20].try_into().unwrap());
    assert_eq!(info >> 16, 1, "priority");
    assert_eq!(
        (info & 0xffff) as u16,
        3u16.to_be(),
        "ETH_P_ALL in network order"
    );
    // 10 ms at 5 Mbit/s is 6250 bytes: 10 ms in 64 ns ticks.
    assert_eq!(buffer_ticks(5000), 156_250);
    // At 100 kbit/s 10 ms is under 3200 bytes, so 3200 bytes: 256 ms.
    assert_eq!(buffer_ticks(100), 4_000_000);
}

#[test]
fn the_u32_filter_counts_only_when_the_kernel_kept_its_mark() {
    // The kernel answers a dump with the attributes it was given: the request reads back.
    let filter = filter_body(2);
    assert!(marks_control(&filter).unwrap());
    // A kernel without CONFIG_CLS_U32_MARK leaves TCA_U32_MARK (12 bytes and its 4-byte
    // header, last in the options) out of its answer.
    let mut unmarked = filter[..filter.len() - 16].to_vec();
    let options_len = u16::from_ne_bytes([unmarked[28], unmarked[29]]) - 16;
    unmarked[28..30].copy_from_slice(&options_len.to_ne_bytes());
    assert!(!marks_control(&unmarked).unwrap());
    // u32's own hash table, or someone else's filter, isn't Helios's.
    let mut other = filter.clone();
    other[24..27].copy_from_slice(b"fw\0");
    assert!(!marks_control(&other).unwrap());
    assert!(marks_control(&[0; 4]).is_err());
}

#[test]
fn reports_each_matched_interface() {
    let rules = [
        rule("enx*", 5000),
        rule("wwan0", 4000),
        rule("usb0", 3000),
        rule("eth1", 1000),
    ];
    let applied = Queue::Ours {
        kind: Some(Kind::Cake),
        rate_kbps: Some(5000),
        control: ClassStats {
            sent_bytes: 81234,
            backlog_bytes: 0,
            drops: 0,
            delay_us: 0,
        },
        stream: ClassStats {
            sent_bytes: 912_345_678,
            backlog_bytes: 41000,
            drops: 1290,
            delay_us: 0,
        },
    };
    let mut failures = Map::new();
    failures.insert(
        "usb0".into(),
        json!({"state": "failed", "error": "no sch_cake or sch_htb in the kernel"}),
    );
    assert_eq!(
        report(&rules, "enx0a1b2c3d4e5f", Some(&applied), &failures),
        Some(json!({
            "rate_kbps": 5000, "state": "applied", "queue": "cake",
            "control": {"sent_bytes": 81234, "backlog_bytes": 0, "drops": 0},
            "stream": {"sent_bytes": 912_345_678, "backlog_bytes": 41000, "drops": 1290},
        }))
    );
    assert_eq!(
        report(
            &rules,
            "wwan0",
            Some(&Queue::Foreign("cake".into())),
            &failures
        ),
        Some(json!({"rate_kbps": 4000, "state": "foreign_qdisc"}))
    );
    assert_eq!(
        report(&rules, "usb0", Some(&Queue::Default), &failures),
        Some(
            json!({"rate_kbps": 3000, "state": "failed", "error": "no sch_cake or sch_htb in the kernel"})
        )
    );
    assert_eq!(
        report(&rules, "eth1", None, &failures).unwrap()["error"],
        "not applied yet (is helios-routes.service running?)"
    );
    assert_eq!(report(&rules, "eth0", Some(&applied), &failures), None);
}

#[test]
fn a_missing_status_file_is_no_status() {
    let dir = tempfile::tempdir().unwrap();
    assert!(status(&dir.path().join("none.json")).is_empty());
    let path = dir.path().join("shaping.json");
    std::fs::write(&path, r#"{"eth0": {"state": "failed", "error": "EPERM"}}"#).unwrap();
    assert_eq!(status(&path)["eth0"]["error"], "EPERM");
}

#[test]
fn the_set_command_takes_the_contracts_vectors() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/shaping-commands-v1.json");
    let vectors: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect("vectors (contract with net shaping)"),
    )
    .expect("JSON");
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() >= 43);
    for case in cases {
        assert_eq!(case["command"], "helios-net-shaping-set-v1");
        let parsed = super::parse_set(&case["args"]);
        let valid = case["valid"].as_bool().expect("valid");
        assert_eq!(parsed.is_ok(), valid, "{}: {parsed:?}", case["name"]);
    }
    assert_eq!(
        super::parse_set(&json!({"rules": {"configured": {}}})),
        Ok(None)
    );
    assert_eq!(
        super::parse_set(&json!({"rules": {"set": [{"match": "*", "rate_kbps": 3500}]}})),
        Ok(Some(saved(&[rule("*", 3500)])))
    );
    assert_eq!(
        super::parse_set(&json!({
            "rules": {"set": [{"match": "wwan*", "rate_kbps": 500, "auto": true}]},
            "delay_threshold_ms": 40,
        })),
        Ok(Some(Saved {
            delay_threshold_ms: Some(40),
            ..saved(&[automatic("wwan*", Some(500))])
        }))
    );
}
