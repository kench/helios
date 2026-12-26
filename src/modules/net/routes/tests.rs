use std::net::IpAddr;
use std::sync::Mutex;

use super::super::netlink::build::{address, default_route, done, link};
use super::super::netlink::{Dump, IFF_UP, Watch};
use super::plan::{Route, Rule, State};
use super::*;

/// The Orange Pi's network (2026-11-22): Ethernet 3 and Wi-Fi 4 on one router.
struct Network;

impl Kernel for Network {
    fn dump(&self, dump: Dump) -> io::Result<Vec<Vec<u8>>> {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let reply = match dump {
            Dump::Links => [
                link(3, "enP4p65s0", IFF_UP, None, 6, true),
                link(4, "wlP2p33s0", IFF_UP, None, 6, true),
                done(),
            ]
            .concat(),
            Dump::Addresses => [
                address(3, ip("192.168.5.31"), 24, 0),
                address(4, ip("192.168.5.12"), 24, 0),
                done(),
            ]
            .concat(),
            Dump::Routes => [
                default_route(false, Some(3), Some(ip("192.168.5.1")), 100, None),
                default_route(false, Some(4), Some(ip("192.168.5.1")), 600, None),
                done(),
            ]
            .concat(),
            Dump::Nexthops | Dump::Rules => done(),
        };
        Ok(vec![reply])
    }

    fn watch(&self) -> io::Result<Box<dyn Watch>> {
        Err(io::Error::other("not in tests"))
    }
}

/// Holds Helios's rules and routes like the kernel would, and can refuse one change.
#[derive(Default)]
struct Routes {
    state: Mutex<State>,
    refuse: Option<Change>,
}

impl RouteKernel for Routes {
    fn current(&self) -> io::Result<State> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn apply(&self, change: &Change) -> io::Result<()> {
        if self.refuse == Some(*change) {
            return Err(io::Error::from_raw_os_error(1));
        }
        let mut state = self.state.lock().unwrap();
        match *change {
            Change::AddRoute(route) => {
                state
                    .routes
                    .retain(|r| !(r.table == route.table && r.destination == route.destination));
                state.routes.push(route);
            }
            Change::DeleteRoute(route) => state.routes.retain(|r| *r != route),
            Change::AddRule(rule) => state.rules.push(rule),
            Change::DeleteRule(rule) => state.rules.retain(|r| *r != rule),
        }
        state.routes.sort();
        state.rules.sort();
        Ok(())
    }
}

#[test]
fn reconciles_to_a_table_and_rule_per_uplink_then_settles() {
    let routes = Routes::default();
    let first = reconcile(&Network, &routes, &|_| false).unwrap();
    assert_eq!(first.uplinks.len(), 2);
    assert_eq!(
        first.applied.len(),
        6,
        "2 default + 2 subnet routes, 2 rules"
    );
    assert!(first.failed.is_empty());
    let state = routes.current().unwrap();
    assert!(state.rules.contains(&Rule {
        source: "192.168.5.12".parse().unwrap(),
        priority: 10_004,
        table: 10_004,
    }));
    let again = reconcile(&Network, &routes, &|_| false).unwrap();
    assert!(again.applied.is_empty(), "nothing changes the second time");

    // Excluding the Wi-Fi removes its rule and routes.
    let excluded = reconcile(&Network, &routes, &|name| name.starts_with("wl")).unwrap();
    assert_eq!(excluded.applied.len(), 3);
    assert!(
        routes
            .current()
            .unwrap()
            .routes
            .iter()
            .all(|r| r.table == 10_003)
    );

    let removed = remove(&routes).unwrap();
    assert_eq!(removed.applied.len(), 3);
    assert_eq!(routes.current().unwrap(), State::default());
}

#[test]
fn a_refused_change_is_reported_and_the_rest_applied() {
    let refused = Change::AddRule(Rule {
        source: "192.168.5.31".parse().unwrap(),
        priority: 10_003,
        table: 10_003,
    });
    let routes = Routes {
        refuse: Some(refused),
        ..Routes::default()
    };
    let outcome = reconcile(&Network, &routes, &|_| false).unwrap();
    assert_eq!(outcome.failed.len(), 1);
    assert_eq!(outcome.failed[0].0, refused);
    assert_eq!(outcome.applied.len(), 5);
    log(&outcome);
    log_rp_filter(&outcome.uplinks);
}

#[test]
fn skips_excluded_and_virtual_interfaces() {
    let sysfs = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(sysfs.path().join("class/net/enP4p65s0/device")).unwrap();
    std::fs::create_dir_all(sysfs.path().join("class/net/veth0/device")).unwrap();
    std::fs::create_dir_all(sysfs.path().join("class/net/wg0")).unwrap();
    let settings = NetSettings::default();
    let skip = skipper(&settings, sysfs.path());
    assert!(!skip("enP4p65s0"));
    assert!(skip("veth0"), "excluded by default (veth*)");
    assert!(skip("wg0"), "virtual: no device");
    assert!(skip("missing"));
}

#[test]
fn reads_the_net_settings_from_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("helios.toml");
    std::fs::write(
        &config,
        "[modules.net]\nexclude = [\"wlP*\"]\n[identity]\npin = 3\n",
    )
    .unwrap();
    let settings = settings(&config).unwrap();
    assert!(settings.excludes("wlP2p33s0"));
    assert!(!settings.excludes("veth0"), "the list replaces the default");
    std::fs::write(&config, "[device]\n").unwrap();
    assert!(
        super::settings(&config).unwrap().excludes("veth0"),
        "defaults"
    );
    std::fs::write(&config, "[modules.net]\nexclude = 3\n").unwrap();
    assert!(
        super::settings(&config)
            .unwrap_err()
            .contains("[modules.net]")
    );
    assert!(super::settings(&dir.path().join("none.toml")).is_err());
    let _ = Route {
        table: 0,
        destination: (std::net::Ipv4Addr::UNSPECIFIED, 0),
        gateway: None,
        interface: 0,
        source: std::net::Ipv4Addr::UNSPECIFIED,
    };
}

#[test]
fn steering_runs_a_controller_per_automatic_uplink() {
    use crate::modules::net::shaping::auto::{Link, Signal, Signals};
    use crate::modules::net::shaping::kernel::ClassStats;
    let automatic = shaping::Rule {
        auto: true,
        ..shaping::Rule::fixed("wwan*", 3000)
    };
    let rules = [automatic.clone(), shaping::Rule::fixed("eth0", 9000)];
    let links = vec![(2, "eth0".to_owned()), (3, "wwan0".to_owned())];
    let queue = |sent_bytes| {
        BTreeMap::from([(
            3,
            Queue::Ours {
                kind: Some(Kind::Cake),
                rate_kbps: Some(3000),
                control: ClassStats::default(),
                stream: ClassStats {
                    sent_bytes,
                    delay_us: 2000,
                    ..ClassStats::default()
                },
            },
        )])
    };
    let mut signals = Signals::default();
    signals.links.insert(
        "wwan0".into(),
        Link {
            rtt_ms: 52.0,
            rtt_min_ms: 50.0,
            bitrate_kbps: 2900.0,
        },
    );
    let mut steering = Steering::default();
    let start = std::time::Instant::now();
    let first = steering.step(&rules, 30, &links, &queue(0), &signals, start);
    // Only the automatic uplink, at its start rate.
    assert_eq!(first, BTreeMap::from([("wwan0".to_owned(), 3000)]));
    // A second later: 3000 kbit/s sent of 3000, no delay beyond the board's own 2 ms. Fast start
    // doubles it.
    let second = steering.step(
        &rules,
        30,
        &links,
        &queue(375_000),
        &signals,
        start + Duration::from_secs(1),
    );
    assert_eq!(second["wwan0"], 6000);
    assert_eq!(steering.targets(&rules)["wwan0"], 6000);
    let mut status = BTreeMap::from([
        ("wwan0".to_owned(), Applied::applied(6000)),
        ("eth0".to_owned(), Applied::applied(9000)),
    ]);
    steering.annotate(&mut status);
    let annotated = status["wwan0"].auto.clone().expect("automatic");
    assert_eq!(
        (annotated.signal, annotated.delay_ms, annotated.baseline_ms),
        (Signal::Srtla, Some(0), Some(50))
    );
    assert!(status["eth0"].auto.is_none());
    assert_eq!(steering.names(), BTreeSet::from(["wwan0".to_owned()]));
    // A changed rule starts over.
    let changed = [shaping::Rule {
        max_kbps: Some(4000),
        ..automatic
    }];
    assert!(steering.targets(&changed).is_empty());
    let third = steering.step(
        &changed,
        30,
        &links,
        &queue(750_000),
        &signals,
        start + Duration::from_secs(2),
    );
    assert_eq!(third["wwan0"], 3000);
    // No automatic rule left: no controllers.
    let none = steering.step(
        &rules[1..],
        30,
        &links,
        &queue(750_000),
        &signals,
        start + Duration::from_secs(3),
    );
    assert!(none.is_empty() && steering.names().is_empty());
}
