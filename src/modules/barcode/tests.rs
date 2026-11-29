use std::io::Write as _;
use std::sync::Arc;

use tokio::sync::mpsc;

use super::framer::{Filter, Framer, FramerSettings, Scan, Verdict};
use super::port::{FindError, Found, find};
use super::*;
use crate::mqtt::manager::{MqttHandle, Request as MqttRequest};
use crate::mqtt::shadow::{ShadowHandle, TestReports};
use crate::router::PendingCommand;

fn framer_settings() -> FramerSettings {
    BarcodeSettings::default().framer()
}

fn ms(start: Instant, millis: u64) -> Instant {
    start + Duration::from_millis(millis)
}

fn scan(text: &str) -> Scan {
    Scan {
        bytes: text.as_bytes().to_vec(),
        truncated: false,
    }
}

#[test]
fn a_gap_ends_a_scan_and_chunks_within_it_join() {
    let start = Instant::now();
    let mut framer = Framer::new(framer_settings());
    assert_eq!(framer.deadline(), None);
    assert!(framer.push(b"1048:", start).is_empty());
    assert!(framer.push(b"77047", ms(start, 20)).is_empty());
    assert_eq!(framer.deadline(), Some(ms(start, 70)));
    assert_eq!(framer.flush(ms(start, 69)), None);
    assert_eq!(framer.flush(ms(start, 70)), Some(scan("1048:77047")));
    assert_eq!(framer.deadline(), None);
    assert_eq!(framer.flush(ms(start, 500)), None);
}

#[test]
fn bytes_after_a_missed_gap_start_a_new_scan() {
    let start = Instant::now();
    let mut framer = Framer::new(framer_settings());
    framer.push(b"first", start);
    assert_eq!(framer.push(b"second", ms(start, 200)), vec![scan("first")]);
    assert_eq!(framer.flush(ms(start, 250)), Some(scan("second")));
}

#[test]
fn a_terminator_ends_scans_even_split_across_reads() {
    let start = Instant::now();
    let mut framer = Framer::new(FramerSettings {
        terminator: b"\r\n".to_vec(),
        ..framer_settings()
    });
    assert_eq!(framer.push(b"one\r\ntwo\r", start), vec![scan("one")]);
    assert_eq!(framer.push(b"\n\r\n", ms(start, 1)), vec![scan("two")]);
    // A terminator alone is no scan, and the gap still ends a scan without one.
    assert_eq!(framer.flush(ms(start, 100)), None);
    framer.push(b"three", ms(start, 200));
    assert_eq!(framer.flush(ms(start, 250)), Some(scan("three")));
}

#[test]
fn a_long_scan_is_cut_off_and_the_rest_dropped() {
    let start = Instant::now();
    let mut framer = Framer::new(FramerSettings {
        max_bytes: 4,
        ..framer_settings()
    });
    framer.push(b"abcdefgh", start);
    framer.push(b"ij", ms(start, 10));
    let cut = Scan {
        bytes: b"abcd".to_vec(),
        truncated: true,
    };
    assert_eq!(framer.flush(ms(start, 60)), Some(cut.clone()));
    // Exactly the limit isn't cut off.
    framer.push(b"wxyz", ms(start, 100));
    assert_eq!(framer.flush(ms(start, 150)), Some(scan("wxyz")));

    // With a terminator, the terminator still ends a scan that went past the limit.
    let mut framer = Framer::new(FramerSettings {
        max_bytes: 4,
        terminator: b"\r\n".to_vec(),
        ..framer_settings()
    });
    assert_eq!(
        framer.push(b"abcdefghij\r\nok\r\n", start),
        vec![cut, scan("ok")]
    );
    assert_eq!(
        framer.push(b"abcde\r\n", ms(start, 1)),
        vec![Scan {
            bytes: b"abcd".to_vec(),
            truncated: true,
        }]
    );
}

#[test]
fn repeats_are_counted_until_the_code_is_gone_for_the_window() {
    let start = Instant::now();
    let mut filter = Filter::new(&framer_settings());
    assert_eq!(filter.judge(scan("a"), start), Verdict::Report(scan("a")));
    assert_eq!(filter.judge(scan("a"), ms(start, 1500)), Verdict::Repeat);
    // The repeat restarted the window.
    assert_eq!(filter.judge(scan("a"), ms(start, 3000)), Verdict::Repeat);
    assert_eq!(
        filter.judge(scan("a"), ms(start, 5000)),
        Verdict::Report(scan("a"))
    );
    assert_eq!(
        filter.judge(scan("b"), ms(start, 5001)),
        Verdict::Report(scan("b"))
    );
    assert_eq!(
        filter.judge(scan("a"), ms(start, 5002)),
        Verdict::Report(scan("a"))
    );

    let mut off = Filter::new(&FramerSettings {
        repeat_window: Duration::ZERO,
        ..framer_settings()
    });
    assert_eq!(off.judge(scan("a"), start), Verdict::Report(scan("a")));
    assert_eq!(off.judge(scan("a"), start), Verdict::Report(scan("a")));
}

#[test]
fn at_most_the_limit_is_reported_a_second() {
    let start = Instant::now();
    let mut filter = Filter::new(&FramerSettings {
        max_per_s: 2,
        ..framer_settings()
    });
    assert!(matches!(filter.judge(scan("1"), start), Verdict::Report(_)));
    assert!(matches!(
        filter.judge(scan("2"), ms(start, 100)),
        Verdict::Report(_)
    ));
    assert_eq!(filter.judge(scan("3"), ms(start, 200)), Verdict::Dropped);
    assert!(matches!(
        filter.judge(scan("4"), ms(start, 1000)),
        Verdict::Report(_)
    ));
    assert_eq!(filter.judge(scan("5"), ms(start, 1050)), Verdict::Dropped);
    assert!(matches!(
        filter.judge(scan("6"), ms(start, 1100)),
        Verdict::Report(_)
    ));
}

#[test]
fn settings_are_checked() {
    let parse = |text: &str| toml::from_str::<BarcodeSettings>(text).map_err(|e| e.to_string());
    let defaults = parse("").unwrap().check().unwrap().unwrap();
    assert_eq!(defaults, BarcodeSettings::default());
    assert_eq!(parse("enabled = false").unwrap().check(), Ok(None));
    assert!(
        parse("engine_commands = true").is_err(),
        "not in this version"
    );
    let full = parse(
        "device = \"auto\"\nusb_path = \"2-1.2.3\"\nbaud = 9600\nframe_gap_ms = 5\n\
         terminator = \"\\r\\n\"\nmax_scan_bytes = 64\nrepeat_window_ms = 0\nmax_scans_per_s = 100\n\
         report = \"hash\"",
    )
    .unwrap()
    .check()
    .unwrap()
    .unwrap();
    assert_eq!(full.report, ReportMode::Hash);
    assert!(parse("report = \"text\"").is_err());
    for (text, wanted) in [
        ("device = \"ttyUSB0\"", "absolute path"),
        ("device = \"/dev/tty USB0\"", "absolute path"),
        (
            "device = \"/dev/ttyUSB0\"\nusb_path = \"2-1\"",
            "only applies",
        ),
        ("usb_path = \"usb2\"", "isn't a USB port"),
        ("baud = 1200", "must be one of"),
        ("frame_gap_ms = 1", "frame_gap_ms must be 5 to 1000"),
        ("max_scan_bytes = 70000", "max_scan_bytes"),
        ("repeat_window_ms = 60001", "repeat_window_ms"),
        ("max_scans_per_s = 0", "max_scans_per_s"),
        ("terminator = \";\"", "terminator must be"),
    ] {
        let error = parse(text).unwrap().check().unwrap_err();
        assert!(error.contains(wanted), "{text}: {error}");
    }
    assert!(parse("device = \"/dev/ttyUSB0\"").unwrap().check().is_ok());
}

/// A sysfs tree with USB serial ports: (tty, USB port, vendor, product).
fn sysfs(ports: &[(&str, &str, &str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("class/tty")).unwrap();
    for (tty, usb, vendor, product) in ports {
        let device = root
            .path()
            .join(format!("devices/platform/ci_hdrc.1/usb2/{usb}"));
        let port = device.join(format!("{usb}:1.0/{tty}"));
        std::fs::create_dir_all(port.join(format!("tty/{tty}"))).unwrap();
        std::fs::write(device.join("idVendor"), format!("{vendor}\n")).unwrap();
        std::fs::write(device.join("idProduct"), format!("{product}\n")).unwrap();
        std::os::unix::fs::symlink(&port, port.join(format!("tty/{tty}/device"))).unwrap();
        std::os::unix::fs::symlink(
            port.join(format!("tty/{tty}")),
            root.path().join(format!("class/tty/{tty}")),
        )
        .unwrap();
    }
    // Not a USB serial port.
    std::fs::create_dir_all(root.path().join("class/tty/ttymxc2")).unwrap();
    root
}

#[test]
fn finds_the_ft231x_port() {
    let found = |usb_path| {
        let tree = sysfs(&[
            ("ttyUSB0", "2-1.2.3", "0403", "6015"),
            ("ttyUSB1", "2-1.4", "067b", "2303"),
        ]);
        find(tree.path(), usb_path)
    };
    assert_eq!(
        found(None),
        Ok(Found {
            name: "ttyUSB0".into(),
            usb_path: Some("2-1.2.3".into())
        })
    );
    assert_eq!(found(Some("2-1.2.3")).map(|f| f.name), Ok("ttyUSB0".into()));
    assert_eq!(found(Some("2-1.4")), Err(FindError::NotFound));

    let two = sysfs(&[
        ("ttyUSB1", "2-1.4", "0403", "6015"),
        ("ttyUSB0", "2-1.2.3", "0403", "6015"),
    ]);
    assert_eq!(
        find(two.path(), None),
        Err(FindError::Ambiguous(vec![
            "ttyUSB0".into(),
            "ttyUSB1".into()
        ]))
    );
    assert_eq!(
        find(two.path(), Some("2-1.4")).map(|f| f.name),
        Ok("ttyUSB1".into())
    );
    assert_eq!(
        find(&two.path().join("missing"), None),
        Err(FindError::NotFound)
    );
}

/// A pseudo-terminal standing in for the engine: the controller end, and the terminal's path.
fn pty() -> (std::fs::File, String) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    (
        std::fs::File::from(controller),
        name.to_str().unwrap().to_owned(),
    )
}

#[test]
fn opens_the_port_raw_and_exclusively() {
    let (_controller, path) = pty();
    let fd = port::open(std::path::Path::new(&path), 115_200).unwrap();
    let settings = rustix::termios::tcgetattr(&fd).unwrap();
    assert_eq!(settings.input_speed(), 115_200);
    assert!(
        settings
            .control_modes
            .contains(rustix::termios::ControlModes::CS8)
    );
    assert!(
        !settings
            .local_modes
            .contains(rustix::termios::LocalModes::ICANON)
    );
    // TIOCEXCL: a second open fails (unless the tests run as root).
    if !rustix::process::geteuid().is_root() {
        assert!(port::open(std::path::Path::new(&path), 115_200).is_err());
    }
    drop(fd);
    assert!(port::open(std::path::Path::new("/nonexistent/ttyUSB9"), 115_200).is_err());
}

struct Setup {
    commands: mpsc::Sender<PendingCommand>,
    reports: TestReports,
    requests: mpsc::UnboundedReceiver<MqttRequest>,
    cancel: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<Result<(), ModuleError>>,
}

fn start(settings: BarcodeSettings, handle: BarcodeHandle, sysfs: PathBuf) -> Setup {
    let (mqtt, requests, _status) = MqttHandle::for_test();
    let (shadows, reports) = ShadowHandle::for_test();
    let (commands, receiver) = mpsc::channel(4);
    let cancel = tokio_util::sync::CancellationToken::new();
    let ctx = ModuleContext {
        commands: receiver,
        shadows,
        mqtt,
        sysfs,
        cancel: cancel.clone(),
    };
    let module = Arc::new(BarcodeModule {
        backoff: (Duration::from_millis(20), Duration::from_millis(40)),
        ..BarcodeModule::new(settings, handle)
    });
    let task = tokio::spawn(async move { module.run(ctx).await });
    Setup {
        commands,
        reports,
        requests,
        cancel,
        task,
    }
}

async fn report_where(reports: &mut TestReports, wanted: impl Fn(&Value) -> bool) -> Value {
    loop {
        let (shadow, reported) = tokio::time::timeout(Duration::from_secs(10), reports.recv())
            .await
            .expect("a report")
            .expect("reports open");
        assert_eq!(shadow, MODULE);
        let reported = Value::Object(reported);
        if wanted(&reported) {
            return reported;
        }
    }
}

async fn next_event(requests: &mut mpsc::UnboundedReceiver<MqttRequest>) -> (String, Value) {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), requests.recv())
            .await
            .expect("an event")
            .expect("requests open")
        {
            MqttRequest::Event(event) => return (event.kind().to_owned(), event.payload().clone()),
            MqttRequest::Now { .. } => {}
        }
    }
}

async fn command(setup: &Setup, name: &str) -> Outcome {
    let (pending, answer) = PendingCommand::for_test(MODULE, name, Value::Null);
    setup.commands.send(pending).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_scans_from_the_engine_and_notices_it_going() {
    let (mut controller, path) = pty();
    let handle = BarcodeHandle::default();
    let mut scans = handle.subscribe();
    let settings = BarcodeSettings {
        device: path.clone(),
        ..BarcodeSettings::default()
    };
    let mut setup = start(settings, handle, "/nonexistent".into());

    let reported = report_where(&mut setup.reports, |r| r["engine"]["present"] == true).await;
    assert_eq!(reported["engine"]["device"], path.as_str());
    assert_eq!(reported["mode"], "read-only");
    assert_eq!(reported["error"], Value::Null);

    // The engine sends the code's text alone (the replacement scanner, 2026-11-29).
    controller.write_all(b"1048:77047").unwrap();
    let (kind, payload) = next_event(&mut setup.requests).await;
    assert_eq!(kind, "barcode.scanned");
    assert_eq!(payload["data"], "1048:77047");
    assert_eq!(payload["encoding"], "utf8");
    assert_eq!(payload["length"], 10);
    assert_eq!(payload["truncated"], false);
    assert_eq!(
        payload["sha256"],
        "58eb3e6b42aacf4e9e07e934e8270dbbef9a00b4af95ae5a12b7b567c37e1ece"
    );
    let local = tokio::time::timeout(Duration::from_secs(5), scans.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(local.bytes, b"1048:77047");

    // The same code again at once is a repeat; a binary code goes as base64.
    controller.write_all(b"1048:77047").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    controller.write_all(&[0xff, 0x00, 0x41]).unwrap();
    let (_, binary) = next_event(&mut setup.requests).await;
    assert_eq!(
        (binary["data"].as_str(), binary["encoding"].as_str()),
        (Some("/wBB"), Some("base64"))
    );

    let Outcome::Ok(status) = command(&setup, "status").await else {
        panic!("status failed");
    };
    assert_eq!(
        (status["scans"].as_u64(), status["repeats"].as_u64()),
        (Some(2), Some(1))
    );
    assert!(status["last_scan_at"].is_string());
    assert!(matches!(
        command(&setup, "scanning").await,
        Outcome::Err { code, .. } if code == codes::UNKNOWN_COMMAND
    ));

    // The engine's port goes away: LOST, and the module keeps trying.
    drop(controller);
    let lost = report_where(&mut setup.reports, |r| r["engine"]["present"] == false).await;
    assert_eq!(lost["error"]["code"], "LOST");
    let failed = report_where(&mut setup.reports, |r| r["error"]["code"] == "OPEN_FAILED").await;
    assert!(failed["error"]["message"].as_str().unwrap().contains(&path));

    setup.cancel.cancel();
    assert_eq!(setup.task.await.unwrap(), Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hash_mode_leaves_the_text_out_and_none_sends_no_event() {
    for report in [ReportMode::Hash, ReportMode::None] {
        let (mut controller, path) = pty();
        let handle = BarcodeHandle::default();
        let mut scans = handle.subscribe();
        let settings = BarcodeSettings {
            device: path,
            report,
            ..BarcodeSettings::default()
        };
        let mut setup = start(settings, handle, "/nonexistent".into());
        report_where(&mut setup.reports, |r| r["engine"]["present"] == true).await;
        controller.write_all(b"1048:77047").unwrap();
        // Subscribers get the scan whatever `report` says.
        tokio::time::timeout(Duration::from_secs(5), scans.recv())
            .await
            .unwrap()
            .unwrap();
        if report == ReportMode::Hash {
            let (_, payload) = next_event(&mut setup.requests).await;
            assert!(payload.get("data").is_none() && payload.get("encoding").is_none());
            assert_eq!(payload["length"], 10);
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !std::iter::from_fn(|| setup.requests.try_recv().ok())
                    .any(|request| matches!(request, MqttRequest::Event(_)))
            );
        }
        setup.cancel.cancel();
        setup.task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_a_missing_or_ambiguous_engine() {
    let tree = sysfs(&[]);
    let mut setup = start(
        BarcodeSettings::default(),
        BarcodeHandle::default(),
        tree.path().into(),
    );
    let missing = report_where(&mut setup.reports, |r| !r["error"].is_null()).await;
    assert_eq!(missing["error"]["code"], "NOT_FOUND");
    assert_eq!(missing["engine"]["device"], Value::Null);
    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();

    let two = sysfs(&[
        ("ttyUSB0", "2-1.2.3", "0403", "6015"),
        ("ttyUSB1", "2-1.4", "0403", "6015"),
    ]);
    let mut setup = start(
        BarcodeSettings::default(),
        BarcodeHandle::default(),
        two.path().into(),
    );
    let ambiguous = report_where(&mut setup.reports, |r| !r["error"].is_null()).await;
    assert_eq!(ambiguous["error"]["code"], "AMBIGUOUS");
    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();

    // Found in sysfs, but /dev/ttyUSB0 here isn't the fixture's: OPEN_FAILED, with the path.
    let one = sysfs(&[("ttyUSB0", "2-1.2.3", "0403", "6015")]);
    let dev = tempfile::tempdir().unwrap();
    let (mqtt, _requests, _status) = MqttHandle::for_test();
    let (shadows, mut reports) = ShadowHandle::for_test();
    let cancel = tokio_util::sync::CancellationToken::new();
    let ctx = ModuleContext {
        commands: mpsc::channel(1).1,
        shadows,
        mqtt,
        sysfs: one.path().into(),
        cancel: cancel.clone(),
    };
    let module = BarcodeModule {
        dev: dev.path().into(),
        ..BarcodeModule::new(BarcodeSettings::default(), BarcodeHandle::default())
    };
    let task = tokio::spawn(async move { module.run(ctx).await });
    let failed = report_where(&mut reports, |r| !r["error"].is_null()).await;
    assert_eq!(failed["error"]["code"], "OPEN_FAILED");
    assert_eq!(failed["engine"]["usb_path"], "2-1.2.3");
    cancel.cancel();
    task.await.unwrap().unwrap();
}
