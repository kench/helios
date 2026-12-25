use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::visca::{self, Failure, Reply, Timing, Wait};
use super::{Camera, MAX_CAMERAS, PtzModule, is_local};
use crate::modules::{Module, ModuleContext};
use crate::mqtt::manager::MqttHandle;
use crate::mqtt::shadow::{ShadowHandle, TestReports};
use crate::router::{Outcome, PendingCommand};

const FAST: Timing = Timing {
    resend: Duration::from_millis(50),
    ack: Duration::from_millis(300),
    completion: Duration::from_millis(600),
};

#[test]
fn builds_the_visca_messages_and_header() {
    assert_eq!(visca::recall(3), [0x81, 0x01, 0x04, 0x3f, 0x02, 0x03, 0xff]);
    assert_eq!(visca::save(255), [0x81, 0x01, 0x04, 0x3f, 0x01, 0xff, 0xff]);
    assert_eq!(visca::home(), [0x81, 0x01, 0x06, 0x04, 0xff]);
    assert_eq!(
        visca::datagram(0x0102_0304, &visca::home()),
        [
            0x01, 0x00, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x81, 0x01, 0x06, 0x04, 0xff
        ]
    );
}

#[test]
fn reads_replies_with_or_without_their_header() {
    let header = [0x01, 0x11, 0x00, 0x03, 0x00, 0x00, 0x00, 0x07];
    let with = |message: &[u8]| [header.as_slice(), message].concat();
    assert_eq!(visca::reply(&[0x90, 0x41, 0xff]), Reply::Ack);
    assert_eq!(visca::reply(&with(&[0x90, 0x42, 0xff])), Reply::Ack);
    assert_eq!(visca::reply(&[0x90, 0x51, 0xff]), Reply::Completion);
    assert_eq!(visca::reply(&with(&[0x90, 0x51, 0xff])), Reply::Completion);
    assert_eq!(visca::reply(&[0x90, 0x61, 0x41, 0xff]), Reply::Error(0x41));
    assert_eq!(
        visca::reply(&with(&[0x90, 0x60, 0x02, 0xff])),
        Reply::Error(0x02)
    );
    assert_eq!(visca::reply(&[0x90, 0x41]), Reply::Other);
    assert_eq!(visca::reply(&[]), Reply::Other);
    // A control reply (01 11 isn't its type) isn't read as a VISCA one.
    assert_eq!(
        visca::reply(&[0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01]),
        Reply::Other
    );
}

#[test]
fn only_local_addresses_are_allowed() {
    for local in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.5.40",
        "169.254.10.20",
        "fd12:3456:789a::40",
        "fc00::1",
    ] {
        assert!(is_local(local.parse().unwrap()), "{local}");
    }
    for other in [
        "8.8.8.8",
        "172.32.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:192.168.5.40",
        "ff02::1",
    ] {
        assert!(!is_local(other.parse().unwrap()), "{other}");
    }
}

#[test]
fn ptz_command_vectors_from_the_contract() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/ptz-commands-v1.json");
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect("vectors (contract with the ptz commands)"),
    )
    .expect("JSON");
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() >= 26);
    for case in cases {
        let args = &case["args"];
        let parsed = match case["command"].as_str().expect("command") {
            "helios-ptz-camera-set-v1" => super::args::camera_set(args).map(|_| ()),
            "helios-ptz-camera-remove-v1" | "helios-ptz-home-v1" => {
                super::args::camera_only(args).map(|_| ())
            }
            "helios-ptz-preset-recall-v1" | "helios-ptz-preset-save-v1" => {
                super::args::preset(args).map(|_| ())
            }
            other => panic!("unknown command {other}"),
        };
        let valid = case["valid"].as_bool().expect("valid");
        assert_eq!(parsed.is_ok(), valid, "{}: {parsed:?}", case["name"]);
    }
}

/// A camera on loopback that answers each command with `replies`, and counts what it got.
struct FakeCamera {
    address: SocketAddr,
    received: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl FakeCamera {
    /// `replies(n)`: what to send back for the `n`th datagram (from 0).
    async fn start(replies: fn(usize) -> Vec<Vec<u8>>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            let mut buffer = [0_u8; 64];
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let n = {
                    let mut log = log.lock().unwrap();
                    log.push(buffer[..length].to_vec());
                    log.len() - 1
                };
                for reply in replies(n) {
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        });
        Self { address, received }
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().clone()
    }
}

fn ack_then_completion(_: usize) -> Vec<Vec<u8>> {
    vec![vec![0x90, 0x41, 0xff], vec![0x90, 0x51, 0xff]]
}

#[tokio::test]
async fn waits_for_the_ack_or_the_completion() {
    let camera = FakeCamera::start(ack_then_completion).await;
    visca::send(camera.address, 7, &visca::recall(3), Wait::Ack, FAST)
        .await
        .unwrap();
    visca::send(camera.address, 8, &visca::save(3), Wait::Completion, FAST)
        .await
        .unwrap();
    let received = camera.received();
    assert_eq!(received[0], visca::datagram(7, &visca::recall(3)));
    assert_eq!(received[1], visca::datagram(8, &visca::save(3)));
}

#[tokio::test]
async fn reports_the_cameras_error() {
    let camera = FakeCamera::start(|_| vec![vec![0x90, 0x61, 0x41, 0xff]]).await;
    assert_eq!(
        visca::send(camera.address, 1, &visca::home(), Wait::Ack, FAST).await,
        Err(Failure::Camera(0x41))
    );
}

#[tokio::test]
async fn sends_again_once_when_nothing_comes_back() {
    // The first datagram is lost; the second is answered.
    let camera = FakeCamera::start(|n| {
        if n == 0 {
            vec![]
        } else {
            vec![vec![0x90, 0x41, 0xff]]
        }
    })
    .await;
    visca::send(camera.address, 4, &visca::home(), Wait::Ack, FAST)
        .await
        .unwrap();
    let received = camera.received();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0], received[1], "the same sequence number");
}

#[tokio::test]
async fn a_silent_camera_is_no_answer() {
    let camera = FakeCamera::start(|_| vec![]).await;
    assert_eq!(
        visca::send(camera.address, 1, &visca::home(), Wait::Ack, FAST).await,
        Err(Failure::NoAnswer)
    );
    assert_eq!(camera.received().len(), 2, "sent, then sent once more");
}

#[tokio::test]
async fn a_completion_wait_ignores_the_ack() {
    // Only an ACK: a save that never completes isn't done.
    let camera = FakeCamera::start(|_| vec![vec![0x90, 0x41, 0xff]]).await;
    assert_eq!(
        visca::send(camera.address, 1, &visca::save(1), Wait::Completion, FAST).await,
        Err(Failure::NoAnswer)
    );
    assert_eq!(camera.received().len(), 1, "an ACK stops the resend");
}

/// The module with its store in `dir`, allowing loopback cameras.
fn test_module(dir: &std::path::Path) -> Arc<PtzModule> {
    Arc::new(PtzModule {
        store: dir.join("ptz/cameras.json"),
        timing: FAST,
        allowed: |_| true,
        sequence: AtomicU32::new(0),
    })
}

/// Runs `module`, returning its command queue and reports.
fn run(module: &Arc<PtzModule>) -> (mpsc::Sender<PendingCommand>, TestReports) {
    let (commands, queue) = mpsc::channel(4);
    let (mqtt, _requests, _status) = MqttHandle::for_test();
    let (shadows, reports) = ShadowHandle::for_test();
    let ctx = ModuleContext {
        commands: queue,
        shadows,
        mqtt,
        sysfs: "/sys".into(),
        cancel: Default::default(),
    };
    let module = Arc::clone(module);
    tokio::spawn(async move { module.run(ctx).await });
    (commands, reports)
}

async fn ask(commands: &mpsc::Sender<PendingCommand>, name: &str, args: Value) -> Outcome {
    let (pending, answer) = PendingCommand::for_test("ptz", name, args);
    commands.send(pending).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("an answer")
        .expect("answered")
}

async fn next_report(reports: &mut TestReports) -> Value {
    let (shadow, reported) = tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .expect("a report")
        .expect("reports open");
    assert_eq!(shadow, "ptz");
    Value::Object(reported)
}

fn ok(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok(value) => value,
        Outcome::Err { code, message } => panic!("{code}: {message}"),
    }
}

fn code(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Err { code, .. } => code,
        Outcome::Ok(value) => panic!("succeeded: {value}"),
    }
}

#[tokio::test]
async fn keeps_cameras_reports_them_and_controls_them() {
    let dir = tempfile::tempdir().unwrap();
    let camera = FakeCamera::start(ack_then_completion).await;
    let module = test_module(dir.path());
    let (commands, mut reports) = run(&module);
    assert_eq!(next_report(&mut reports).await, json!({"cameras": {}}));

    let set = json!({
        "camera_id": "stage-left",
        "name": "Stage left",
        "address": camera.address.ip().to_string(),
        "port": camera.address.port(),
    });
    assert_eq!(
        ok(ask(&commands, "camera.set", set).await),
        json!({"accepted": true})
    );
    assert_eq!(
        next_report(&mut reports).await,
        json!({"cameras": {"stage-left": {
            "name": "Stage left",
            "address": "127.0.0.1",
            "port": camera.address.port(),
        }}})
    );
    assert!(
        camera.received().is_empty(),
        "saving a camera doesn't contact it"
    );

    let recalled = ok(ask(
        &commands,
        "preset.recall",
        json!({"camera_id": "stage-left", "preset": 3}),
    )
    .await);
    assert_eq!(recalled["accepted"], true);
    assert!(recalled["at"].is_string());
    let saved = ok(ask(
        &commands,
        "preset.save",
        json!({"camera_id": "stage-left", "preset": 4}),
    )
    .await);
    assert_eq!(saved["accepted"], true);
    assert_eq!(
        ok(ask(&commands, "home", json!({"camera_id": "stage-left"})).await)["accepted"],
        true
    );
    let messages: Vec<Vec<u8>> = camera.received().iter().map(|d| d[8..].to_vec()).collect();
    assert_eq!(messages, [visca::recall(3), visca::save(4), visca::home()]);
    let received = camera.received();
    assert_ne!(
        received[0][4..8],
        received[1][4..8],
        "each command has its own sequence number"
    );

    // Another run reads the store.
    let again = test_module(dir.path());
    let (_again, mut again_reports) = run(&again);
    assert_eq!(
        next_report(&mut again_reports).await["cameras"]["stage-left"]["name"],
        "Stage left"
    );

    assert_eq!(
        ok(ask(
            &commands,
            "camera.remove",
            json!({"camera_id": "stage-left"})
        )
        .await),
        json!({"removed": true})
    );
    assert_eq!(next_report(&mut reports).await, json!({"cameras": {}}));
    assert_eq!(
        ok(ask(
            &commands,
            "camera.remove",
            json!({"camera_id": "stage-left"})
        )
        .await),
        json!({"removed": false})
    );
}

#[tokio::test]
async fn refuses_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let silent = FakeCamera::start(|_| vec![]).await;
    let erring = FakeCamera::start(|_| vec![vec![0x90, 0x61, 0x02, 0xff]]).await;
    let module = test_module(dir.path());
    let (commands, _reports) = run(&module);
    let refusal = |outcome: Outcome| ok(outcome)["reason"].as_str().unwrap().to_owned();

    assert_eq!(
        refusal(
            ask(
                &commands,
                "camera.set",
                json!({"camera_id": "c", "address": "1.2.3"})
            )
            .await
        ),
        "invalid_address"
    );
    assert_eq!(
        refusal(ask(&commands, "home", json!({"camera_id": "nope"})).await),
        "unknown_camera"
    );
    for (id, camera) in [("silent", &silent), ("erring", &erring)] {
        let set = json!({
            "camera_id": id,
            "address": camera.address.ip().to_string(),
            "port": camera.address.port(),
        });
        ok(ask(&commands, "camera.set", set).await);
    }
    assert_eq!(
        refusal(
            ask(
                &commands,
                "preset.recall",
                json!({"camera_id": "silent", "preset": 1})
            )
            .await
        ),
        "no_answer"
    );
    assert_eq!(
        refusal(
            ask(
                &commands,
                "preset.recall",
                json!({"camera_id": "erring", "preset": 200})
            )
            .await
        ),
        "camera_error"
    );
    assert_eq!(
        code(
            &ask(
                &commands,
                "preset.recall",
                json!({"camera_id": "silent", "preset": 256})
            )
            .await
        ),
        "INVALID_MESSAGE"
    );
    assert_eq!(
        code(&ask(&commands, "pan", json!({"camera_id": "silent"})).await),
        "UNKNOWN_COMMAND"
    );
}

#[tokio::test]
async fn keeps_at_most_sixteen_cameras() {
    let dir = tempfile::tempdir().unwrap();
    let module = test_module(dir.path());
    let (commands, _reports) = run(&module);
    for n in 0..MAX_CAMERAS {
        let set = json!({"camera_id": format!("cam-{n}"), "address": "192.168.5.40"});
        ok(ask(&commands, "camera.set", set).await);
    }
    let one_more = json!({"camera_id": "cam-16", "address": "192.168.5.40"});
    assert_eq!(
        ok(ask(&commands, "camera.set", one_more).await)["reason"],
        "too_many"
    );
    // Replacing one is still fine.
    let replace = json!({"camera_id": "cam-3", "address": "192.168.5.41", "port": 1259});
    assert_eq!(
        ok(ask(&commands, "camera.set", replace).await)["accepted"],
        true
    );
}

#[tokio::test]
async fn refuses_addresses_beyond_the_lan() {
    let dir = tempfile::tempdir().unwrap();
    // The module as configured, with its store in the test's directory.
    let settings = super::PtzSettings {
        store: dir.path().join("cameras.json"),
        ..super::PtzSettings::default()
    };
    let module = Arc::new(PtzModule::new(&settings));
    let (commands, _reports) = run(&module);
    for address in ["8.8.8.8", "127.0.0.1", "2001:db8::1"] {
        let set = json!({"camera_id": "cam", "address": address});
        assert_eq!(
            ok(ask(&commands, "camera.set", set).await)["reason"],
            "not_local",
            "{address}"
        );
    }
    assert!(!dir.path().join("cameras.json").exists(), "nothing saved");
}

#[test]
fn the_store_round_trips_and_drops_bad_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ptz/cameras.json");
    assert!(super::load(&path).unwrap().is_empty(), "no store yet");
    let mut cameras = std::collections::BTreeMap::new();
    cameras.insert(
        "lectern".to_owned(),
        Camera {
            name: None,
            address: "fd12::40".parse::<IpAddr>().unwrap(),
            port: 52381,
        },
    );
    super::save(&path, &cameras).unwrap();
    assert_eq!(super::load(&path).unwrap(), cameras);
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    std::fs::write(
        &path,
        r#"{"cameras": {"Bad": {"address": "192.168.5.1", "port": 1}, "ok": {"address": "192.168.5.2", "port": 2}}}"#,
    )
    .unwrap();
    assert_eq!(
        super::load(&path).unwrap().keys().collect::<Vec<_>>(),
        ["ok"]
    );
    std::fs::write(&path, "not json").unwrap();
    assert!(super::load(&path).is_err());
}

#[test]
fn the_store_defaults_to_the_state_directory_and_must_be_absolute() {
    let settings = |text: &str| toml::from_str::<super::PtzSettings>(text).unwrap().check();
    let default = settings("").unwrap().unwrap();
    assert_eq!(default.store, std::path::Path::new(super::DEFAULT_STORE));
    let moved = settings("store = \"/var/packages/helios/var/ptz/cameras.json\"")
        .unwrap()
        .unwrap();
    assert_eq!(
        moved.store,
        std::path::Path::new("/var/packages/helios/var/ptz/cameras.json")
    );
    assert_eq!(
        settings("store = \"cameras.json\""),
        Err("modules.ptz.store must be an absolute path".into())
    );
    assert!(toml::from_str::<super::PtzSettings>("stores = \"/x\"").is_err());
}
