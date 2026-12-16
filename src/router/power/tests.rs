use std::time::Duration;

use serde_json::{Map, Value, json};

use super::{Action, Request, Settings, live_streams, start};
use crate::mqtt::shadow::ShadowHandle;
use crate::router::{Outcome, PendingCommand, codes};

struct Fixture {
    commands: tokio::sync::mpsc::Sender<PendingCommand>,
    shadows: ShadowHandle,
    request: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let request = dir.path().join("request");
    let (shadows, _reports) = ShadowHandle::detached();
    let (commands, receiver) = tokio::sync::mpsc::channel(4);
    let _task = start(
        receiver,
        shadows.clone(),
        Settings {
            request: request.clone(),
            delay: Duration::from_secs(5),
            boot_id: Some("boot-1".to_owned()),
        },
    );
    Fixture {
        commands,
        shadows,
        request,
        _dir: dir,
    }
}

impl Fixture {
    async fn send(&self, name: &str, args: Value) -> Outcome {
        let (pending, answer) = PendingCommand::for_test("power", name, args);
        self.commands.send(pending).await.unwrap();
        answer.await.unwrap()
    }

    fn request(&self) -> Option<Request> {
        let text = std::fs::read_to_string(&self.request).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    }

    fn streams(&self, streams: Value) {
        let mut reported = Map::new();
        reported.insert("streams".to_owned(), streams);
        self.shadows.report("stream", reported);
    }
}

fn ok(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok(value) => value,
        Outcome::Err { code, message } => panic!("{code}: {message}"),
    }
}

#[tokio::test]
async fn a_reboot_leaves_a_request_and_answers_when() {
    let fixture = fixture();
    let before = super::boottime();
    let answer = ok(fixture.send("reboot", json!({})).await);
    assert_eq!(answer["accepted"], true);
    assert_eq!(answer["action"], "reboot");
    assert!(answer["at"].as_str().is_some_and(|at| at.ends_with('Z')));
    let request = fixture.request().expect("a request");
    assert_eq!(request.action, Action::Reboot);
    assert_eq!(request.boot_id.as_deref(), Some("boot-1"));
    assert_eq!(request.command_id, "test-reboot");
    let not_before = Duration::from_millis(request.not_before_ms);
    assert!(not_before >= before + Duration::from_secs(5) - Duration::from_millis(1));
    assert!(not_before <= super::boottime() + Duration::from_secs(5));
}

#[tokio::test]
async fn a_poweroff_says_poweroff() {
    let fixture = fixture();
    let answer = ok(fixture.send("poweroff", json!({"force": false})).await);
    assert_eq!(answer["action"], "poweroff");
    assert_eq!(fixture.request().unwrap().action, Action::Poweroff);
}

#[tokio::test]
async fn live_streams_refuse_and_leave_nothing() {
    let fixture = fixture();
    fixture.streams(json!({
        "pocket": {"desired": "live", "state": "waiting_for_input"},
        "relay": {"desired": "stopped", "state": "live"},
        "spare": {"desired": "stopped", "state": "stopped"},
    }));
    let answer = ok(fixture.send("reboot", json!({})).await);
    assert_eq!(
        answer,
        json!({"accepted": false, "live_streams": ["pocket", "relay"]})
    );
    assert!(fixture.request().is_none());
}

#[tokio::test]
async fn force_goes_ahead_with_live_streams() {
    let fixture = fixture();
    fixture.streams(json!({"pocket": {"desired": "live", "state": "live"}}));
    let answer = ok(fixture.send("poweroff", json!({"force": true})).await);
    assert_eq!(answer["accepted"], true);
    assert!(fixture.request().is_some());
}

#[tokio::test]
async fn a_second_command_gets_the_first_ones_answer() {
    let fixture = fixture();
    let first = ok(fixture.send("reboot", json!({})).await);
    std::fs::remove_file(&fixture.request).unwrap();
    let second = ok(fixture.send("poweroff", json!({"force": true})).await);
    assert_eq!(second, first);
    assert!(fixture.request().is_none(), "nothing new was left");
}

#[tokio::test]
async fn invalid_arguments_change_nothing() {
    let fixture = fixture();
    for args in [
        json!([]),
        json!({"force": "true"}),
        json!({"force": null}),
        json!({"delay_s": 60}),
    ] {
        let outcome = fixture.send("reboot", args.clone()).await;
        assert!(
            matches!(&outcome, Outcome::Err { code, .. } if code == codes::INVALID_MESSAGE),
            "{args}: {outcome:?}"
        );
    }
    assert!(fixture.request().is_none());
}

#[tokio::test]
async fn an_unknown_command_is_unknown() {
    let fixture = fixture();
    let outcome = fixture.send("suspend", json!({})).await;
    assert!(matches!(outcome, Outcome::Err { code, .. } if code == codes::UNKNOWN_COMMAND));
}

#[tokio::test]
async fn a_request_that_cant_be_left_is_an_internal_error() {
    let dir = tempfile::tempdir().unwrap();
    let (shadows, _reports) = ShadowHandle::detached();
    let (commands, receiver) = tokio::sync::mpsc::channel(4);
    let _task = start(
        receiver,
        shadows,
        Settings {
            request: dir.path().join("missing").join("request"),
            delay: Duration::from_secs(5),
            boot_id: None,
        },
    );
    let (pending, answer) = PendingCommand::for_test("power", "reboot", json!({}));
    commands.send(pending).await.unwrap();
    let outcome = answer.await.unwrap();
    assert!(matches!(outcome, Outcome::Err { code, .. } if code == codes::INTERNAL));
    // Not on its way, so the next one tries again.
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    let (pending, answer) = PendingCommand::for_test("power", "reboot", json!({}));
    commands.send(pending).await.unwrap();
    assert!(matches!(answer.await.unwrap(), Outcome::Ok(_)));
}

#[test]
fn no_stream_shadow_means_no_live_streams() {
    assert!(live_streams(None).is_empty());
    assert!(live_streams(Some(&Map::new())).is_empty());
}

#[test]
fn the_request_matches_what_power_apply_reads() {
    let request = Request {
        action: Action::Poweroff,
        boot_id: Some("b".to_owned()),
        not_before_ms: 1234,
        command_id: "c".to_owned(),
    };
    let text = serde_json::to_string(&request).unwrap();
    assert_eq!(
        text,
        r#"{"action":"poweroff","boot_id":"b","not_before_ms":1234,"command_id":"c"}"#
    );
}

#[test]
fn power_command_vectors_from_the_contract() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/power-commands-v1.json");
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect("vectors (contract submodule at v0.13.0 or later)"),
    )
    .expect("JSON");
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() >= 13);
    for case in cases {
        let command = case["command"].as_str().expect("command");
        assert!(
            ["helios-power-reboot-v1", "helios-power-poweroff-v1"].contains(&command),
            "{command}"
        );
        let parsed = super::force(&case["args"]);
        let valid = case["valid"].as_bool().expect("valid");
        assert_eq!(parsed.is_ok(), valid, "{}: {parsed:?}", case["name"]);
    }
}
