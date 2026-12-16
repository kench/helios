use std::path::Path;
use std::time::Duration;

use super::{System, apply_on};
use crate::router::power::{Action, Request, write_request};

struct Run {
    result: Result<(), String>,
    slept: Vec<Duration>,
    went_down: Vec<Action>,
    output: String,
}

fn run(path: &Path, boot_id: Option<&str>, now: Duration) -> Run {
    let mut slept = Vec::new();
    let mut went_down = Vec::new();
    let mut output = Vec::new();
    let result = apply_on(
        path,
        System {
            boot_id: boot_id.map(str::to_owned),
            boottime: &mut || now,
            sleep: &mut |wait| slept.push(wait),
            go_down: &mut |action| {
                went_down.push(action);
                Ok(())
            },
        },
        &mut output,
    )
    .map_err(|failure| failure.message);
    Run {
        result,
        slept,
        went_down,
        output: String::from_utf8(output).unwrap(),
    }
}

fn leave(
    dir: &Path,
    action: Action,
    boot_id: Option<&str>,
    not_before: Duration,
) -> std::path::PathBuf {
    let path = dir.join("request");
    write_request(
        &path,
        &Request {
            action,
            boot_id: boot_id.map(str::to_owned),
            not_before_ms: u64::try_from(not_before.as_millis()).unwrap(),
            command_id: "cmd-1".to_owned(),
        },
    )
    .unwrap();
    path
}

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn no_request_does_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let run = run(&dir.path().join("request"), None, SECOND);
    assert_eq!(run.result, Ok(()));
    assert!(run.went_down.is_empty());
    assert_eq!(run.output, "No power request.\n");
}

#[test]
fn a_request_waits_until_its_time_then_goes_down() {
    let dir = tempfile::tempdir().unwrap();
    let path = leave(dir.path(), Action::Reboot, Some("boot-1"), 105 * SECOND);
    let run = run(&path, Some("boot-1"), 100 * SECOND);
    assert_eq!(run.result, Ok(()));
    assert_eq!(run.slept, [5 * SECOND]);
    assert_eq!(run.went_down, [Action::Reboot]);
    assert_eq!(run.output, "Restarting for request cmd-1.\n");
    assert!(!path.exists(), "the request is removed");
}

#[test]
fn a_late_request_goes_down_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = leave(dir.path(), Action::Poweroff, None, 100 * SECOND);
    let run = run(&path, Some("boot-1"), 130 * SECOND);
    assert_eq!(run.result, Ok(()));
    assert_eq!(run.slept, [Duration::ZERO]);
    assert_eq!(run.went_down, [Action::Poweroff]);
}

#[test]
fn a_stale_request_is_removed_and_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = leave(dir.path(), Action::Reboot, None, 100 * SECOND);
    let run = run(&path, None, 161 * SECOND);
    assert!(run.result.unwrap_err().contains("old"));
    assert!(run.went_down.is_empty());
    assert!(!path.exists());
}

#[test]
fn a_request_from_another_boot_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = leave(dir.path(), Action::Reboot, Some("boot-0"), 5 * SECOND);
    let run = run(&path, Some("boot-1"), SECOND);
    assert!(run.result.unwrap_err().contains("another boot"));
    assert!(run.went_down.is_empty());
}

#[test]
fn a_request_too_far_ahead_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = leave(dir.path(), Action::Reboot, None, 100 * SECOND);
    let run = run(&path, None, SECOND);
    assert!(run.result.unwrap_err().contains("wait"));
    assert!(run.went_down.is_empty());
}

#[test]
fn garbage_is_removed_and_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("request");
    std::fs::write(&path, r#"{"action":"suspend"}"#).unwrap();
    let run = run(&path, None, SECOND);
    assert!(run.result.unwrap_err().contains("not a power request"));
    assert!(run.went_down.is_empty());
    assert!(!path.exists());
}
