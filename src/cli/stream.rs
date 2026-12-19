//! `helios stream`: what the stream daemon reports (LLD 4, section 15), read on the device: the
//! `stream` shadow's inputs and profiles, as the cloud gets them. It asks the daemon over its
//! control socket with `report`, which leaves Helios's own connection and events alone, so it
//! needs root or the `helios` user, like the socket.

use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use super::Failure;
use crate::modules::stream::control::{self, Message};
use crate::router::Outcome;

/// How long to wait for the daemon's answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// The inputs, as JSON: USB cameras with their capture formats, USB audio devices, RTMP keys
    /// and the test pattern (the `stream` shadow's `inputs`). The formats are left out when the
    /// shadow is near AWS IoT's 8 KB limit. Run as root or the helios user.
    Inputs,
    /// The encoding profiles, as JSON (the `stream` shadow's `profiles`). Run as root or the
    /// helios user.
    Profiles,
}

impl Command {
    /// The shadow key the command prints.
    fn key(&self) -> &'static str {
        match self {
            Self::Inputs => "inputs",
            Self::Profiles => "profiles",
        }
    }
}

pub(super) fn run(command: Command, config: &Path, output: &mut dyn Write) -> Result<(), Failure> {
    // The identity's environment checks are the agent's, as for the daemon.
    let loaded = crate::config::Config::load(config, |_| true)
        .map_err(|error| Failure::config(error.to_string()))?;
    let settings = loaded.stream.ok_or_else(|| {
        Failure::config(format!(
            "[modules.stream] isn't enabled in {}",
            config.display()
        ))
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let shadow = runtime.block_on(report(
        &settings.control_socket,
        &settings.runtime_dir,
        ANSWER_TIMEOUT,
    ))?;
    write(&shadow, command.key(), output)
}

/// Writes the shadow's `key` as pretty JSON.
fn write(shadow: &Value, key: &str, output: &mut dyn Write) -> Result<(), Failure> {
    let Some(value) = shadow.get(key) else {
        return Err(Failure::error(format!(
            "the stream daemon hasn't reported its {key} yet; try again in a moment"
        )));
    };
    serde_json::to_writer_pretty(&mut *output, value).map_err(io::Error::from)?;
    writeln!(output)?;
    Ok(())
}

/// The stream daemon's latest `stream` shadow, from `report` on `socket`.
async fn report(socket: &Path, runtime_dir: &Path, wait: Duration) -> Result<Value, Failure> {
    // A daemon from before `report` takes any connection for Helios's and drops Helios. After an
    // upgrade, the old daemon runs until no stream is live, with this flag set: don't connect.
    if runtime_dir.join("restart-pending").exists() {
        return Err(Failure::error(
            "the stream daemon hasn't restarted since an upgrade (it waits until no stream is \
             live); try again once it has",
        ));
    }
    let stream = UnixStream::connect(socket).await.map_err(|error| {
        let hint = if error.kind() == io::ErrorKind::PermissionDenied {
            " (run as root or the helios user)"
        } else {
            ""
        };
        Failure::error(format!(
            "can't connect to the stream daemon at {}: {error}{hint}",
            socket.display()
        ))
    })?;
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(control::request(1, "report", json!({})).as_bytes())
        .await?;
    let mut lines = BufReader::new(reader).lines();
    let answer = tokio::time::timeout(wait, async {
        while let Some(line) = lines.next_line().await? {
            if let Some(Message::Response { id: 1, outcome }) = control::parse(&line) {
                return Ok::<_, io::Error>(Some(outcome));
            }
        }
        Ok(None)
    })
    .await;
    match answer {
        Err(_) => Err(Failure::error(format!(
            "no answer from the stream daemon within {} s",
            wait.as_secs()
        ))),
        Ok(Err(error)) => Err(error.into()),
        Ok(Ok(None)) => Err(Failure::error(
            "the stream daemon closed the connection (only root and the helios user may connect)",
        )),
        Ok(Ok(Some(Outcome::Ok(result)))) => Ok(result["shadow"].clone()),
        Ok(Ok(Some(Outcome::Err { message, .. }))) => Err(Failure::error(format!(
            "the stream daemon refused: {message}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio::net::UnixListener;

    use super::*;

    /// A daemon at `<dir>/control.sock` that answers one connection's first line with `answer`
    /// (given the request's ID), or closes it unanswered with `None`.
    fn fake_daemon(
        dir: &Path,
        answer: Option<fn(&Value) -> String>,
    ) -> (PathBuf, tokio::task::JoinHandle<String>) {
        let socket = dir.join("control.sock");
        let listener = UnixListener::bind(&socket).expect("listening");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("a connection");
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            let line = lines.next_line().await.expect("read").expect("a line");
            let Some(Message::Request { id, method, .. }) = control::parse(&line) else {
                panic!("not a request: {line}");
            };
            if let Some(answer) = answer {
                writer
                    .write_all(b"{\"jsonrpc\": \"2.0\", \"method\": \"event\"}\n")
                    .await
                    .expect("a notification first");
                writer
                    .write_all(answer(&id).as_bytes())
                    .await
                    .expect("answered");
            }
            method
        });
        (socket, task)
    }

    fn shadow(id: &Value) -> String {
        control::response(
            id,
            Outcome::Ok(json!({
                "version": "0.23.0",
                "shadow": {
                    "inputs": [{"type": "test"}],
                    "profiles": {"x264-720p": {"encoder": "ffmpeg"}},
                },
            })),
        )
    }

    #[tokio::test]
    async fn reads_the_inputs_and_profiles_with_report() {
        let dir = tempfile::tempdir().expect("directory");
        let (socket, daemon) = fake_daemon(dir.path(), Some(shadow));

        let report = report(&socket, dir.path(), ANSWER_TIMEOUT)
            .await
            .expect("a report");

        assert_eq!(daemon.await.expect("daemon"), "report");
        let mut output = Vec::new();
        write(&report, Command::Inputs.key(), &mut output).expect("written");
        let inputs: Value = serde_json::from_slice(&output).expect("JSON");
        assert_eq!(inputs[0]["type"], "test");
        let mut output = Vec::new();
        write(&report, Command::Profiles.key(), &mut output).expect("written");
        let profiles: Value = serde_json::from_slice(&output).expect("JSON");
        assert_eq!(profiles["x264-720p"]["encoder"], "ffmpeg");
    }

    #[test]
    fn a_shadow_without_the_key_says_so() {
        let error = write(&json!({}), "inputs", &mut Vec::new()).expect_err("nothing to show");
        assert!(
            error.message.contains("hasn't reported"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn waits_for_a_restart_after_an_upgrade() {
        let dir = tempfile::tempdir().expect("directory");
        std::fs::write(dir.path().join("restart-pending"), "").expect("flag");

        let error = report(&dir.path().join("control.sock"), dir.path(), ANSWER_TIMEOUT)
            .await
            .expect_err("refused");

        assert!(error.message.contains("upgrade"), "{}", error.message);
    }

    #[tokio::test]
    async fn says_where_it_looked_without_a_daemon() {
        let dir = tempfile::tempdir().expect("directory");
        let socket = dir.path().join("missing.sock");

        let error = report(&socket, dir.path(), ANSWER_TIMEOUT)
            .await
            .expect_err("no daemon");

        assert!(error.message.contains("missing.sock"), "{}", error.message);
        assert!(!error.config);
    }

    #[tokio::test]
    async fn a_refusal_or_a_closed_connection_is_an_error() {
        let dir = tempfile::tempdir().expect("directory");
        let (socket, daemon) = fake_daemon(
            dir.path(),
            Some(|id| control::response(id, Outcome::error("UNKNOWN_COMMAND", "unknown method"))),
        );
        let error = report(&socket, dir.path(), ANSWER_TIMEOUT)
            .await
            .expect_err("refused");
        daemon.await.expect("daemon");
        assert!(
            error.message.contains("refused: unknown method"),
            "{}",
            error.message
        );

        std::fs::remove_file(&socket).expect("removed");
        let (socket, daemon) = fake_daemon(dir.path(), None);
        let error = report(&socket, dir.path(), ANSWER_TIMEOUT)
            .await
            .expect_err("closed");
        daemon.await.expect("daemon");
        assert!(
            error.message.contains("closed the connection"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn gives_up_on_a_daemon_that_never_answers() {
        let dir = tempfile::tempdir().expect("directory");
        let socket = dir.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("listening");
        let silent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("a connection");
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });

        let error = report(&socket, dir.path(), Duration::from_millis(200))
            .await
            .expect_err("no answer");

        assert!(error.message.contains("no answer"), "{}", error.message);
        silent.abort();
    }

    #[test]
    fn a_config_without_the_stream_module_is_a_config_error() {
        let dir = tempfile::tempdir().expect("directory");
        let missing = dir.path().join("helios.toml");

        let error = run(Command::Inputs, &missing, &mut Vec::new()).expect_err("no config");

        assert!(error.config);
    }
}
