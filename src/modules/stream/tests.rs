//! Stream module tests: the settings, ffmpeg's arguments and progress, and the module with a
//! fake spawner, fake cameras and Tokio's paused clock.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::ffmpeg::{self, CameraNodes, ProgressParser};
use super::process::{self, BoxFuture, Job, JobEvent, JobSpec, Spawner, Tagged};
use super::settings::StreamSettings;
use super::{ModuleContext, StreamModule, v4l2};
use crate::modules::Module;
use crate::modules::usb::{UsbDevice, UsbHandle, UsbSnapshot};
use crate::mqtt::manager::{MqttHandle, Request as MqttRequest};
use crate::mqtt::shadow::{ShadowHandle, TestReports};
use crate::router::{Outcome, PendingCommand, codes};

const WAIT: Duration = Duration::from_secs(600);

const CONFIG: &str = r#"
ffmpeg = "/opt/ffmpeg"
metrics_interval_s = 10

[outputs.main]
mode = "direct"
host = "ingest.example.com"
port = 4001
latency_ms = 1500
passphrase = "not-a-secret-123"

[profiles.cam]
video = "libx264"
bitrate_kbps = 4000
min_bitrate_kbps = 1000
max_bitrate_kbps = 8000
gop_s = 2
scale = "1280x720"
audio = "aac"
input = { format = "mjpeg", size = "1920x1080", fps = 30 }

[streams.camera]
source = { type = "camera", video = "usb:1-1.3", audio = "usb:1-1.3" }
profile = "cam"
output = "main"
streamid = "publish/live/backpack"
"#;

pub(super) fn settings(text: &str) -> StreamSettings {
    toml::from_str::<StreamSettings>(text)
        .expect("settings")
        .check()
        .expect("valid")
        .expect("enabled")
}

fn refused(text: &str) -> String {
    toml::from_str::<StreamSettings>(text)
        .expect("parses")
        .check()
        .expect_err("refused")
}

#[test]
fn accepts_a_camera_stream_to_a_direct_output() {
    let settings = settings(CONFIG);
    assert_eq!(settings.streams["camera"].output, "main");
    assert_eq!(settings.metrics_interval(), Duration::from_secs(10));
    assert!(settings.metrics);
    assert!(
        toml::from_str::<StreamSettings>("enabled = false")
            .expect("parses")
            .check()
            .expect("valid")
            .is_none()
    );
}

#[test]
fn refuses_what_this_version_cannot_run_and_bad_values() {
    for (from, to, message) in [
        (
            "mode = \"direct\"",
            "mode = \"srtla\"",
            "uplinks must name at least one uplink",
        ),
        (
            "mode = \"direct\"",
            "mode = \"udp\"",
            "mode must be direct or srtla",
        ),
        (
            "type = \"camera\", video = \"usb:1-1.3\", audio = \"usb:1-1.3\"",
            "type = \"rtmp\"",
            "RTMP sources need [modules.stream.rtmp_ingest] enabled",
        ),
        ("not-a-secret-123", "short", "passphrase must be 10 to 79"),
        ("not-a-secret-123", "has space in it", "passphrase must be"),
        (
            "bitrate_kbps = 4000",
            "bitrate_kbps = 9000",
            "bitrate_kbps must be within",
        ),
        (
            "video = \"libx264\"",
            "video = \"vp9\"",
            "video must be one of",
        ),
        ("audio = \"aac\"", "audio = \"copy\"", "raw PCM"),
        ("gop_s = 2", "gop_s = 0", "gop_s must be 1 to 10"),
        (
            "scale = \"1280x720\"",
            "scale = \"big\"",
            "scale must be WIDTHxHEIGHT",
        ),
        ("format = \"mjpeg\"", "format = \"mj peg\"", "input.format"),
        ("fps = 30", "fps = 999", "input.fps"),
        (
            "streamid = \"publish/live/backpack\"",
            "streamid = \"a&b\"",
            "streamid must be",
        ),
        ("profile = \"cam\"", "profile = \"other\"", "no profile"),
        ("output = \"main\"", "output = \"other\"", "no output"),
        (
            "video = \"usb:1-1.3\", audio",
            "video = \"/dev/video0\", audio",
            "must be usb:<port>",
        ),
        (
            "latency_ms = 1500",
            "latency_ms = 5",
            "latency_ms must be 20 to 30000",
        ),
        (
            "host = \"ingest.example.com\"",
            "host = \"a b\"",
            "host must be",
        ),
        (
            "metrics_interval_s = 10",
            "metrics_interval_s = 61",
            "metrics_interval_s must be 5 to 60",
        ),
        ("[streams.camera]", "[streams.\"bad name\"]", "names are"),
    ] {
        let text = CONFIG.replacen(from, to, 1);
        let error = refused(&text);
        assert!(error.contains(message), "{to}: {error}");
    }
    let copy_with_scale = CONFIG.replacen("video = \"libx264\"", "video = \"copy\"", 1);
    assert!(refused(&copy_with_scale).contains("scale needs an encoder"));
    let keyed = CONFIG.replacen("usb:1-1.3\", audio", "0bda:5830:CAM1\", audio", 1);
    settings(&keyed);
}

fn target<'a>(output: &'a super::settings::Output, streamid: &'a str) -> ffmpeg::Target<'a> {
    ffmpeg::Target {
        output,
        streamid,
        sender_port: None,
        record: None,
    }
}

fn nodes(audio: bool) -> CameraNodes {
    CameraNodes {
        video: "/dev/video2".into(),
        audio: audio.then(|| "hw:1,0".to_owned()),
    }
}

#[test]
fn builds_camera_arguments_from_the_profile() {
    let settings = settings(CONFIG);
    let args = ffmpeg::camera_args(
        &settings.profiles["cam"],
        target(&settings.outputs["main"], "publish/live/backpack"),
        &nodes(true),
        5000,
    )
    .join(" ");
    for part in [
        "-progress pipe:1",
        "-f v4l2 -thread_queue_size 512 -input_format mjpeg -video_size 1920x1080 -framerate 30 -i /dev/video2",
        "-f alsa -thread_queue_size 512 -i hw:1,0",
        "-map 0:v:0 -map 1:a:0",
        "-c:v libx264 -preset veryfast -tune zerolatency -pix_fmt yuv420p -maxrate 5000k -bufsize 10000k -b:v 5000k",
        "-force_key_frames expr:gte(t,n_forced*2) -vf scale=1280:720",
        "-c:a aac -b:a 128k",
        "-f mpegts -mpegts_flags +resend_headers srt://ingest.example.com:4001?mode=caller&latency=1500000&streamid=publish/live/backpack&passphrase=not-a-secret-123",
    ] {
        assert!(args.contains(part), "missing {part:?} in {args}");
    }
}

#[test]
fn copies_or_uses_hardware_encoders_and_brackets_ipv6() {
    let mut settings = settings(CONFIG);
    let output = settings.outputs.get_mut("main").expect("output");
    output.host = "2001:db8::1".into();
    output.passphrase = None;
    let output = output.clone();
    let profile = settings.profiles.get_mut("cam").expect("profile");
    profile.video = "copy".into();
    profile.scale = String::new();
    profile.input = Default::default();
    let args = ffmpeg::camera_args(profile, target(&output, "s"), &nodes(false), 1).join(" ");
    assert!(
        args.contains("-i /dev/video2 -map 0:v:0 -c:v copy -an"),
        "{args}"
    );
    assert!(
        args.ends_with("srt://[2001:db8::1]:4001?mode=caller&latency=1500000&streamid=s"),
        "{args}"
    );
    profile.video = "hevc_rkmpp".into();
    let args = ffmpeg::camera_args(profile, target(&output, "s"), &nodes(false), 6000).join(" ");
    assert!(
        args.contains("-c:v hevc_rkmpp -rc_mode CBR -b:v 6000k"),
        "{args}"
    );
    profile.audio = "copy".into();
    let args = ffmpeg::camera_args(profile, target(&output, "s"), &nodes(true), 6000).join(" ");
    assert!(args.contains("-c:a copy"), "{args}");
}

#[test]
fn parses_progress_blocks() {
    let mut parser = ProgressParser::default();
    let mut blocks = Vec::new();
    for line in "frame=120\nfps=29.97\nbitrate=4012.3kbits/s\ntotal_size=N/A\nout_time_us=4000000\n\
                 drop_frames=1\ndup_frames=0\nspeed=1.01x\nbogus line\nunknown=1\nprogress=continue\n\
                 out_time_us=4100000\nprogress=end\n"
        .lines()
    {
        blocks.extend(parser.line(line));
    }
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].frame, Some(120));
    assert_eq!(blocks[0].fps, Some(29.97));
    assert_eq!(blocks[0].bitrate_kbps, Some(4012.3));
    assert_eq!(blocks[0].total_size, None);
    assert_eq!(blocks[0].out_time_us, Some(4_000_000));
    assert_eq!(blocks[0].drop_frames, Some(1));
    assert_eq!(blocks[0].speed, Some(1.01));
    assert!(!blocks[0].end);
    assert!(blocks[1].end);
    assert_eq!(blocks[1].frame, None);
}

#[test]
fn reads_encoder_names_from_the_listing() {
    let listing = "Encoders:\n V..... = Video\n ------\n V....D libx264              H.264\n A....D aac                  AAC\n";
    let encoders = process::parse_encoders(listing);
    assert_eq!(
        encoders,
        BTreeSet::from(["libx264".to_owned(), "aac".to_owned()])
    );
}

#[tokio::test]
async fn the_system_spawner_runs_and_stops_a_process_group() {
    let (events, mut received) = mpsc::unbounded_channel();
    let spec = JobSpec {
        name: "test".into(),
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "echo out; echo err >&2; exec sleep 30".into()],
        env: vec![("HELIOS_TEST".into(), "1".into())],
    };
    let mut job = process::System.spawn(&spec, 7, events).expect("spawned");
    let mut seen = Vec::new();
    while seen.len() < 2 {
        let tagged = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await
            .expect("output in time")
            .expect("events");
        assert_eq!(tagged.job, 7);
        seen.push(tagged.event);
    }
    assert!(seen.contains(&JobEvent::Stdout("out".into())));
    assert!(seen.contains(&JobEvent::Stderr("err".into())));
    tokio::time::timeout(Duration::from_secs(10), job.stop(Duration::from_secs(2)))
        .await
        .expect("stopped in time");
    let exited = tokio::time::timeout(Duration::from_secs(5), received.recv())
        .await
        .expect("exit in time")
        .expect("events");
    assert_eq!(exited.event, JobEvent::Exited(None));
    assert!(
        process::System
            .spawn(
                &JobSpec {
                    program: "/nonexistent/ffmpeg".into(),
                    ..spec
                },
                8,
                mpsc::unbounded_channel().0,
            )
            .is_err()
    );
    let encoders = process::System
        .encoders("/nonexistent/ffmpeg".as_ref())
        .await;
    assert!(encoders.is_none());
}

/// A job started by the fake spawner.
pub(super) struct Started {
    pub(super) spec: JobSpec,
    job: u64,
    events: mpsc::UnboundedSender<Tagged>,
    pub(super) stopped: Arc<AtomicBool>,
    reloads: Arc<std::sync::atomic::AtomicUsize>,
}

impl Started {
    pub(super) fn send(&self, event: JobEvent) {
        let _ = self.events.send(Tagged {
            job: self.job,
            event,
        });
    }

    pub(super) fn progress(&self, out_time_us: i64) {
        for line in [
            format!("fps=30\nout_time_us={out_time_us}"),
            "progress=continue".into(),
        ] {
            for line in line.lines() {
                self.send(JobEvent::Stdout(line.into()));
            }
        }
    }
}

struct FakeJob {
    stopped: Arc<AtomicBool>,
    reloads: Arc<std::sync::atomic::AtomicUsize>,
    job: u64,
    events: mpsc::UnboundedSender<Tagged>,
}

impl Job for FakeJob {
    fn reload(&self) {
        self.reloads.fetch_add(1, Ordering::SeqCst);
    }

    fn stop(&mut self, _grace: Duration) -> BoxFuture<'_, ()> {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = self.events.send(Tagged {
            job: self.job,
            event: JobEvent::Exited(None),
        });
        Box::pin(async {})
    }
}

pub(super) struct FakeSpawner {
    pub(super) started: mpsc::UnboundedSender<Started>,
    pub(super) encoders: Option<BTreeSet<String>>,
    pub(super) refuse: AtomicBool,
}

impl Spawner for FakeSpawner {
    fn spawn(
        &self,
        spec: &JobSpec,
        job: u64,
        events: mpsc::UnboundedSender<Tagged>,
    ) -> std::io::Result<Box<dyn Job>> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let reloads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _ = self.started.send(Started {
            spec: spec.clone(),
            job,
            events: events.clone(),
            stopped: stopped.clone(),
            reloads: reloads.clone(),
        });
        Ok(Box::new(FakeJob {
            stopped,
            reloads,
            job,
            events,
        }))
    }

    fn encoders<'a>(
        &'a self,
        _ffmpeg: &'a std::path::Path,
    ) -> BoxFuture<'a, Option<BTreeSet<String>>> {
        let encoders = self.encoders.clone();
        Box::pin(async move { encoders })
    }
}

fn camera(port: &str, with_audio: bool) -> (String, Arc<UsbDevice>) {
    let mut payload = json!({
        "port": port, "key": "0bda:5830:CAM1", "product": "Webcam",
        "nodes": {
            "video": [{"name": "video3", "index": 1}, {"name": "video2", "index": 0}],
            "alsa": if with_audio { json!([{"card": 1, "id": "Webcam", "capture": true, "playback": false}]) } else { json!([]) },
        },
    });
    let payload = payload.as_object_mut().expect("object").clone();
    (
        port.to_owned(),
        Arc::new(UsbDevice {
            port: port.to_owned(),
            devpath: format!("/devices/usb1/{port}"),
            vid: 0x0bda,
            pid: 0x5830,
            hub: false,
            payload,
            attached_at: SystemTime::now(),
        }),
    )
}

struct Harness {
    usb: UsbHandle,
    started: mpsc::UnboundedReceiver<Started>,
    published: mpsc::UnboundedReceiver<MqttRequest>,
    reports: TestReports,
    commands: mpsc::Sender<PendingCommand>,
    cancel: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<Result<(), crate::modules::ModuleError>>,
    /// The uplink view, as the daemon would get it from Helios (`uplinks`).
    uplinks: tokio::sync::watch::Sender<super::standby::View>,
}

fn harness(config: &str, encoders: Option<&[&str]>, refuse: bool) -> Harness {
    harness_with(config, encoders, refuse, Arc::new(|| Ok(Vec::new())))
}

fn harness_with(
    config: &str,
    encoders: Option<&[&str]>,
    refuse: bool,
    addresses: Arc<super::Addresses>,
) -> Harness {
    harness_full(
        config,
        encoders,
        refuse,
        addresses,
        Arc::new(|_| Ok(Vec::new())),
    )
}

fn harness_full(
    config: &str,
    encoders: Option<&[&str]>,
    refuse: bool,
    addresses: Arc<super::Addresses>,
    formats: Arc<super::FormatReader>,
) -> Harness {
    harness_disk(
        config,
        encoders,
        refuse,
        addresses,
        formats,
        Arc::new(|_| super::recording::Disk::default()),
        None,
    )
}

/// The module, started with the overrides the daemon saved.
fn harness_saved(config: &str, encoders: Option<&[&str]>, saved: Value) -> Harness {
    harness_disk(
        config,
        encoders,
        false,
        Arc::new(|| Ok(Vec::new())),
        Arc::new(|_| Ok(Vec::new())),
        Arc::new(|_| super::recording::Disk::default()),
        Some(saved),
    )
}

fn harness_disk(
    config: &str,
    encoders: Option<&[&str]>,
    refuse: bool,
    addresses: Arc<super::Addresses>,
    formats: Arc<super::FormatReader>,
    disk: Arc<super::DiskCheck>,
    saved: Option<Value>,
) -> Harness {
    harness_at(
        config,
        (encoders, refuse),
        addresses,
        formats,
        disk,
        saved,
        "/sys".into(),
    )
}

/// The module, with its interface counters under `sysfs`.
fn harness_at(
    config: &str,
    (encoders, refuse): (Option<&[&str]>, bool),
    addresses: Arc<super::Addresses>,
    formats: Arc<super::FormatReader>,
    disk: Arc<super::DiskCheck>,
    saved: Option<Value>,
    sysfs: std::path::PathBuf,
) -> Harness {
    let usb = UsbHandle::default();
    let (started_tx, started) = mpsc::unbounded_channel();
    let spawner = FakeSpawner {
        started: started_tx,
        encoders: encoders.map(|names| names.iter().map(|name| (*name).to_owned()).collect()),
        refuse: AtomicBool::new(refuse),
    };
    let (uplinks, uplinks_view) = tokio::sync::watch::channel(super::standby::View::new());
    let module =
        StreamModule::with_fakes(settings(config), usb.clone(), Arc::new(spawner), addresses)
            .with_formats(formats)
            .with_disk(disk)
            .with_uplinks(uplinks_view)
            .with_saved(saved);
    let (mqtt, published, _status) = MqttHandle::for_test();
    let (shadows, reports) = ShadowHandle::for_test();
    let (commands, commands_rx) = mpsc::channel(4);
    let cancel = tokio_util::sync::CancellationToken::new();
    let ctx = ModuleContext {
        commands: commands_rx,
        shadows,
        mqtt,
        sysfs,
        cancel: cancel.clone(),
    };
    let task = tokio::spawn(async move { module.run(ctx).await });
    Harness {
        usb,
        started,
        published,
        reports,
        commands,
        cancel,
        task,
        uplinks,
    }
}

impl Harness {
    fn plug(&self, with_audio: bool) {
        self.usb
            .set_for_test(UsbSnapshot::from([camera("1-1.3", with_audio)]));
    }

    fn unplug(&self) {
        self.usb.set_for_test(UsbSnapshot::new());
    }

    async fn next_start(&mut self) -> Started {
        tokio::time::timeout(WAIT, self.started.recv())
            .await
            .expect("a job in time")
            .expect("spawner")
    }

    /// The next published event of `kind`, skipping others.
    async fn event(&mut self, kind: &str) -> String {
        loop {
            let request = tokio::time::timeout(WAIT, self.published.recv())
                .await
                .expect("an event in time")
                .expect("mqtt");
            let text = format!("{request:?}");
            if text.contains(&format!("kind: \"{kind}\"")) {
                return text;
            }
        }
    }

    /// Waits for the shadow to show the camera stream in `state`.
    async fn state(&mut self, state: &str) -> Value {
        self.state_of("camera", state).await
    }

    /// Waits for the shadow to show stream `id` in `state`.
    async fn state_of(&mut self, id: &str, state: &str) -> Value {
        loop {
            let (shadow, reported) = tokio::time::timeout(WAIT, self.reports.recv())
                .await
                .expect("a report in time")
                .expect("shadow");
            if shadow == "stream" && reported["streams"][id]["state"] == state {
                return reported["streams"][id].clone();
            }
        }
    }

    async fn command(&self, name: &str, args: Value) -> Outcome {
        let (pending, answer) = PendingCommand::for_test("stream", name, args);
        self.commands.send(pending).await.expect("module running");
        tokio::time::timeout(WAIT, answer)
            .await
            .expect("an answer in time")
            .expect("answered")
    }

    async fn stop(self) {
        self.cancel.cancel();
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("stopped in time")
            .expect("task")
            .expect("stopped cleanly");
    }
}

#[tokio::test(start_paused = true)]
async fn runs_a_camera_stream_from_attach_to_live_to_removal() {
    let mut harness = harness(CONFIG, None, false);
    harness.state("waiting_for_input").await;

    harness.plug(true);
    let job = harness.next_start().await;
    assert_eq!(job.spec.program, std::path::PathBuf::from("/opt/ffmpeg"));
    let args = job.spec.args.join(" ");
    assert!(args.contains("-i /dev/video2"), "{args}");
    assert!(args.contains("-i hw:1,0"), "{args}");
    let connected = harness.event("stream.connected").await;
    assert!(connected.contains("Webcam"), "{connected}");
    harness.state("starting").await;

    job.progress(1_000_000);
    job.progress(3_000_000);
    harness.event("stream.live").await;
    let live = harness.state("live").await;
    assert_eq!(live["source"]["port"], "1-1.3");

    // Metrics go out while live.
    let metrics = harness.event("stream.metrics").await;
    assert!(metrics.contains("\"seq\": Number(0)"), "{metrics}");

    harness.unplug();
    let disconnected = harness.event("stream.disconnected").await;
    assert!(disconnected.contains("camera_removed"), "{disconnected}");
    harness.state("waiting_for_input").await;
    assert!(job.stopped.load(Ordering::SeqCst));
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn waits_for_the_audio_device_too() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(false);
    harness.state("waiting_for_input").await;
    harness.plug(true);
    harness.next_start().await;
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn restarts_ffmpeg_with_backoff_then_gives_up() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    for attempt in 0..5 {
        let job = harness.next_start().await;
        job.send(JobEvent::Stderr(format!("Connection refused {attempt}")));
        job.send(JobEvent::Exited(Some(1)));
        if attempt < 4 {
            let reconnecting = harness.state("reconnecting").await;
            assert!(
                reconnecting["last_error"]
                    .as_str()
                    .is_some_and(|e| e.contains("code 1") && e.contains("Connection refused")),
                "{reconnecting}"
            );
        }
    }
    let failed = harness.state("failed").await;
    assert!(
        failed["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("Connection refused 4"))
    );
    let disconnected = harness.event("stream.disconnected").await;
    assert!(disconnected.contains("\"failed\""), "{disconnected}");

    // A start command gives it another chance.
    let Outcome::Ok(_) = harness
        .command("start", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("start refused");
    };
    harness.next_start().await;
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn restarts_a_stalled_ffmpeg() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    let job = harness.next_start().await;
    job.progress(1_000_000);
    job.progress(2_000_000);
    harness.state("live").await;
    // No more progress: stalled after 10 s.
    let reconnecting = harness.state("reconnecting").await;
    assert!(
        reconnecting["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("progress"))
    );
    assert!(job.stopped.load(Ordering::SeqCst));
    harness.next_start().await;
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn commands_stop_start_and_change_the_bitrate() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    let job = harness.next_start().await;

    let Outcome::Ok(stopped) = harness
        .command("stop", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("stop refused");
    };
    assert_eq!(stopped["status"]["desired"], "stopped");
    harness.state("stopped").await;
    assert!(job.stopped.load(Ordering::SeqCst));
    let disconnected = harness.event("stream.disconnected").await;
    assert!(disconnected.contains("\"stopped\""), "{disconnected}");

    // A bitrate set while stopped applies when it starts.
    update(
        &harness,
        json!({"stream_id": "camera", "bitrate": {"set": 2500}}),
    )
    .await;
    let Outcome::Ok(_) = harness
        .command("start", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("start refused");
    };
    let job = harness.next_start().await;
    assert!(job.spec.args.join(" ").contains("-b:v 2500k"));

    // A new bitrate restarts the running job.
    update(
        &harness,
        json!({"stream_id": "camera", "bitrate": {"set": 3000}}),
    )
    .await;
    assert!(
        harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("-b:v 3000k")
    );
    assert!(job.stopped.load(Ordering::SeqCst));

    for (name, args, code) in [
        // A bitrate is stream.update's.
        (
            "start",
            json!({"stream_id": "camera", "bitrate_kbps": 3000}),
            "INVALID_MESSAGE",
        ),
        ("start", json!({"stream_id": "nope"}), "INVALID_MESSAGE"),
        ("start", json!({}), "INVALID_MESSAGE"),
        ("status", json!({"stream_id": "nope"}), "INVALID_MESSAGE"),
        ("reboot", json!({}), "UNKNOWN_COMMAND"),
    ] {
        match harness.command(name, args).await {
            Outcome::Err { code: got, .. } => assert_eq!(got, code, "{name}"),
            Outcome::Ok(value) => panic!("{name} accepted: {value}"),
        }
    }
    let Outcome::Ok(all) = harness.command("status", json!({})).await else {
        panic!("status refused");
    };
    assert!(all["camera"]["log"].is_array());
    let Outcome::Ok(one) = harness
        .command("status", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("status refused");
    };
    assert_eq!(one["bitrate_kbps"], 3000);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_bitrate_override_is_kept_apart_from_the_profiles() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    assert!(
        harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("-b:v 4000k")
    );
    let live = harness.state("starting").await;
    assert_eq!(live["bitrate_kbps"], 4000);
    assert_eq!(live["bitrate_override_kbps"], Value::Null);

    // The profile's own bitrate is no override: nothing restarts.
    let result = update(
        &harness,
        json!({"stream_id": "camera", "bitrate": {"set": 4000}}),
    )
    .await;
    assert_eq!(result["status"]["bitrate_override_kbps"], Value::Null);
    // An override restarts the job with it, and is reported as one.
    let result = update(
        &harness,
        json!({"stream_id": "camera", "bitrate": {"set": 2500}}),
    )
    .await;
    assert_eq!(result["status"]["bitrate_kbps"], 2500);
    assert_eq!(result["status"]["bitrate_override_kbps"], 2500);
    assert!(
        harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("-b:v 2500k")
    );

    // Configured goes back to the profile's.
    let result = update(
        &harness,
        json!({"stream_id": "camera", "bitrate": {"configured": {}}}),
    )
    .await;
    assert_eq!(result["status"]["bitrate_kbps"], 4000);
    assert_eq!(result["status"]["bitrate_override_kbps"], Value::Null);
    assert!(
        harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("-b:v 4000k")
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_missing_encoder_fails_the_stream_without_running_ffmpeg() {
    let mut harness = harness(CONFIG, Some(&["aac", "h264_rkmpp"]), false);
    harness.plug(true);
    let failed = harness.state("failed").await;
    assert!(
        failed["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("no libx264 encoder")),
        "{failed}"
    );
    assert!(harness.started.try_recv().is_err());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_program_that_cannot_start_counts_as_a_failure() {
    let mut harness = harness(CONFIG, Some(&["aac", "libx264"]), true);
    harness.plug(true);
    let reconnecting = harness.state("reconnecting").await;
    assert!(
        reconnecting["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("can't start /opt/ffmpeg"))
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_running_jobs() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    let job = harness.next_start().await;
    harness.stop().await;
    assert!(job.stopped.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn a_flapping_camera_stops_sending_events() {
    let mut harness = harness(CONFIG, None, false);
    for _ in 0..(super::FLAP_LIMIT + 2) {
        harness.plug(true);
        harness.next_start().await;
        harness.unplug();
        harness.state("waiting_for_input").await;
    }
    let mut connected = 0;
    while let Ok(request) = harness.published.try_recv() {
        if format!("{request:?}").contains("stream.connected") {
            connected += 1;
        }
    }
    assert_eq!(connected, super::FLAP_LIMIT);
    harness.stop().await;
}

// --- srtla outputs, test-pattern sources, uplinks, addresses -------------------------------------

use super::addrs::{self, Address};
use super::srtla;

const SRTLA: &str = r#"
ffmpeg = "/opt/ffmpeg"
srtla_send = "/opt/srtla_send"
runtime_dir = "RUNTIME"
sender_idle_s = 1

[outputs.bond]
mode = "srtla"
host = "rec.example.com"
port = 5000
latency_ms = 2000
uplinks = ["usb:ethernet", "wlan0"]

[profiles.test]
video = "libx264"
audio = "aac"

[streams.pattern]
source = { type = "test", size = "640x360", fps = 25 }
profile = "test"
output = "bond"
streamid = "publish/live/pattern"
"#;

#[test]
fn checks_srtla_outputs_test_sources_and_sender_settings() {
    let config = SRTLA.replace("RUNTIME", "/run/helios");
    let settings = settings(&config);
    assert_eq!(settings.sender_port("bond"), Some(6000));
    assert_eq!(settings.sender_port("nope"), None);
    for (from, to, message) in [
        (
            "uplinks = [\"usb:ethernet\", \"wlan0\"]",
            "uplinks = []",
            "at least one uplink",
        ),
        ("\"wlan0\"", "\"usb:modem\"", "must be net:ethernet"),
        (
            "\"wlan0\"",
            "\"this-name-is-far-too-long\"",
            "must be net:ethernet",
        ),
        (
            "video = \"libx264\"",
            "video = \"copy\"",
            "needs encoders, not copy",
        ),
        (
            "size = \"640x360\"",
            "size = \"tiny\"",
            "test pattern needs size",
        ),
        ("fps = 25", "fps = 0", "test pattern needs size"),
        ("sender_idle_s = 1", "sender_idle_s = 0", "sender_idle_s"),
        (
            "sender_idle_s = 1",
            "srtla_port_base = 80",
            "srtla_port_base",
        ),
    ] {
        let error = refused(&config.replacen(from, to, 1));
        assert!(error.contains(message), "{to}: {error}");
    }
    let direct = CONFIG.replacen(
        "latency_ms = 1500",
        "latency_ms = 1500\nuplinks = [\"eth1\"]",
        1,
    );
    assert!(refused(&direct).contains("only for srtla outputs"));
}

#[test]
fn builds_test_pattern_arguments_and_srtla_urls() {
    let config = SRTLA.replace("RUNTIME", "/run/helios");
    let settings = settings(&config);
    let target = ffmpeg::Target {
        output: &settings.outputs["bond"],
        streamid: "publish/live/pattern",
        sender_port: Some(6000),
        record: None,
    };
    let args = ffmpeg::test_args(&settings.profiles["test"], target, "640x360", 25, 3000).join(" ");
    for part in [
        "-re -f lavfi -i testsrc2=size=640x360:rate=25",
        "-re -f lavfi -i sine=frequency=1000:sample_rate=48000",
        "-map 0:v:0 -map 1:a:0 -c:v libx264",
        "-c:a aac",
        "srt://127.0.0.1:6000?mode=caller&latency=2000000&streamid=publish/live/pattern",
    ] {
        assert!(args.contains(part), "missing {part:?} in {args}");
    }
    let mut silent = settings.profiles["test"].clone();
    silent.audio = "none".into();
    let args = ffmpeg::test_args(&silent, target, "640x360", 25, 3000).join(" ");
    assert!(!args.contains("sine") && args.contains("-an"), "{args}");
}

/// An `RTM_NEWADDR` message as the kernel sends it.
fn newaddr(interface: &str, address: [u8; 4]) -> Vec<u8> {
    let mut attributes = Vec::new();
    for (kind, value) in [
        (2u16, address.to_vec()),
        (3u16, [interface.as_bytes(), &[0]].concat()),
    ] {
        let len = 4 + value.len();
        attributes.extend_from_slice(&u16::try_from(len).expect("short").to_ne_bytes());
        attributes.extend_from_slice(&kind.to_ne_bytes());
        attributes.extend_from_slice(&value);
        attributes.resize(attributes.len().div_ceil(4) * 4, 0);
    }
    let total = 16 + 8 + attributes.len();
    let mut message = Vec::new();
    message.extend_from_slice(&u32::try_from(total).expect("short").to_ne_bytes());
    message.extend_from_slice(&20u16.to_ne_bytes());
    message.extend_from_slice(&[0; 10]);
    message.extend_from_slice(&[2, 24, 0, 0, 1, 0, 0, 0]);
    message.extend_from_slice(&attributes);
    message
}

fn done() -> Vec<u8> {
    let mut message = 16u32.to_ne_bytes().to_vec();
    message.extend_from_slice(&3u16.to_ne_bytes());
    message.extend_from_slice(&[0; 10]);
    message
}

#[test]
fn parses_the_kernels_address_dump() {
    let mut addresses = Vec::new();
    let first = [
        newaddr("eth1", [10, 0, 1, 2]),
        newaddr("wlan0", [10, 0, 2, 2]),
    ]
    .concat();
    assert!(!addrs::parse_dump(&first, &mut addresses).expect("parsed"));
    assert!(addrs::parse_dump(&done(), &mut addresses).expect("parsed"));
    assert_eq!(
        addresses,
        [
            address("eth1", [10, 0, 1, 2]),
            address("wlan0", [10, 0, 2, 2]),
        ]
    );
    let mut error = 36u32.to_ne_bytes().to_vec();
    error.extend_from_slice(&2u16.to_ne_bytes());
    error.extend_from_slice(&[0; 10]);
    error.extend_from_slice(&(-1i32).to_ne_bytes());
    error.resize(36, 0);
    assert!(addrs::parse_dump(&error, &mut addresses).is_err());
    assert!(
        addrs::parse_dump(
            &[255, 255, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &mut addresses
        )
        .is_err()
    );
    // The real kernel: loopback at least.
    let real = addrs::ipv4_addresses().expect("rtnetlink");
    assert!(real.iter().any(|a| a.address.is_loopback()), "{real:?}");
}

fn ethernet_adapter() -> (String, Arc<UsbDevice>) {
    let payload = json!({"port": "1-2", "categories": ["ethernet"], "nodes": {"net": ["eth1"]}});
    (
        "1-2".into(),
        Arc::new(UsbDevice {
            port: "1-2".into(),
            devpath: "/devices/usb1/1-2".into(),
            vid: 0x0bda,
            pid: 0x8153,
            hub: false,
            payload: payload.as_object().expect("object").clone(),
            attached_at: SystemTime::now(),
        }),
    )
}

pub(crate) fn address(interface: &str, ip: [u8; 4]) -> Address {
    Address {
        interface: interface.into(),
        address: ip.into(),
        onboard: None,
    }
}

#[test]
fn resolves_uplinks_from_usb_categories_and_interface_names() {
    let usb = UsbSnapshot::from([ethernet_adapter()]);
    let addresses = [
        address("eth1", [10, 0, 1, 2]),
        address("wlan0", [10, 0, 2, 2]),
        address("wlan0:1", [10, 0, 2, 3]),
        address("wlan0", [169, 254, 1, 1]),
        address("lo", [127, 0, 0, 1]),
        address("eth0", [192, 168, 1, 5]),
    ];
    let uplinks = [
        "usb:ethernet".to_owned(),
        "wlan0".to_owned(),
        "lo".to_owned(),
    ];
    let ips = srtla::resolve_uplinks(&uplinks, &usb, &addresses);
    assert_eq!(
        ips,
        [[10, 0, 1, 2], [10, 0, 2, 2], [10, 0, 2, 3]].map(std::net::Ipv4Addr::from)
    );
    assert!(srtla::resolve_uplinks(&["usb:cellular".into()], &usb, &addresses).is_empty());
}

#[test]
fn resolves_the_boards_own_ports_by_kind() {
    let onboard = |interface: &str, ip: [u8; 4], kind| Address {
        onboard: Some(kind),
        ..address(interface, ip)
    };
    let usb = UsbSnapshot::from([ethernet_adapter()]);
    let addresses = [
        onboard("enP3p49s0", [10, 0, 3, 2], addrs::Onboard::Ethernet),
        onboard("enP4p65s0", [10, 0, 4, 2], addrs::Onboard::Ethernet),
        onboard("wlP2p33s0", [10, 0, 5, 2], addrs::Onboard::Wifi),
        address("eth1", [10, 0, 1, 2]),
        address("wg0", [10, 1, 1, 2]),
    ];
    let ethernet = srtla::resolve_uplinks(&["net:ethernet".into()], &usb, &addresses);
    assert_eq!(
        ethernet,
        [[10, 0, 3, 2], [10, 0, 4, 2]].map(std::net::Ipv4Addr::from),
        "every onboard Ethernet port, whatever it's called; not USB, not WireGuard"
    );
    let all = srtla::resolve_uplinks(&StreamSettings::default().srtla_uplinks, &usb, &addresses);
    assert_eq!(
        all,
        [[10, 0, 1, 2], [10, 0, 3, 2], [10, 0, 4, 2], [10, 0, 5, 2]].map(std::net::Ipv4Addr::from),
        "by default, the board's own ports and the USB adapter"
    );
    let later = [
        onboard("enP4p65s0", [10, 0, 4, 2], addrs::Onboard::Ethernet),
        onboard("enP3p49s0", [10, 0, 3, 9], addrs::Onboard::Ethernet),
    ];
    assert_eq!(
        srtla::resolve_uplinks(&["net:ethernet".into()], &usb, &later),
        [[10, 0, 3, 9], [10, 0, 4, 2]].map(std::net::Ipv4Addr::from),
        "a port that gets its address later joins"
    );
}

#[test]
fn tells_the_boards_own_ports_from_sysfs() {
    use addrs::Onboard;
    let root = tempfile::tempdir().expect("tempdir");
    let sys = root.path();
    let port = |name: &str, device: &str, files: &[(&str, &str)]| {
        let dir = sys.join("class/net").join(name);
        std::fs::create_dir_all(&dir).expect("dir");
        if !device.is_empty() {
            let target = sys.join("devices").join(device);
            std::fs::create_dir_all(&target).expect("device");
            std::os::unix::fs::symlink(&target, dir.join("device")).expect("link");
        }
        for (file, text) in files {
            if file.ends_with('/') {
                std::fs::create_dir_all(dir.join(file)).expect("dir");
            } else {
                std::fs::write(dir.join(file), text).expect("write");
            }
        }
    };
    port(
        "enP3p49s0",
        "platform/fe1c0000.pcie/pci0003:31/0003:31:00.0",
        &[("type", "1\n")],
    );
    port(
        "wlP2p33s0",
        "platform/fe180000.pcie/pci0002:21/0002:21:00.0",
        &[("type", "1\n"), ("wireless/", "")],
    );
    port(
        "eth1",
        "platform/fc800000.usb/usb1/1-1/1-1:1.0",
        &[("type", "1\n")],
    );
    port(
        "wwan0",
        "platform/fe1d0000.pcie/pci0004:41/0004:41:00.0",
        &[("type", "1\n"), ("uevent", "DEVTYPE=wwan\n")],
    );
    port("wg0", "", &[("type", "65534\n")]);
    port("br0", "", &[("type", "1\n")]);
    assert_eq!(Onboard::of(sys, "enP3p49s0"), Some(Onboard::Ethernet));
    assert_eq!(Onboard::of(sys, "wlP2p33s0"), Some(Onboard::Wifi));
    for other in ["eth1", "wwan0", "wg0", "br0", "missing"] {
        assert_eq!(Onboard::of(sys, other), None, "{other}");
    }
}

#[test]
fn gives_srtla_send_the_receivers_ipv4_address() {
    use std::net::SocketAddr;
    let dual = |_: &str, port: u16| -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![
            SocketAddr::new("2001:db8::10".parse().expect("v6"), port),
            SocketAddr::new([192, 0, 2, 10].into(), port),
        ])
    };
    let only_v6 = |_: &str, port: u16| -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(
            "2001:db8::10".parse().expect("v6"),
            port,
        )])
    };
    let missing = |_: &str, _: u16| -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such host",
        ))
    };
    assert_eq!(
        srtla::receiver_ipv4("rec.example.com", 5000, dual),
        Ok([192, 0, 2, 10].into()),
        "the IPv4 address, even when IPv6 comes first"
    );
    assert_eq!(
        srtla::receiver_ipv4("198.51.100.7", 5000, missing),
        Ok([198, 51, 100, 7].into()),
        "a literal needs no lookup"
    );
    for (host, lookup, want) in [
        (
            "v6.example.com",
            only_v6 as fn(&str, u16) -> _,
            "has no IPv4 address",
        ),
        (
            "gone.example.com",
            missing,
            "can't resolve gone.example.com",
        ),
        ("2001:db8::1", missing, "srtla needs an IPv4 receiver"),
    ] {
        let error = srtla::receiver_ipv4(host, 5000, lookup).expect_err(host);
        assert!(error.contains(want), "{host}: {error}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_receiver_without_an_ipv4_address_fails_the_sender_instead_of_starting_it() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| Ok(vec![address("wlan0", [10, 0, 2, 2])])),
    );
    let _first = harness.next_start().await;
    update(
        &harness,
        json!({"stream_id": "pattern", "destination": {"set": {"url": "srtla://gone.invalid:5000"}}}),
    )
    .await;
    let reported = harness
        .report_where(|r| {
            r["outputs"]["stream:pattern"]["last_error"]
                .as_str()
                .is_some_and(|e| e.contains("can't resolve gone.invalid"))
        })
        .await;
    assert_eq!(reported["outputs"]["stream:pattern"]["state"], "down");
}

#[test]
fn reads_stats_update_notifications_only() {
    let update = r#"{"jsonrpc":"2.0","method":"stats.update","params":{"subscription_id":"sub-0","data":{"active_links":2}}}"#;
    assert_eq!(
        srtla::stats_update(update),
        Some(json!({"active_links": 2}))
    );
    assert_eq!(
        srtla::stats_update(r#"{"jsonrpc":"2.0","result":{"subscription_id":"sub-0"},"id":1}"#),
        None
    );
    assert_eq!(srtla::stats_update("not json"), None);
}

/// A fake `srtla_send` control socket: accepts one client, checks it subscribes, and sends it
/// the given snapshots.
async fn control_socket(path: std::path::PathBuf) -> mpsc::UnboundedSender<Value> {
    let (snapshots, mut receive) = mpsc::unbounded_channel::<Value>();
    let listener = tokio::net::UnixListener::bind(&path).expect("socket");
    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let (stream, _) = listener.accept().await.expect("client");
        let (reader, mut writer) = stream.into_split();
        let mut lines = tokio::io::BufReader::new(reader).lines();
        let subscribe = lines.next_line().await.expect("read").expect("a line");
        assert!(
            subscribe.contains("\"subscribe\"") && subscribe.contains("\"stats\""),
            "{subscribe}"
        );
        while let Some(data) = receive.recv().await {
            let line = json!({"jsonrpc": "2.0", "method": "stats.update", "params": {"subscription_id": "sub-0", "data": data}});
            writer
                .write_all(format!("{line}\n").as_bytes())
                .await
                .expect("write");
        }
    });
    snapshots
}

fn snapshot(active: u64) -> Value {
    json!({
        "active_links": active, "total_links": 2, "total_window": 4000, "total_in_flight": 0,
        "negotiated_latency_ms": 2000,
        "links": [
            {"ip": "10.0.1.2", "connected": true, "timed_out": false, "rtt_ms": 30, "rtt_min_ms": 25, "bitrate_bytes_per_sec": 250_000, "nak_count": 0, "weak": false, "label": "x"},
            {"ip": "10.0.2.2", "connected": active > 1, "timed_out": false, "rtt_ms": 60, "nak_count": 3, "weak": false},
        ],
    })
}

impl Harness {
    /// Waits for the shadow's `outputs.<name>.state` to be `state`.
    async fn output_state(&mut self, name: &str, state: &str) -> Value {
        loop {
            let (shadow, reported) =
                tokio::time::timeout(Duration::from_secs(20), self.reports.recv())
                    .await
                    .expect("a report in time")
                    .expect("shadow");
            if shadow == "stream" && reported["outputs"][name]["state"] == state {
                return reported["outputs"][name].clone();
            }
        }
    }
}

#[tokio::test]
async fn an_uplink_sharing_a_public_address_waits_in_standby() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace(
            "sender_idle_s = 1\n",
            "sender_idle_s = 1\nsrtla_standby = true\n",
        );
    let addresses = Arc::new(std::sync::Mutex::new(vec![
        address("eth1", [10, 0, 1, 2]),
        address("wlan0", [10, 0, 2, 2]),
    ]));
    let source = addresses.clone();
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(move || Ok(source.lock().expect("addresses").clone())),
    );
    // The USB Ethernet and the Wi-Fi go out through the same router.
    let view = super::standby::parse(&json!({"interfaces": {
        "eth1": {"kind": "ethernet", "metric": 100, "public_ipv4": "203.0.113.7"},
        "wlan0": {"kind": "wifi", "metric": 600, "public_ipv4": "203.0.113.7"},
    }}));
    harness.uplinks.send_replace(view);
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));

    let sender = harness.next_start().await;
    let dir = runtime.path().join("srtla");
    let ips = dir.join("bond.ips");
    assert_eq!(
        std::fs::read_to_string(&ips).expect("ips"),
        "10.0.1.2\n",
        "only Ethernet bonds"
    );
    let stats = control_socket(dir.join("bond.sock")).await;
    stats.send(snapshot(1)).expect("socket");
    let up = harness.output_state("bond", "up").await;
    assert_eq!(up["uplinks"], json!(["10.0.1.2"]));
    assert_eq!(
        up["standby"],
        json!([{"interface": "wlan0", "address": "10.0.2.2",
                "shares_public_address_with": "eth1"}])
    );

    // Ethernet loses its address: the Wi-Fi takes over, and the sender reloads.
    addresses
        .lock()
        .expect("addresses")
        .retain(|a| a.interface != "eth1");
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    tokio::time::timeout(Duration::from_secs(10), async {
        while sender.reloads.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reloaded");
    assert_eq!(std::fs::read_to_string(&ips).expect("ips"), "10.0.2.2\n");
    harness.cancel.cancel();
}

#[tokio::test]
async fn by_default_uplinks_sharing_a_public_address_all_bond() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    // Standby is off by default.
    let config = SRTLA.replace("RUNTIME", &runtime.path().display().to_string());
    let addresses = vec![
        address("eth1", [10, 0, 1, 2]),
        address("wlan0", [10, 0, 2, 2]),
    ];
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(move || Ok(addresses.clone())),
    );
    harness
        .uplinks
        .send_replace(super::standby::parse(&json!({"interfaces": {
            "eth1": {"kind": "ethernet", "metric": 100, "public_ipv4": "203.0.113.7"},
            "wlan0": {"kind": "wifi", "metric": 600, "public_ipv4": "203.0.113.7"},
        }})));
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));

    harness.next_start().await;
    let dir = runtime.path().join("srtla");
    assert_eq!(
        std::fs::read_to_string(dir.join("bond.ips")).expect("ips"),
        "10.0.1.2\n10.0.2.2\n",
        "both bond, though they share a public address"
    );
    let stats = control_socket(dir.join("bond.sock")).await;
    stats.send(snapshot(2)).expect("socket");
    let up = harness.output_state("bond", "up").await;
    assert_eq!(up["standby"], json!([]));
    harness.cancel.cancel();
}

/// A srtla_send snapshot in which only `connected` links are registered.
fn links_snapshot(connected: &[&str], all: &[&str]) -> Value {
    let links: Vec<Value> = all
        .iter()
        .map(|ip| json!({"ip": ip, "connected": connected.contains(ip), "timed_out": false}))
        .collect();
    json!({"active_links": connected.len(), "total_links": all.len(), "links": links})
}

#[tokio::test]
async fn a_working_link_stays_bonded_until_its_replacement_registers() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace(
            "sender_idle_s = 1\n",
            "sender_idle_s = 1\nsrtla_standby = true\n",
        );
    // Ethernet is out: the Wi-Fi carries the bond.
    let addresses = Arc::new(std::sync::Mutex::new(vec![address("wlan0", [10, 0, 2, 2])]));
    let source = addresses.clone();
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(move || Ok(source.lock().expect("addresses").clone())),
    );
    let view = super::standby::parse(&json!({"interfaces": {
        "eth1": {"kind": "ethernet", "metric": 100, "public_ipv4": "203.0.113.7"},
        "wlan0": {"kind": "wifi", "metric": 600, "public_ipv4": "203.0.113.7"},
    }}));
    harness.uplinks.send_replace(view);
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    let sender = harness.next_start().await;
    let dir = runtime.path().join("srtla");
    let ips = dir.join("bond.ips");
    assert_eq!(std::fs::read_to_string(&ips).expect("ips"), "10.0.2.2\n");
    let stats = control_socket(dir.join("bond.sock")).await;
    stats
        .send(links_snapshot(&["10.0.2.2"], &["10.0.2.2"]))
        .expect("socket");
    harness.output_state("bond", "up").await;

    // Ethernet comes back. It's preferred, but the Wi-Fi stays in until Ethernet's link registers.
    addresses
        .lock()
        .expect("addresses")
        .push(address("eth1", [10, 0, 1, 2]));
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    let wait_for_reloads = |n: usize| {
        let reloads = sender.reloads.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(10), async {
                while reloads.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("reloaded");
        }
    };
    wait_for_reloads(1).await;
    assert_eq!(
        std::fs::read_to_string(&ips).expect("ips"),
        "10.0.1.2\n10.0.2.2\n",
        "both, while only the Wi-Fi has a link"
    );
    stats
        .send(links_snapshot(&["10.0.2.2"], &["10.0.1.2", "10.0.2.2"]))
        .expect("socket");
    let held = harness.output_state("bond", "degraded").await;
    assert_eq!(held["standby"], json!([]), "the Wi-Fi isn't in standby yet");

    // Ethernet registers: now the Wi-Fi goes to standby.
    stats
        .send(links_snapshot(
            &["10.0.1.2", "10.0.2.2"],
            &["10.0.1.2", "10.0.2.2"],
        ))
        .expect("socket");
    wait_for_reloads(2).await;
    assert_eq!(std::fs::read_to_string(&ips).expect("ips"), "10.0.1.2\n");
    harness.cancel.cancel();
}

#[tokio::test]
async fn an_srtla_output_runs_its_sender_first_and_follows_its_uplinks() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA.replace("RUNTIME", &runtime.path().display().to_string());
    let addresses = Arc::new(std::sync::Mutex::new(vec![
        address("eth1", [10, 0, 1, 2]),
        address("wlan0", [10, 0, 2, 2]),
    ]));
    let source = addresses.clone();
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(move || Ok(source.lock().expect("addresses").clone())),
    );
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));

    // The sender starts first, with the uplinks' addresses in its IP file.
    let sender = harness.next_start().await;
    assert_eq!(
        sender.spec.program,
        std::path::PathBuf::from("/opt/srtla_send")
    );
    let dir = runtime.path().join("srtla");
    let socket = dir.join("bond.sock");
    let ips = dir.join("bond.ips");
    assert_eq!(
        sender.spec.args,
        [
            "--control-socket".to_owned(),
            socket.display().to_string(),
            "--conn-timeout-ms".into(),
            "5000".into(),
            "6000".into(),
            // rec.example.com is dual-stack in tests: srtla_send gets its IPv4 address.
            "192.0.2.10".into(),
            "5000".into(),
            ips.display().to_string(),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&ips).expect("ips"),
        "10.0.1.2\n10.0.2.2\n"
    );
    let starting = harness.state_of("pattern", "starting").await;
    assert!(
        starting["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("waiting for output bond")),
        "{starting}"
    );

    // ffmpeg waits until the bond has an active link.
    let stats = control_socket(socket).await;
    stats.send(snapshot(2)).expect("socket");
    let job = harness.next_start().await;
    let args = job.spec.args.join(" ");
    assert!(
        args.contains(
            "srt://127.0.0.1:6000?mode=caller&latency=2000000&streamid=publish/live/pattern"
        ),
        "{args}"
    );
    assert!(args.contains("testsrc2=size=640x360:rate=25"), "{args}");
    job.progress(1_000_000);
    job.progress(2_000_000);
    let live = harness.event("stream.live").await;
    assert!(live.contains("active_links\": Number(2)"), "{live}");
    let up = harness.output_state("bond", "up").await;
    assert_eq!(up["uplinks"], json!(["10.0.1.2", "10.0.2.2"]));

    // Each link's figures for automatic shaping (LLD 3, 11.11), by interface, with the stream's
    // bitrate on each bonded one. The second link has no rtt_min_ms, so it's left out.
    stats.send(snapshot(2)).expect("socket");
    let figures = runtime.path().join("uplinks.json");
    let uplinks = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let read = std::fs::read(&figures)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            if let Some(read) = read
                && read["stream_kbps"]["eth1"].is_u64()
                && read["links"]["eth1"].is_object()
            {
                return read;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("uplinks.json");
    assert_eq!(
        uplinks["links"],
        json!({"eth1": {"rtt_ms": 30.0, "rtt_min_ms": 25.0, "bitrate_kbps": 2000.0}})
    );
    assert_eq!(
        uplinks["stream_kbps"]["eth1"],
        uplinks["stream_kbps"]["wlan0"]
    );
    assert_eq!(
        uplinks["stream_kbps"]["eth1"], 6128,
        "the profile's 6000 and 128 of AAC"
    );
    assert!(uplinks["at"].is_u64());

    // An uplink loses its address: the IP file is rewritten and the sender reloaded.
    addresses
        .lock()
        .expect("addresses")
        .retain(|a| a.interface != "wlan0");
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    tokio::time::timeout(Duration::from_secs(10), async {
        while sender.reloads.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reloaded");
    assert_eq!(std::fs::read_to_string(&ips).expect("ips"), "10.0.1.2\n");
    stats.send(snapshot(1)).expect("socket");
    // One uplink now, and one active link: still up.
    while harness.output_state("bond", "up").await["active_links"] != 1 {}

    // Stopped: ffmpeg goes at once, the sender after its idle time.
    let Outcome::Ok(_) = harness
        .command("stop", json!({"stream_id": "pattern"}))
        .await
    else {
        panic!("stop refused");
    };
    harness.output_state("bond", "stopped").await;
    assert!(job.stopped.load(Ordering::SeqCst));
    assert!(sender.stopped.load(Ordering::SeqCst));
    harness.stop().await;
}

#[tokio::test]
async fn a_sender_that_exits_is_restarted() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| Ok(vec![address("wlan0", [10, 0, 2, 2])])),
    );
    let sender = harness.next_start().await;
    sender.send(JobEvent::Stderr("can't resolve rec.example.com".into()));
    sender.send(JobEvent::Exited(Some(1)));
    let down = harness.output_state("bond", "down").await;
    assert!(
        down["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("can't resolve")),
        "{down}"
    );
    let again = harness.next_start().await;
    assert_eq!(
        again.spec.program,
        std::path::PathBuf::from("/opt/srtla_send")
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_sender_no_link_registers_with_says_why() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| Ok(vec![address("wlan0", [10, 0, 2, 2])])),
    );
    let sender = harness.next_start().await;
    assert!(
        sender
            .spec
            .env
            .contains(&("RUST_LOG".to_owned(), "warn".to_owned())),
        "srtla_send's warnings are what explain a stuck link"
    );
    // What srtla_send printed when the receiver resolved to IPv6 (2026-11-25), colours and all.
    sender.send(JobEvent::Stderr(
        "\u{1b}[2m2026-11-25T23:40:23.925784Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m Failed to send REG1 to \
         uplink #0: Os { code: 97 }"
            .into(),
    ));
    sender.send(JobEvent::Stdout("still trying".into()));
    tokio::time::advance(Duration::from_secs(16)).await;
    let reported = harness
        .report_where(|r| r["outputs"]["bond"]["last_error"].is_string())
        .await;
    let error = reported["outputs"]["bond"]["last_error"]
        .as_str()
        .expect("error");
    assert!(
        error.starts_with("no link has registered in 1")
            && error.ends_with("Failed to send REG1 to uplink #0: Os { code: 97 }"),
        "the last warning, without colour codes: {error}"
    );
    assert!(!error.contains('\u{1b}'), "{error}");
    assert_eq!(reported["outputs"]["bond"]["state"], "starting");
    let stream = harness
        .report_where(|r| {
            r["streams"]["pattern"]["last_error"]
                .as_str()
                .is_some_and(|e| e.contains("no link has registered"))
        })
        .await;
    assert!(
        stream["streams"]["pattern"]["last_error"]
            .as_str()
            .is_some_and(|e| e.starts_with("waiting for output bond: starting (no link")),
        "{stream}"
    );
    harness.stop().await;
}

#[tokio::test]
async fn no_uplink_addresses_leave_the_output_waiting() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = SRTLA.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| Err(std::io::Error::other("no netlink"))),
    );
    harness.next_start().await;
    harness.output_state("bond", "no_uplinks").await;
    harness.stop().await;
}

const RTMP: &str = r#"
ffmpeg = "/opt/ffmpeg"

[rtmp_ingest]
enabled = true
hook_port = HOOK
stat_url = "http://127.0.0.1:STAT/stat"
publish_host = "192.168.8.1"

[outputs.main]
mode = "direct"
host = "ingest.example.com"
port = 4001

[profiles.pocket]
video = "hevc_rkmpp"
bitrate_kbps = 6000
audio = "copy"

[streams.pocket]
source = { type = "rtmp" }
profile = "pocket"
output = "main"
streamid = "publish/live/pocket"

[streams.second]
source = { type = "rtmp", camera = 1 }
profile = "pocket"
output = "main"
streamid = "publish/live/second"
"#;

#[test]
fn checks_rtmp_sources_and_their_keys() {
    let config = RTMP.replace("HOOK", "1936").replace("STAT", "1937");
    let parsed = settings(&config);
    let keys: Vec<_> = parsed
        .streams
        .values()
        .map(|stream| stream.source.rtmp_key())
        .collect();
    assert_eq!(
        keys,
        [Some("ingest".to_owned()), Some("ingest-1".to_owned())]
    );
    for host in ["pocket.local", "[fd00::1]", ""] {
        let changed = config.replacen("\"192.168.8.1\"", &format!("\"{host}\""), 1);
        assert_eq!(settings(&changed).rtmp_ingest.publish_host, host);
    }
    for (from, to, message) in [
        ("camera = 1", "camera = 0", "counts from 1"),
        (
            "{ type = \"rtmp\", camera = 1 }",
            "{ type = \"rtmp\" }",
            "already takes RTMP key \"ingest\"",
        ),
        ("hook_port = 1936", "hook_port = 1935", "must be distinct"),
        (
            "http://127.0.0.1:1937/stat",
            "http://10.0.0.1:1937/stat",
            "http://127.0.0.1",
        ),
        (
            "enabled = true",
            "enabled = false",
            "need [modules.stream.rtmp_ingest] enabled",
        ),
        ("\"192.168.8.1\"", "\"host/live\"", "publish_host"),
        ("\"192.168.8.1\"", "\"fe80::1\"", "bracketed IPv6"),
        ("\"192.168.8.1\"", "\"[]\"", "publish_host"),
    ] {
        let error = refused(&config.replacen(from, to, 1));
        assert!(error.contains(message), "{to}: {error}");
    }
}

#[test]
fn builds_rtmp_arguments_with_hardware_decoding_for_rockchip() {
    let config = RTMP.replace("HOOK", "1936").replace("STAT", "1937");
    let settings = settings(&config);
    let output = &settings.outputs["main"];
    let url = "rtmp://127.0.0.1:1935/live/ingest";
    let mut profile = settings.profiles["pocket"].clone();
    profile.scale = "1280x720".into();
    let args = ffmpeg::rtmp_args(&profile, target(output, "s"), url, 6000).join(" ");
    assert!(
        args.contains("-hwaccel rkmpp -hwaccel_output_format drm_prime -rw_timeout 10000000 -i rtmp://127.0.0.1:1935/live/ingest"),
        "{args}"
    );
    assert!(
        args.contains("-map 0:v:0 -map 0:a:0? -c:v hevc_rkmpp -rc_mode CBR -b:v 6000k"),
        "{args}"
    );
    assert!(
        args.contains("-vf scale_rkrga=w=1280:h=720 -c:a copy"),
        "{args}"
    );
    // H.264 passed through (the relay): no decoding, no encoder options.
    profile.video = "copy".into();
    profile.scale = String::new();
    let args = ffmpeg::rtmp_args(&profile, target(output, "s"), url, 6000).join(" ");
    assert!(!args.contains("hwaccel"), "{args}");
    assert!(args.contains("-c:v copy -c:a copy -f mpegts"), "{args}");
    assert!(!args.contains("-b:v"), "{args}");
}

/// A free loopback port (nothing listens on it once this returns).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("address")
        .port()
}

/// nginx's statistics page, serving whatever `page` holds.
async fn stat_server(page: Arc<std::sync::Mutex<String>>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut stream, _)) = listener.accept().await {
            let body = page.lock().expect("page").clone();
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{body}");
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    port
}

fn stat_page(publishing: &[(&str, &str)]) -> String {
    let streams: String = publishing
        .iter()
        .map(|(key, address)| {
            format!(
                "<stream><name>{key}</name><meta><video><width>1280</width><height>720</height>\
                 <codec>H264</codec></video></meta><client><address>{address}</address>\
                 <time>5000</time><publishing/></client></stream>"
            )
        })
        .collect();
    format!(
        "<rtmp><server><application><name>live</name><live>{streams}</live></application></server></rtmp>"
    )
}

/// nginx's `on_publish` / `on_publish_done`; the hook's status code.
async fn hook(port: u16, call: &str, key: &str, address: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = format!("call={call}&app=live&name={key}&addr={address}&clientid=1");
    for _ in 0..100 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            let request = format!(
                "POST /rtmp/{call} HTTP/1.0\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(request.as_bytes()).await.expect("send");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).await.expect("reply");
            return reply[9..12].parse().expect("status");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the hook never listened");
}

#[tokio::test]
async fn rtmp_streams_follow_the_hook_and_the_statistics_page() {
    let page = Arc::new(std::sync::Mutex::new(stat_page(&[(
        "ingest",
        "192.168.8.20",
    )])));
    let stat = stat_server(page.clone()).await;
    let hook_port = free_port();
    let config = RTMP
        .replace("HOOK", &hook_port.to_string())
        .replace("STAT", &stat.to_string());
    let mut harness = harness(&config, None, false);

    // Already publishing when the daemon starts: found on the statistics page.
    let job = harness.next_start().await;
    let args = job.spec.args.join(" ");
    assert!(
        args.contains("-i rtmp://127.0.0.1:1935/live/ingest"),
        "{args}"
    );
    let connected = harness.event("stream.connected").await;
    assert!(connected.contains("192.168.8.20"), "{connected}");
    harness.state_of("second", "waiting_for_input").await;

    // Gone from the page (a publish_done the daemon missed): the stream waits again.
    *page.lock().expect("page") = stat_page(&[]);
    let disconnected = harness.event("stream.disconnected").await;
    assert!(disconnected.contains("publish_done"), "{disconnected}");
    harness.state_of("pocket", "waiting_for_input").await;
    assert!(job.stopped.load(Ordering::SeqCst));

    // A camera publishes through the hook; nginx lists it a moment later.
    assert_eq!(
        hook(hook_port, "publish", "ingest-1", "192.168.8.21").await,
        200
    );
    let job = harness.next_start().await;
    assert!(job.spec.args.join(" ").contains("/live/ingest-1"));
    *page.lock().expect("page") = stat_page(&[("ingest-1", "192.168.8.21")]);
    // A second publisher on the same key, and a key no stream takes, are refused.
    assert_eq!(
        hook(hook_port, "publish", "ingest-1", "192.168.8.22").await,
        403
    );
    assert_eq!(
        hook(hook_port, "publish", "ingest-7", "192.168.8.22").await,
        403
    );
    // Past the grace period, the page keeps it.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!job.stopped.load(Ordering::SeqCst));
    let reported = loop {
        let (shadow, reported) = tokio::time::timeout(WAIT, harness.reports.recv())
            .await
            .expect("a report")
            .expect("shadow");
        // Accepted through the hook first; described once the statistics page lists it.
        if shadow == "stream"
            && reported["rtmp_ingest"]["publishers"]["ingest-1"]["video_codec"].is_string()
        {
            break reported;
        }
    };
    assert_eq!(reported["rtmp_ingest"]["state"], "ok");
    let publisher = &reported["rtmp_ingest"]["publishers"]["ingest-1"];
    assert_eq!(publisher["address"], "192.168.8.21");
    assert_eq!(publisher["video_codec"], "H264");
    assert_eq!(
        (&publisher["width"], &publisher["height"]),
        (&json!(1280), &json!(720))
    );
    assert!(
        publisher["since"]
            .as_str()
            .is_some_and(|since| since.ends_with('Z')),
        "{publisher}"
    );
    assert_eq!(publisher["video_kbps"], Value::Null, "nothing measured");
    // Each key a stream takes is an input, with the URL cameras publish to.
    let rtmp: Vec<_> = reported["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .filter(|input| input["type"] == "rtmp")
        .collect();
    assert_eq!(
        rtmp,
        [
            &json!({"type": "rtmp", "key": "ingest", "publish_url": "rtmp://192.168.8.1:1935/live/ingest"}),
            &json!({"type": "rtmp", "key": "ingest-1", "publish_url": "rtmp://192.168.8.1:1935/live/ingest-1"}),
        ]
    );
    assert_eq!(
        reported["streams"]["second"]["source"]["publisher"],
        "192.168.8.21"
    );

    // The camera stops.
    assert_eq!(
        hook(hook_port, "publish_done", "ingest-1", "192.168.8.21").await,
        200
    );
    *page.lock().expect("page") = stat_page(&[]);
    harness.state_of("second", "waiting_for_input").await;
    assert!(job.stopped.load(Ordering::SeqCst));
    harness.stop().await;
}

#[test]
fn checks_encoder_backends_and_bitrate_modes() {
    let gst = super::encoder::tests::GST;
    settings(gst);
    for (from, to, message) in [
        (
            "encoder = \"belacoder\"\nbitrate_mode",
            "bitrate_mode",
            "needs encoder = \"belacoder\"",
        ),
        (
            "video = \"h264_rkmpp\"\nencoder = \"ceracoder\"",
            "video = \"libx264\"\nencoder = \"ceracoder\"",
            "takes video hevc_rkmpp, h264_rkmpp",
        ),
        (
            "video = \"hevc_rkmpp\"\nencoder = \"belacoder\"",
            "video = \"libx265\"\nencoder = \"belacoder\"",
            "takes video",
        ),
        (
            "format = \"mjpeg\"",
            "format = \"h264\"",
            "mjpeg or yuyv422",
        ),
        (
            "encoder = \"belacoder\"\nbitrate_mode",
            "encoder = \"gstreamer\"\nbitrate_mode",
            "encoder",
        ),
        (
            "bitrate_mode = \"adaptive\"",
            "bitrate_mode = \"adaptive\"\nsource_ceiling_percent = 500",
            "source_ceiling_percent must be 0 to 400",
        ),
    ] {
        assert!(gst.contains(from), "{from}");
        let text = gst.replacen(from, to, 1);
        let error = toml::from_str::<StreamSettings>(&text)
            .map_err(|e| e.to_string())
            .and_then(|s| s.check().map(|_| ()))
            .expect_err("refused");
        assert!(error.contains(message), "{to}: {error}");
    }
}

const BELACODER: &str = r#"
belacoder = "/opt/belacoder"
runtime_dir = "RUNTIME"

[outputs.main]
mode = "direct"
host = "ingest.example.com"
port = 4001

[profiles.ada]
video = "hevc_rkmpp"
encoder = "belacoder"
bitrate_mode = "adaptive"
bitrate_kbps = 4000
min_bitrate_kbps = 1000
max_bitrate_kbps = 8000
audio = "aac"

[streams.pattern]
source = { type = "test", size = "1280x720", fps = 30 }
profile = "ada"
output = "main"
streamid = "publish/live/pattern"
"#;

#[tokio::test(start_paused = true)]
async fn a_gstreamer_encoder_goes_live_on_connect_and_reloads_new_bitrates() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = BELACODER.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, None, false);
    let bitrate_file = runtime.path().join("encoders/pattern.bitrate");

    // It starts with its pipeline and range written, and goes live on its SRT connection.
    let job = harness.next_start().await;
    assert_eq!(job.spec.program, std::path::PathBuf::from("/opt/belacoder"));
    assert!(runtime.path().join("encoders/pattern.pipeline").exists());
    assert_eq!(
        std::fs::read_to_string(&bitrate_file).expect("range"),
        "1000000\n4000000\n"
    );
    harness.state_of("pattern", "starting").await;
    job.send(JobEvent::Stderr(
        "Gstreamer pipeline: videotestsrc ...".into(),
    ));
    job.send(JobEvent::Stderr(
        "SRT connected to ingest.example.com:4001. Negotiated latency: 2000 ms".into(),
    ));
    harness.event("stream.live").await;
    harness.state_of("pattern", "live").await;

    // No progress output, and no stall: it watches its own pipeline.
    tokio::time::advance(Duration::from_secs(120)).await;
    let Outcome::Ok(status) = harness
        .command("status", json!({"stream_id": "pattern"}))
        .await
    else {
        panic!("status");
    };
    assert_eq!(status["state"], "live");
    assert!(
        status["log"].to_string().contains("SRT connected"),
        "{status}"
    );
    assert!(!job.stopped.load(Ordering::SeqCst));

    // A new ceiling is a rewritten range and a SIGHUP, not a restart.
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "bitrate": {"set": 6000}}),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    assert_eq!(
        std::fs::read_to_string(&bitrate_file).expect("range"),
        "1000000\n6000000\n"
    );
    assert_eq!(job.reloads.load(Ordering::SeqCst), 1);
    assert!(!job.stopped.load(Ordering::SeqCst));

    // When it exits, the reason names it, with its last line.
    job.send(JobEvent::Stderr(
        "Pipeline stall detected. Will exit now".into(),
    ));
    job.send(JobEvent::Exited(Some(1)));
    let status = harness.state_of("pattern", "reconnecting").await;
    let error = status["last_error"].as_str().expect("error").to_owned();
    assert!(
        error.starts_with("belacoder exited (code 1): Pipeline stall"),
        "{error}"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_gstreamer_encoder_that_never_connects_is_restarted() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = BELACODER.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, None, false);
    let job = harness.next_start().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    let status = harness.state_of("pattern", "reconnecting").await;
    assert!(job.stopped.load(Ordering::SeqCst));
    let error = status["last_error"].as_str().expect("error").to_owned();
    assert!(error.contains("didn't connect over SRT in time"), "{error}");
    harness.stop().await;
}

const RTMP_ADAPTIVE: &str = r#"
belacoder = "/opt/belacoder"
runtime_dir = "RUNTIME"

[rtmp_ingest]
enabled = true
hook_port = HOOK
stat_url = "http://127.0.0.1:STAT/stat"

[outputs.main]
mode = "direct"
host = "ingest.example.com"
port = 4001

[profiles.pocket]
video = "hevc_rkmpp"
encoder = "belacoder"
bitrate_mode = "adaptive"
bitrate_kbps = 6000
min_bitrate_kbps = 1000
max_bitrate_kbps = 8000
audio = "copy"

[streams.pocket]
source = { type = "rtmp" }
profile = "pocket"
output = "main"
streamid = "publish/live/pocket"
"#;

fn measured_page(video_bps: u64) -> String {
    format!(
        "<rtmp><server><application><name>live</name><live><stream><name>ingest</name>\
         <bw_video>{video_bps}</bw_video><client><address>192.168.8.20</address><publishing/>\
         </client></stream></live></application></server></rtmp>"
    )
}

/// Waits until `file` holds `contents`.
async fn file_becomes(file: &std::path::Path, contents: &str) {
    let found = tokio::time::timeout(Duration::from_secs(20), async {
        while std::fs::read_to_string(file).ok().as_deref() != Some(contents) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "{} never held {contents:?}: {:?}",
        file.display(),
        std::fs::read_to_string(file)
    );
}

#[tokio::test]
async fn an_adaptive_rtmp_streams_ceiling_follows_the_camera() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let page = Arc::new(std::sync::Mutex::new(measured_page(3_000_000)));
    let stat = stat_server(page.clone()).await;
    let config = RTMP_ADAPTIVE
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace("HOOK", &free_port().to_string())
        .replace("STAT", &stat.to_string());
    let mut harness = harness(&config, None, false);
    let range = runtime.path().join("encoders/pocket.bitrate");

    // The camera sends 3 Mbps: the encoder starts with that as its ceiling, not 6.
    let job = harness.next_start().await;
    assert_eq!(
        std::fs::read_to_string(&range).expect("range"),
        "1000000\n3000000\n"
    );
    job.send(JobEvent::Stderr(
        "SRT connected to ingest.example.com:4001. Negotiated latency: 2000 ms".into(),
    ));
    harness.state_of("pocket", "live").await;

    // A small change (smoothed 3.1 Mbps, 3%) leaves it alone.
    *page.lock().expect("page") = measured_page(3_200_000);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(job.reloads.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read_to_string(&range).expect("range"),
        "1000000\n3000000\n"
    );

    // A big one moves it, by SIGHUP; never past the stream's 6 Mbps.
    *page.lock().expect("page") = measured_page(9_000_000);
    file_becomes(&range, "1000000\n6000000\n").await;
    assert!(job.reloads.load(Ordering::SeqCst) >= 1);
    assert!(!job.stopped.load(Ordering::SeqCst), "no restart");
    let Outcome::Ok(status) = harness
        .command("status", json!({"stream_id": "pocket"}))
        .await
    else {
        panic!("status");
    };
    assert_eq!(status["bitrate_ceiling_kbps"], 6000);
    assert!(
        status["source_kbps"]
            .as_u64()
            .is_some_and(|kbps| kbps > 6000),
        "{status}"
    );

    // The camera goes: the ceiling is forgotten, for the next one to set.
    *page.lock().expect("page") = stat_page(&[]);
    let waiting = harness.state_of("pocket", "waiting_for_input").await;
    assert_eq!(waiting["bitrate_ceiling_kbps"], Value::Null);
    assert_eq!(waiting["source_kbps"], Value::Null);
    harness.stop().await;
}

// --- Settings from stream.update and the saved overrides -----------------------------------------

const REMOTE: &str = r#"
ffmpeg = "/opt/ffmpeg"
srtla_send = "/opt/srtla_send"
runtime_dir = "RUNTIME"
srtla_uplinks = ["wlan0"]

[outputs.main]
mode = "direct"
host = "ingest.example.com"
port = 4001
latency_ms = 1500
passphrase = "not-a-secret-123"

[profiles.big]
video = "libx264"
bitrate_kbps = 4000
min_bitrate_kbps = 1000
max_bitrate_kbps = 8000

[profiles.small]
video = "libx264"
bitrate_kbps = 2000
min_bitrate_kbps = 500
max_bitrate_kbps = 3000

[profiles.hevc]
video = "libx265"

[profiles.passthrough]
video = "copy"
audio = "copy"

[streams.pattern]
source = { type = "test", size = "1280x720", fps = 30 }
profile = "big"
output = "main"
streamid = "publish/live/pattern"
"#;

const CONFIGURED: &str = "srt://ingest.example.com:4001?streamid=publish/live/pattern&latency=1500&passphrase=not-a-secret-123";

impl Harness {
    /// The next `stream` report that `matches`.
    async fn report_where(&mut self, matches: impl Fn(&Value) -> bool) -> Value {
        loop {
            let (shadow, reported) = tokio::time::timeout(WAIT, self.reports.recv())
                .await
                .expect("a report in time")
                .expect("shadow");
            let reported = Value::Object(reported);
            if shadow == "stream" && matches(&reported) {
                return reported;
            }
        }
    }

    async fn status_of(&self, id: &str) -> Value {
        match self.command("status", json!({"stream_id": id})).await {
            Outcome::Ok(status) => status,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn checks_srtla_uplinks_and_leaves_a_sender_port_per_stream() {
    let config = REMOTE.replace("RUNTIME", "/run/helios");
    let parsed = settings(&config);
    assert_eq!(parsed.stream_sender_port("pattern"), Some(6001));
    assert_eq!(parsed.stream_sender_port("nope"), None);
    assert_eq!(
        settings(&config.replace("srtla_uplinks = [\"wlan0\"]\n", "")).srtla_uplinks,
        [
            "net:ethernet",
            "net:wifi",
            "usb:ethernet",
            "usb:cellular",
            "usb:wifi"
        ]
    );
    assert!(
        refused(&config.replace("[\"wlan0\"]", "[\"net:cellular\"]"))
            .contains("srtla_uplinks: \"net:cellular\" must be net:ethernet, net:wifi")
    );
    assert!(
        refused(&config.replace("[\"wlan0\"]", "[\"usb:modem\"]"))
            .contains("srtla_uplinks: \"usb:modem\" must be")
    );
    // The last port must leave one for the stream too.
    let full = format!("srtla_port_base = 65534\n{config}");
    assert!(refused(&full).contains("a port per output and per stream"));
    settings(&full.replace("65534", "65533"));
}

#[tokio::test(start_paused = true)]
async fn stream_update_points_a_stream_at_another_destination() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    let first = harness.next_start().await;
    let args = first.spec.args.join(" ");
    assert!(args.contains("srt://ingest.example.com:4001?"), "{args}");
    let status = harness.state_of("pattern", "starting").await;
    assert_eq!(status["destination"], CONFIGURED);
    assert_eq!(status["source_ceiling_percent"], 100);
    assert_eq!(
        status.get("rejected"),
        None,
        "commands answer refusals instead"
    );
    assert_eq!(
        status["overrides"],
        json!({"source": null, "profile": null, "destination": null, "source_ceiling_percent": null, "record": null})
    );

    let result = update(
        &harness,
        json!({"stream_id": "pattern", "destination": {"set": {"url": "srt://other.example.com:4000?streamid=x/y"}}}),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    let second = harness.next_start().await;
    assert!(first.stopped.load(Ordering::SeqCst));
    let args = second.spec.args.join(" ");
    assert!(
        args.contains("srt://other.example.com:4000?mode=caller&latency=1500000&streamid=x/y"),
        "the configured latency, the URL's stream ID: {args}"
    );
    assert!(
        !args.contains("passphrase"),
        "the passphrase is the server's: {args}"
    );
    let reported = harness
        .report_where(|r| r["streams"]["pattern"]["output"] == "stream:pattern")
        .await;
    let status = &reported["streams"]["pattern"];
    assert_eq!(
        status["destination"],
        "srt://other.example.com:4000?streamid=x/y"
    );
    assert_eq!(status["overrides"]["destination"], status["destination"]);
    assert_eq!(
        reported["outputs"]["stream:pattern"],
        Value::Null,
        "direct: no sender"
    );

    // What the device can't do is refused, with why.
    for (args, setting, expected) in [
        (
            json!({"profile": {"set": "hevc"}}),
            "profile",
            "has no libx265 encoder",
        ),
        (
            json!({"profile": {"set": "passthrough"}}),
            "profile",
            "pattern: a test pattern is generated",
        ),
        (
            json!({"destination": {"set": {"url": "srt://h:1?mode=listener"}}}),
            "destination",
            "mode: only streamid, latency and passphrase",
        ),
    ] {
        let mut args = args;
        args["stream_id"] = json!("pattern");
        let result = update(&harness, args).await;
        assert_eq!(refused_settings(&result), [setting], "{result}");
        let reason = result["refused"][0]["reason"].as_str().expect("reason");
        assert!(
            reason.contains(expected),
            "{reason:?} should say {expected:?}"
        );
    }
    assert!(
        harness.started.try_recv().is_err(),
        "nothing restarted for refused values"
    );

    // The configured URL itself is no override; configured goes back too.
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "destination": {"set": {"url": CONFIGURED}}}),
    )
    .await;
    assert_eq!(result["status"]["output"], "main");
    assert_eq!(result["status"]["overrides"]["destination"], Value::Null);
    let third = harness.next_start().await;
    assert!(second.stopped.load(Ordering::SeqCst));
    assert!(
        third
            .spec
            .args
            .join(" ")
            .contains("srt://ingest.example.com:4001?")
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_srtla_destination_runs_its_own_sender() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| {
            Ok(vec![
                address("eth0", [10, 0, 1, 2]),
                address("wlan0", [10, 0, 2, 2]),
            ])
        }),
    );
    let first = harness.next_start().await;

    update(
        &harness,
        json!({"stream_id": "pattern", "destination": {"set": {"url": "srtla://rec.example.com:5000?latency=800"}}}),
    )
    .await;
    let sender = harness.next_start().await;
    assert!(first.stopped.load(Ordering::SeqCst));
    let dir = runtime.path().join("srtla");
    assert_eq!(sender.spec.name, "srtla:stream:pattern");
    assert_eq!(
        sender.spec.args,
        [
            "--control-socket".to_owned(),
            dir.join("stream:pattern.sock").display().to_string(),
            "--conn-timeout-ms".into(),
            "5000".into(),
            "6001".into(),
            // rec.example.com is dual-stack in tests: srtla_send gets its IPv4 address.
            "192.0.2.10".into(),
            "5000".into(),
            dir.join("stream:pattern.ips").display().to_string(),
        ],
        "the port after the outputs'"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("stream:pattern.ips")).expect("ips"),
        "10.0.2.2\n",
        "a direct output's stream bonds srtla_uplinks"
    );
    let reported = harness
        .report_where(|r| r["outputs"]["stream:pattern"].is_object())
        .await;
    let status = &reported["streams"]["pattern"];
    assert_eq!(status["output"], "stream:pattern");
    assert_eq!(
        status["destination"],
        "srtla://rec.example.com:5000?latency=800"
    );
    assert!(
        status["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("waiting for output stream:pattern")),
        "{status}"
    );
    // Its sender's links are figures for automatic shaping (LLD 3, 11.11) too, though no
    // configured output is srtla. This fake sender sends no statistics, so the file comes with
    // the next refresh (every 30 s; the clock is paused).
    let figures = runtime.path().join("uplinks.json");
    let uplinks = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Some(read) = std::fs::read(&figures)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            {
                return read;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("uplinks.json");
    assert!(uplinks["links"].is_object(), "{uplinks}");

    // The configured destination, written out in full, is no override: the sender goes.
    update(
        &harness,
        json!({"stream_id": "pattern", "destination": {"set": {"url": CONFIGURED}}}),
    )
    .await;
    let job = harness.next_start().await;
    assert_eq!(job.spec.name, "pattern");
    assert!(
        job.spec
            .args
            .join(" ")
            .contains("srt://ingest.example.com:4001?")
    );
    let reported = harness
        .report_where(|r| r["outputs"]["stream:pattern"].is_null())
        .await;
    assert!(sender.stopped.load(Ordering::SeqCst));
    assert_eq!(
        reported["streams"]["pattern"]["overrides"]["destination"],
        Value::Null
    );
    assert_eq!(reported["streams"]["pattern"]["destination"], CONFIGURED);
    harness.stop().await;
}

/// Saved overrides for the pattern stream, as the daemon writes them.
fn saved_pattern(desired: &str, bitrate: Value, overrides: Value) -> Value {
    json!({"streams": {"pattern": {
        "desired": desired, "bitrate_override_kbps": bitrate, "overrides": overrides,
    }}})
}

#[tokio::test(start_paused = true)]
async fn saved_overrides_apply_before_the_first_start() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let saved = saved_pattern(
        "live",
        json!(2500),
        json!({
            "source": {"type": "test", "size": "640x360", "fps": 25}, "profile": "small",
            "destination": "srt://other.example.com:4000?streamid=x/y",
            "source_ceiling_percent": 80, "record": null,
        }),
    );
    let mut harness = harness_saved(&config, None, saved);
    let job = harness.next_start().await;
    let args = job.spec.args.join(" ");
    assert!(args.contains("-b:v 2500k"), "{args}");
    assert!(args.contains("testsrc2=size=640x360:rate=25"), "{args}");
    assert!(args.contains("srt://other.example.com:4000?"), "{args}");
    let status = harness.status_of("pattern").await;
    assert_eq!(status["profile"], "small");
    assert_eq!(status["bitrate_override_kbps"], 2500);
    assert_eq!(status["source_ceiling_percent"], 80);
    assert_eq!(status["overrides"]["source_ceiling_percent"], 80);
    assert!(
        harness.started.try_recv().is_err(),
        "one start, with all of it"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn saved_overrides_helios_toml_no_longer_allows_are_dropped() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    // A profile helios.toml no longer has, and a stream it no longer has: helios.toml's
    // settings apply, but the saved stopped state still does.
    let mut saved = saved_pattern("stopped", json!(2500), json!({"profile": "gone"}));
    saved["streams"]["removed"] =
        json!({"desired": "live", "bitrate_override_kbps": null, "overrides": {}});
    let harness = harness_saved(&config, None, saved);
    let status = harness.status_of("pattern").await;
    assert_eq!(status["profile"], "big");
    assert_eq!(status["bitrate_override_kbps"], Value::Null);
    assert_eq!(status["desired"], "stopped");
    let Outcome::Ok(all) = harness.command("status", json!({})).await else {
        panic!("status refused");
    };
    assert_eq!(all.get("removed"), None);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn refuses_a_taken_rtmp_key_and_an_unbondable_destination() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace("srtla_uplinks = [\"wlan0\"]", "srtla_uplinks = []")
        + &format!(
            r#"
[rtmp_ingest]
enabled = true
hook_port = {}
stat_url = "http://127.0.0.1:{}/stat"

[streams.pocket]
source = {{ type = "rtmp" }}
profile = "big"
output = "main"
streamid = "publish/live/pocket"
desired = "stopped"
"#,
            free_port(),
            free_port()
        );
    let mut harness = harness(&config, None, false);
    harness.next_start().await;

    // An override the new profile can't take goes back to the profile's bitrate.
    update(
        &harness,
        json!({"stream_id": "pattern", "bitrate": {"set": 7000}}),
    )
    .await;
    let job = harness.next_start().await;
    assert!(job.spec.args.join(" ").contains("-b:v 7000k"));
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "profile": {"set": "small"}}),
    )
    .await;
    assert_eq!(result["status"]["bitrate_override_kbps"], Value::Null);
    let job = harness.next_start().await;
    assert!(job.spec.args.join(" ").contains("-b:v 2000k"));

    // Another stream's RTMP key, and an SRTLA destination without uplinks.
    let result = update(
        &harness,
        json!({
            "stream_id": "pattern",
            "source": {"set": {"rtmp": {"key": "ingest"}}},
            "destination": {"set": {"url": "srtla://rec.example.com:5000"}},
        }),
    )
    .await;
    assert_eq!(
        refused_settings(&result),
        ["source", "destination"],
        "{result}"
    );
    for (index, expected) in [
        "pattern: stream pocket already takes RTMP key \"ingest\"",
        "srtla_uplinks is empty",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            result["refused"][index]["reason"]
                .as_str()
                .is_some_and(|r| r.contains(expected)),
            "{result}"
        );
    }
    harness.stop().await;
}

fn usb_device(port: &str, key: Option<&str>, nodes: Value) -> (String, Arc<UsbDevice>) {
    let payload = json!({
        "port": port, "key": key, "product": "Device", "manufacturer": "Maker", "nodes": nodes,
    });
    (
        port.to_owned(),
        Arc::new(UsbDevice {
            port: port.to_owned(),
            devpath: format!("/devices/usb1/{port}"),
            vid: 0x1234,
            pid: 0x5678,
            hub: false,
            payload: payload.as_object().expect("object").clone(),
            attached_at: SystemTime::now(),
        }),
    )
}

/// Waits for a stream shadow report that `ready` accepts.
async fn report_matching(harness: &mut Harness, ready: impl Fn(&Value) -> bool) -> Value {
    loop {
        let (shadow, reported) = tokio::time::timeout(WAIT, harness.reports.recv())
            .await
            .expect("a report in time")
            .expect("shadow");
        let reported = Value::Object(reported);
        if shadow == "stream" && ready(&reported) {
            return reported;
        }
    }
}

fn mjpeg(width: u32, height: u32) -> v4l2::Format {
    v4l2::Format {
        pixel_format: "mjpeg".into(),
        width,
        height,
        fps: vec![30.0, 15.0],
    }
}

#[tokio::test(start_paused = true)]
async fn reports_inputs_with_camera_formats_and_profiles() {
    let read = Arc::new(std::sync::Mutex::new(Vec::new()));
    let reads = Arc::clone(&read);
    let formats: Arc<super::FormatReader> = Arc::new(move |path: &std::path::Path| {
        reads.lock().expect("reads").push(path.to_owned());
        if path.ends_with("video7") {
            return Err(std::io::Error::from_raw_os_error(libc::ENODEV));
        }
        Ok(vec![mjpeg(1920, 1080), mjpeg(1280, 720)])
    });
    let mut harness = harness_full(CONFIG, None, false, Arc::new(|| Ok(Vec::new())), formats);
    let reported = report_matching(&mut harness, |r| r["inputs"].is_array()).await;
    assert_eq!(
        reported["inputs"],
        json!([{"type": "test"}]),
        "nothing attached"
    );
    assert_eq!(
        reported["profiles"],
        json!({"cam": {
            "video": "libx264", "encoder": "ffmpeg", "bitrate_mode": "fixed",
            "bitrate_kbps": 4000, "min_bitrate_kbps": 1000, "max_bitrate_kbps": 8000,
            "scale": "1280x720", "audio": "aac",
        }})
    );

    let video = |name: &str| json!({"video": [{"name": name, "index": 0}], "alsa": []});
    let mic = json!({"alsa": [{"card": 2, "capture": true}]});
    harness.usb.set_for_test(UsbSnapshot::from([
        camera("1-1.3", true),
        // Two of the same model: their key doesn't tell them apart, so their port does.
        usb_device("1-1.4", Some("1234:5678:SAME"), video("video5")),
        usb_device("1-1.5", Some("1234:5678:SAME"), video("video7")),
        usb_device("1-1.6", None, mic),
        // Neither a camera nor audio: not an input.
        usb_device("1-1.7", Some("1234:5678:DISK"), json!({})),
    ]));
    let reported = report_matching(&mut harness, |r| {
        r["inputs"][0]["formats"].is_array() && r["inputs"][1]["formats"].is_array()
    })
    .await;
    let formats = json!([
        {"pixel_format": "mjpeg", "width": 1920, "height": 1080, "fps": [30.0, 15.0]},
        {"pixel_format": "mjpeg", "width": 1280, "height": 720, "fps": [30.0, 15.0]},
    ]);
    assert_eq!(
        reported["inputs"],
        json!([
            {"type": "camera", "selector": "0bda:5830:CAM1", "port": "1-1.3", "product": "Webcam",
             "manufacturer": null, "has_audio": true, "formats": formats},
            {"type": "camera", "selector": "usb:1-1.4", "port": "1-1.4", "product": "Device",
             "manufacturer": "Maker", "has_audio": false, "formats": formats},
            // Its formats couldn't be read: none reported.
            {"type": "camera", "selector": "usb:1-1.5", "port": "1-1.5", "product": "Device",
             "manufacturer": "Maker", "has_audio": false},
            {"type": "audio", "selector": "usb:1-1.6", "port": "1-1.6", "product": "Device",
             "manufacturer": "Maker"},
            {"type": "test"},
        ])
    );
    // Each camera is read once, at its capture node, not again for later reports.
    for _ in 0..100 {
        if read.lock().expect("reads").len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut paths = read.lock().expect("reads").clone();
    paths.sort();
    assert_eq!(
        paths,
        ["/dev/video2", "/dev/video5", "/dev/video7"].map(std::path::PathBuf::from)
    );

    // Unplugged: gone from the inputs, and read again when it comes back.
    harness.unplug();
    report_matching(&mut harness, |r| r["inputs"] == json!([{"type": "test"}])).await;
    harness.plug(false);
    report_matching(&mut harness, |r| r["inputs"][0]["formats"].is_array()).await;
    assert_eq!(read.lock().expect("reads").len(), 4);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn leaves_formats_out_when_the_shadow_would_be_too_large() {
    let (read_tx, mut read_rx) = mpsc::unbounded_channel();
    let formats: Arc<super::FormatReader> = Arc::new(move |_: &std::path::Path| {
        let _ = read_tx.send(());
        Ok((0..200).map(|n| mjpeg(640 + n, 480)).collect())
    });
    let mut harness = harness_full(CONFIG, None, false, Arc::new(|| Ok(Vec::new())), formats);
    harness.plug(true);
    tokio::time::timeout(WAIT, read_rx.recv())
        .await
        .expect("read")
        .expect("reader");
    let job = harness.next_start().await;
    job.progress(1_000_000);
    job.progress(3_000_000);
    // The camera goes live; by then the formats have long arrived, and no report has them.
    let mut reports = Vec::new();
    loop {
        let (shadow, reported) = tokio::time::timeout(WAIT, harness.reports.recv())
            .await
            .expect("a report in time")
            .expect("shadow");
        if shadow != "stream" {
            continue;
        }
        let live = reported["streams"]["camera"]["state"] == "live";
        reports.push(Value::Object(reported));
        if live {
            break;
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Ok((shadow, reported)) = harness.reports.try_recv() {
        if shadow == "stream" {
            reports.push(Value::Object(reported));
        }
    }
    assert!(
        reports
            .iter()
            .all(|r| r["inputs"][0]["type"] == "camera" || r["inputs"][0]["type"] == "test")
    );
    assert!(
        reports
            .iter()
            .all(|r| r["inputs"][0].get("formats").is_none()),
        "formats sent: {:?}",
        reports.last()
    );
    let last = reports.last().expect("a report");
    assert!(
        last.to_string().len() < super::REPORT_BUDGET,
        "{}",
        last.to_string().len()
    );
    harness.stop().await;
}

/// A recordings filesystem that's mounted, or not, as the test says.
fn fake_disk(mounted: Arc<AtomicBool>) -> Arc<super::DiskCheck> {
    Arc::new(move |_| {
        let mounted = mounted.load(Ordering::SeqCst);
        super::recording::Disk {
            mounted,
            total_bytes: if mounted { 128_000_000_000 } else { 0 },
            free_bytes: if mounted { 100_000_000_000 } else { 0 },
            latest: if mounted {
                [("camera".to_owned(), "x.ts".to_owned())].into()
            } else {
                Default::default()
            },
            ..super::recording::Disk::default()
        }
    })
}

#[tokio::test(start_paused = true)]
async fn records_the_stream_as_sent_and_switches_with_stream_update() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().display().to_string();
    let config = CONFIG.replace(
        "streamid = \"publish/live/backpack\"",
        "streamid = \"publish/live/backpack\"\nrecord = true",
    ) + &format!("\n[recording]\ndir = \"{dir}\"\n");
    let mounted = Arc::new(AtomicBool::new(true));
    let mut harness = harness_disk(
        &config,
        None,
        false,
        Arc::new(|| Ok(Vec::new())),
        Arc::new(|_| Ok(Vec::new())),
        fake_disk(Arc::clone(&mounted)),
        None,
    );
    harness.plug(true);
    let args = harness.next_start().await.spec.args.join(" ");
    assert!(args.contains("-f tee"), "{args}");
    assert!(
        args.contains(&format!(
            "|[f=segment:segment_format=mpegts:segment_time=600:onfail=ignore]{dir}/camera/"
        )),
        "{args}"
    );
    assert!(args.contains("[f=mpegts:mpegts_flags=+resend_headers:onfail=abort]srt://"));
    let report = harness
        .report_where(|r| r["streams"]["camera"]["recording"]["state"] == "recording")
        .await;
    let recording = &report["streams"]["camera"]["recording"];
    assert!(
        recording["files"]
            .as_str()
            .is_some_and(|f| f.starts_with("camera/") && f.ends_with("-*.ts"))
    );
    assert_eq!(report["recording"]["mounted"], true);
    assert_eq!(report["recording"]["total_bytes"], 128_000_000_000_u64);

    // Off: the encoder restarts without its recording branch.
    update(
        &harness,
        json!({"stream_id": "camera", "record": {"set": false}}),
    )
    .await;
    let args = harness.next_start().await.spec.args.join(" ");
    assert!(
        !args.contains("tee") && args.contains("-f mpegts"),
        "{args}"
    );
    let report = harness
        .report_where(|r| r["streams"]["camera"]["recording"]["state"] == "off")
        .await;
    assert_eq!(report["streams"]["camera"]["overrides"]["record"], false);

    // Configured goes back to helios.toml's (on).
    update(
        &harness,
        json!({"stream_id": "camera", "record": {"configured": {}}}),
    )
    .await;
    assert!(
        harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("-f tee")
    );

    // The SSD goes: shown as unavailable, and the next run doesn't record.
    mounted.store(false, Ordering::SeqCst);
    let report = harness
        .report_where(|r| r["recording"]["mounted"] == false)
        .await;
    assert_eq!(
        report["streams"]["camera"]["recording"]["state"],
        "recording"
    );
    let Outcome::Ok(_) = harness
        .command("stop", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("stop refused");
    };
    harness
        .report_where(|r| r["streams"]["camera"]["recording"]["state"] == "unavailable")
        .await;
    while harness.started.try_recv().is_ok() {}
    let Outcome::Ok(_) = harness
        .command("start", json!({"stream_id": "camera"}))
        .await
    else {
        panic!("start refused");
    };
    assert!(
        !harness
            .next_start()
            .await
            .spec
            .args
            .join(" ")
            .contains("tee")
    );

    // It comes back: the encoder restarts to record (fake encoders also restart when they
    // stall, without recording until the next check).
    mounted.store(true, Ordering::SeqCst);
    while !harness
        .next_start()
        .await
        .spec
        .args
        .join(" ")
        .contains("-f tee")
    {}
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_recording_directory_that_cannot_be_made_leaves_the_stream_running() {
    let config = CONFIG.replace(
        "streamid = \"publish/live/backpack\"",
        "streamid = \"publish/live/backpack\"\nrecord = true",
    ) + "\n[recording]\ndir = \"/proc/helios-no-such-dir\"\n";
    let mut harness = harness_disk(
        &config,
        None,
        false,
        Arc::new(|| Ok(Vec::new())),
        Arc::new(|_| Ok(Vec::new())),
        fake_disk(Arc::new(AtomicBool::new(true))),
        None,
    );
    harness.plug(true);
    let args = harness.next_start().await.spec.args.join(" ");
    assert!(!args.contains("tee"), "{args}");
    let report = harness
        .report_where(|r| r["streams"]["camera"]["recording"]["state"] == "error")
        .await;
    assert!(
        report["streams"]["camera"]["recording"]["last_error"]
            .as_str()
            .is_some_and(|e| e.contains("can't create /proc/helios-no-such-dir/camera"))
    );
    harness.stop().await;
}

// --- stream.update (helios-contract device.smithy) -----------------------------------------

async fn update(harness: &Harness, args: Value) -> Value {
    match harness.command("update", args).await {
        Outcome::Ok(result) => result,
        other => panic!("update failed: {other:?}"),
    }
}

fn refused_settings(result: &Value) -> Vec<&str> {
    result["refused"]
        .as_array()
        .map(|refused| {
            refused
                .iter()
                .filter_map(|r| r["setting"].as_str())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(start_paused = true)]
async fn stream_update_changes_settings_together_with_one_restart() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    let first = harness.next_start().await;

    let result = update(
        &harness,
        json!({
            "stream_id": "pattern",
            "profile": {"set": "small"},
            "bitrate": {"set": 2500},
            "destination": {"set": {"url": "srt://other.example.com:4000?streamid=x/y"}},
            "source": {"set": {"test": {"size": "640x360"}}},
        }),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    let status = &result["status"];
    assert_eq!(status["profile"], "small");
    assert_eq!(status["bitrate_override_kbps"], 2500);
    assert_eq!(status["overrides"]["profile"], "small");
    assert_eq!(status["overrides"]["source"]["size"], "640x360");

    // One restart, with all of it.
    let second = harness.next_start().await;
    assert!(first.stopped.load(Ordering::SeqCst));
    let args = second.spec.args.join(" ");
    assert!(args.contains("-b:v 2500k"), "{args}");
    assert!(args.contains("srt://other.example.com:4000?"), "{args}");
    assert!(args.contains("640x360"), "{args}");
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stream_update_refuses_whole_and_changes_nothing() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    let first = harness.next_start().await;

    // A good profile with a bitrate outside its limits: neither applies.
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "profile": {"set": "small"}, "bitrate": {"set": 5000}}),
    )
    .await;
    assert_eq!(refused_settings(&result), ["bitrate"], "{result}");
    assert!(
        result["refused"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("500-3000"),
        "{result}"
    );
    assert_eq!(result["status"]["profile"], "big");

    // Every refusal is listed; the good ceiling doesn't apply either.
    let result = update(
        &harness,
        json!({
            "stream_id": "pattern",
            "profile": {"set": "nope"},
            "destination": {"set": {"unreadable": "the sealed value can't be opened with this device's key"}},
            "source_ceiling_percent": {"set": 150},
        }),
    )
    .await;
    assert_eq!(
        refused_settings(&result),
        ["profile", "destination"],
        "{result}"
    );
    assert_eq!(
        result["status"]["overrides"]["source_ceiling_percent"],
        Value::Null
    );

    // A sealed destination the stream client didn't open, and one the device can't use.
    for destination in [
        json!({"sealed": {"enc": "AAAA", "ct": "AAAA"}}),
        json!({"url": "srt://h:1?mode=listener"}),
    ] {
        let result = update(
            &harness,
            json!({"stream_id": "pattern", "destination": {"set": destination}}),
        )
        .await;
        assert_eq!(refused_settings(&result), ["destination"], "{result}");
    }
    // A passthrough profile has no bitrate to set.
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "profile": {"set": "passthrough"}, "bitrate": {"set": 2000}}),
    )
    .await;
    assert!(refused_settings(&result).contains(&"bitrate"), "{result}");

    // Nothing restarted.
    assert!(!first.stopped.load(Ordering::SeqCst));
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stream_update_configured_goes_back_to_helios_toml() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    harness.next_start().await;

    let result = update(
        &harness,
        json!({"stream_id": "pattern", "profile": {"set": "small"}, "bitrate": {"set": 2500}, "source_ceiling_percent": {"set": 150}}),
    )
    .await;
    assert_eq!(result["status"]["bitrate_override_kbps"], 2500);
    harness.next_start().await;

    let result = update(
        &harness,
        json!({
            "stream_id": "pattern",
            "profile": {"configured": {}},
            "bitrate": {"configured": {}},
            "source_ceiling_percent": {"configured": {}},
        }),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    let status = &result["status"];
    assert_eq!(status["profile"], "big");
    assert_eq!(status["bitrate_kbps"], 4000);
    assert_eq!(status["bitrate_override_kbps"], Value::Null);
    assert_eq!(
        status["overrides"],
        json!({"source": null, "profile": null, "destination": null, "source_ceiling_percent": null, "record": null})
    );

    // The profile's own bitrate is no override (the rpi5test case, 2026-11-26).
    harness.next_start().await;
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "bitrate": {"set": 4000}}),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    assert_eq!(result["status"]["bitrate_override_kbps"], Value::Null);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stream_update_rejects_arguments_outside_the_model() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    harness.next_start().await;
    for args in [
        json!({"stream_id": "nope"}),
        json!({"stream_id": "pattern", "bitrate": null}),
        json!({"stream_id": "pattern", "profile": {"set": "small", "configured": {}}}),
    ] {
        match harness.command("update", args.clone()).await {
            Outcome::Err { code, .. } => assert_eq!(code, codes::INVALID_MESSAGE, "{args}"),
            other => panic!("{args}: {other:?}"),
        }
    }
    harness.stop().await;
}

/// The contract's shared vectors: every valid case parses, every invalid one doesn't.
#[test]
fn stream_command_vectors_from_the_contract() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract/test-vectors/stream-commands-v1.json");
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect("vectors (contract submodule at v0.9.0 or later)"),
    )
    .expect("JSON");
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() >= 17);
    for case in cases {
        let args = &case["args"];
        let valid = case["valid"].as_bool().expect("valid");
        let parsed = match case["command"].as_str().expect("command") {
            "helios-stream-update-v1" => super::update::UpdateArgs::parse(args).map(|_| ()),
            "helios-stream-start-v1" | "helios-stream-stop-v1" => {
                super::update::StreamArgs::parse("start", args).map(|_| ())
            }
            other => panic!("unknown command {other}"),
        };
        assert_eq!(parsed.is_ok(), valid, "{}: {parsed:?}", case["name"]);
    }
}

#[test]
fn stream_update_arguments_follow_the_models_patterns() {
    use super::update::UpdateArgs;
    let parses = |extra: Value| {
        let mut args = json!({"stream_id": "pattern"});
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        UpdateArgs::parse(&args)
    };
    for good in [
        json!({"source": {"set": {"camera": {"video": "usb:1-1.3"}}}}),
        json!({"source": {"set": {"camera": {"video": "0bda:8153:SERIAL-1", "audio": "usb:2-1"}}}}),
        json!({"source": {"set": {"rtmp": {"key": "ingest-12"}}}}),
        json!({"source": {"set": {"test": {"size": "1920x1080", "fps": 60}}}}),
        json!({"record": {"set": false}}),
        json!({"record": {"configured": {}}}),
        json!({"source_ceiling_percent": {"set": 0}}),
    ] {
        assert!(parses(good.clone()).is_ok(), "{good}");
    }
    for bad in [
        json!({"source": {"set": {"camera": {"video": "usb:1"}}}}),
        json!({"source": {"set": {"camera": {"video": "/dev/video0"}}}}),
        json!({"source": {"set": {"camera": {"video": "usb:1-1", "audio": null}}}}),
        json!({"source": {"set": {"camera": {"video": "0bda:815:SERIAL"}}}}),
        json!({"source": {"set": {"rtmp": {"key": "ingest-0"}}}}),
        json!({"source": {"set": {"rtmp": {"key": "ingest-1000"}}}}),
        json!({"source": {"set": {"rtmp": {"key": "camera"}}}}),
        json!({"source": {"set": {"test": {"size": "big"}}}}),
        json!({"source": {"set": {"test": {"fps": 0}}}}),
        json!({"source": {"set": {"test": {"fps": 121}}}}),
        json!({"profile": {"set": "has space"}}),
        json!({"profile": {"set": ""}}),
        json!({"destination": {"set": {"sealed": {"enc": "AAAA", "ct": "AAAA", "x": "y"}}}}),
        json!({"destination": {"set": {"sealed": {"enc": "", "ct": "AAAA"}}}}),
        json!({"destination": {"set": {"sealed": "AAAA"}}}),
        json!({"record": {"set": "yes"}}),
        json!({"profile": {"configured": {"x": 1}}}),
    ] {
        assert!(parses(bad.clone()).is_err(), "{bad}");
    }
}

#[tokio::test(start_paused = true)]
async fn stream_update_takes_an_rtmp_key_and_a_test_patterns_defaults() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let config = REMOTE.replace("RUNTIME", &runtime.path().display().to_string());
    let mut harness = harness(&config, Some(&["libx264", "aac"]), false);
    harness.next_start().await;
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "source": {"set": {"test": {}}}}),
    )
    .await;
    assert_eq!(result.get("refused"), None, "{result}");
    assert_eq!(result["status"]["source"]["size"], "1280x720");
    assert_eq!(result["status"]["source"]["fps"], 30);
    // An RTMP key is checked as helios.toml's would be: here RTMP ingest is off.
    let result = update(
        &harness,
        json!({"stream_id": "pattern", "source": {"set": {"rtmp": {"key": "ingest-2"}}}}),
    )
    .await;
    assert_eq!(refused_settings(&result), ["source"], "{result}");
    assert!(
        result["refused"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("rtmp_ingest"),
        "{result}"
    );
    harness.stop().await;
}

#[tokio::test]
async fn a_bonded_streams_encoder_follows_its_uplinks_shaping() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let status = runtime.path().join("shaping.json");
    let config = SRTLA
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace(
            "srtla_send = \"/opt/srtla_send\"\n",
            &format!(
                "srtla_send = \"/opt/srtla_send\"\nbelacoder = \"/opt/belacoder\"\n\
                 shaping_status = \"{}\"\n",
                status.display()
            ),
        )
        .replace(
            "[profiles.test]\nvideo = \"libx264\"\naudio = \"aac\"\n",
            "[profiles.test]\nvideo = \"hevc_rkmpp\"\nencoder = \"belacoder\"\n\
             bitrate_mode = \"adaptive\"\nbitrate_kbps = 4000\nmin_bitrate_kbps = 1000\n\
             max_bitrate_kbps = 8000\naudio = \"aac\"\n",
        );
    let mut harness = harness_with(
        &config,
        None,
        false,
        Arc::new(|| {
            Ok(vec![
                address("eth1", [10, 0, 1, 2]),
                address("wlan0", [10, 0, 2, 2]),
            ])
        }),
    );
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    harness.next_start().await;
    let stats = control_socket(runtime.path().join("srtla/bond.sock")).await;
    stats.send(snapshot(2)).expect("socket");
    let job = harness.next_start().await;
    assert_eq!(job.spec.program, std::path::PathBuf::from("/opt/belacoder"));
    let range = runtime.path().join("encoders/pattern.bitrate");
    assert_eq!(
        std::fs::read_to_string(&range).expect("range"),
        "1000000\n4000000\n"
    );
    job.send(JobEvent::Stderr(
        "SRT connected to 127.0.0.1:6000. Negotiated latency: 2000 ms".into(),
    ));
    harness.state_of("pattern", "live").await;

    // Both bonded uplinks shaped, at 2000 and 1000 kbit/s: the encoder's top is 85% of 3000.
    std::fs::write(
        &status,
        r#"{"eth1": {"state": "applied", "rate_kbps": 2000}, "wlan0": {"state": "applied", "rate_kbps": 1000}}"#,
    )
    .expect("status");
    stats.send(snapshot(2)).expect("socket");
    tokio::time::timeout(Duration::from_secs(10), async {
        while job.reloads.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reloaded");
    assert_eq!(
        std::fs::read_to_string(&range).expect("range"),
        "1000000\n2422000\n",
        "85% of 3000, less 128 of AAC"
    );
    let Outcome::Ok(reported) = harness
        .command("status", json!({"stream_id": "pattern"}))
        .await
    else {
        panic!("status");
    };
    assert_eq!(reported["bitrate_cap_kbps"], 2422);
    assert_eq!(reported["bitrate_cap_reason"], "shaping");
    assert_eq!(reported["bitrate_kbps"], 4000, "the stream's own bitrate");

    // One uplink no longer shaped: its capacity is unknown, so no cap.
    std::fs::write(
        &status,
        r#"{"eth1": {"state": "applied", "rate_kbps": 2000}, "wlan0": {"state": "failed", "error": "EPERM"}}"#,
    )
    .expect("status");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    stats.send(snapshot(2)).expect("socket");
    tokio::time::timeout(Duration::from_secs(10), async {
        while job.reloads.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reloaded again");
    assert_eq!(
        std::fs::read_to_string(&range).expect("range"),
        "1000000\n4000000\n"
    );
    assert!(!job.stopped.load(Ordering::SeqCst));
    harness.cancel.cancel();
}

// --- stream.metrics (LLD 15) --------------------------------------------------------------------

impl Harness {
    /// The next `stream.metrics` payload, calling `feed` before each wait of up to a second.
    async fn next_metrics(&mut self, feed: &mut dyn FnMut()) -> Value {
        for _ in 0..120 {
            feed();
            if let Ok(Some(MqttRequest::Event(event))) =
                tokio::time::timeout(Duration::from_millis(500), self.published.recv()).await
                && event.kind() == "stream.metrics"
            {
                return event.payload().clone();
            }
        }
        panic!("no stream.metrics in time");
    }
}

/// `payload` passes the contract's rules (helios-contract `scripts/check_event_vectors.py`) in
/// an envelope as Helios sends it.
fn assert_contract(payload: &Value) {
    let envelope = crate::mqtt::envelope::Envelope::event(
        "t-1",
        "stream",
        "stream.metrics",
        payload.clone(),
        SystemTime::now(),
    );
    let mut message: Value = serde_json::from_slice(&envelope.to_bytes()).expect("json");
    message
        .as_object_mut()
        .expect("object")
        .remove("correlation_id");
    assert_eq!(
        super::metrics::tests::check_message("helios/t-1/evt/stream", &message),
        Ok(()),
        "{payload}"
    );
    serde_json::from_value::<super::metrics::StreamMetricsEvent>(payload.clone())
        .expect("the contract's shape");
}

#[tokio::test(start_paused = true)]
async fn a_live_streams_session_outlasts_encoder_restarts_and_ends_with_a_final_window() {
    let mut harness = harness(CONFIG, None, false);
    harness.plug(true);
    let job = harness.next_start().await;
    let mut at = 0;
    let mut feed = || {
        at += 1_000_000;
        job.progress(at);
    };
    feed();
    feed();
    harness.event("stream.live").await;
    let first = harness.next_metrics(&mut feed).await;
    assert_contract(&first);
    assert_eq!(first["seq"], 0);
    assert_eq!(first["stream_id"], "camera");
    assert_eq!(first["window"]["duration_ms"], 10_000);
    assert_eq!(first["encoder"]["kind"], "ffmpeg");
    assert_eq!(first["encoder"]["fps"]["avg"], 30.0);
    assert_eq!(
        first["output"],
        json!({"id": "main", "transport": "srt", "state": "up", "links": []})
    );
    assert!(first.get("final").is_none());
    let session = first["session_id"].clone();

    // ffmpeg exits and is restarted: the same session goes on.
    job.send(JobEvent::Exited(Some(1)));
    let job = harness.next_start().await;
    let mut at = 0;
    let mut feed = || {
        at += 1_000_000;
        job.progress(at);
    };
    let next = loop {
        let next = harness.next_metrics(&mut feed).await;
        if next["output"]["state"] == "up" && next["encoder"].get("fps").is_some() {
            break next;
        }
    };
    assert_eq!(next["session_id"], session);
    assert!(next["seq"].as_u64() > Some(0));

    // The camera goes: a final window ends the session.
    harness.unplug();
    let last = harness.next_metrics(&mut || {}).await;
    assert_contract(&last);
    assert_eq!(last["final"], true);
    assert_eq!(last["session_id"], session);
    assert_eq!(last["output"]["state"], "down");
    assert_eq!(
        last["seq"].as_u64(),
        next["seq"].as_u64().map(|seq| seq + 1)
    );

    // Back: a new session, from 0.
    harness.plug(true);
    let job = harness.next_start().await;
    let mut at = 0;
    let mut feed = || {
        at += 1_000_000;
        job.progress(at);
    };
    let again = harness.next_metrics(&mut feed).await;
    assert_ne!(again["session_id"], session);
    assert_eq!(again["seq"], 0);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn metrics_can_be_turned_off_and_old_stats_settings_still_load() {
    let config = CONFIG.replace(
        "metrics_interval_s = 10\n",
        "metrics = false\nstats_interval_s = 30\n",
    );
    let mut harness = harness(&config, None, false);
    harness.plug(true);
    let job = harness.next_start().await;
    job.progress(1_000_000);
    job.progress(2_000_000);
    harness.event("stream.live").await;
    let mut at = 2_000_000;
    for _ in 0..30 {
        at += 1_000_000;
        job.progress(at);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    while let Ok(request) = harness.published.try_recv() {
        assert!(
            !format!("{request:?}").contains("stream.metrics"),
            "{request:?}"
        );
    }
    harness.stop().await;
}

#[tokio::test]
async fn an_srtla_streams_metrics_name_links_by_interface_with_their_counters() {
    let runtime = tempfile::tempdir().expect("runtime directory");
    let sysfs = tempfile::tempdir().expect("sysfs");
    let status = runtime.path().join("shaping.json");
    std::fs::write(
        &status,
        r#"{"wlan0": {"state": "applied", "rate_kbps": 8000}, "eth1": {"state": "failed"}}"#,
    )
    .expect("status");
    let counters = |interface: &str, tx_bytes: u64| {
        let dir = sysfs
            .path()
            .join("class/net")
            .join(interface)
            .join("statistics");
        std::fs::create_dir_all(&dir).expect("statistics");
        std::fs::write(dir.join("tx_bytes"), format!("{tx_bytes}\n")).expect("tx_bytes");
        std::fs::write(dir.join("tx_dropped"), "0\n").expect("tx_dropped");
    };
    counters("eth1", 0);
    counters("wlan0", 0);
    let config = SRTLA
        .replace("RUNTIME", &runtime.path().display().to_string())
        .replace(
            "sender_idle_s = 1\n",
            &format!(
                "sender_idle_s = 1\nmetrics_interval_s = 5\nshaping_status = \"{}\"\n",
                status.display()
            ),
        );
    let addresses = vec![
        address("eth1", [10, 0, 1, 2]),
        address("wlan0", [10, 0, 2, 2]),
    ];
    let mut harness = harness_at(
        &config,
        (None, false),
        Arc::new(move || Ok(addresses.clone())),
        Arc::new(|_| Ok(Vec::new())),
        Arc::new(|_| super::recording::Disk::default()),
        None,
        sysfs.path().to_owned(),
    );
    harness
        .uplinks
        .send_replace(super::standby::parse(&json!({"interfaces": {
            "eth1": {"kind": "ethernet", "metric": 100},
            "wlan0": {"kind": "wifi", "metric": 600, "signal_dbm": -61},
        }})));
    harness
        .usb
        .set_for_test(UsbSnapshot::from([ethernet_adapter()]));
    harness.next_start().await;
    let stats = control_socket(runtime.path().join("srtla/bond.sock")).await;
    stats.send(snapshot(2)).expect("socket");
    let job = harness.next_start().await;
    job.progress(1_000_000);
    job.progress(2_000_000);
    harness.event("stream.live").await;

    let mut at = 2_000_000;
    let mut sent = 0;
    let mut feed = || {
        at += 500_000;
        sent += 1000;
        job.progress(at);
        stats.send(snapshot(2)).expect("socket");
        counters("eth1", sent);
    };
    let window = harness.next_metrics(&mut feed).await;
    assert_contract(&window);
    let text = window.to_string();
    assert!(
        !text.contains("10.0.") && !text.contains("\"ip\""),
        "{text}"
    );
    let output = &window["output"];
    assert_eq!(output["id"], "bond");
    assert_eq!(output["transport"], "srtla");
    assert_eq!(output["state"], "up");
    assert_eq!(output["negotiated_latency_ms"], 2000);
    assert_eq!(output["total_links"], 2);
    let links = output["links"].as_array().expect("links");
    let link = |name: &str| {
        links
            .iter()
            .find(|link| link["interface"] == name)
            .unwrap_or_else(|| panic!("{name} in {text}"))
            .clone()
    };
    let eth1 = link("eth1");
    assert_eq!(eth1["kind"], "ethernet");
    assert_eq!(eth1["rtt_ms"]["max"], 30.0);
    assert_eq!(eth1["rtt_min_ms"], 25);
    assert_eq!(eth1["bitrate_kbps"]["avg"], 2000.0);
    assert!(eth1["tx_bytes"].as_u64() > Some(0), "{eth1}");
    assert_eq!(eth1["tx_dropped"], 0);
    assert!(eth1.get("shaping_rate_kbps").is_none());
    assert!(eth1.get("wifi_signal_dbm").is_none());
    let wlan0 = link("wlan0");
    assert_eq!(wlan0["kind"], "wifi");
    assert_eq!(wlan0["wifi_signal_dbm"], -61);
    assert_eq!(wlan0["shaping_rate_kbps"], 8000);
    assert_eq!(wlan0["tx_bytes"], 0);

    // Stopped: the final window.
    let Outcome::Ok(_) = harness
        .command("stop", json!({"stream_id": "pattern"}))
        .await
    else {
        panic!("stop refused");
    };
    let last = loop {
        let last = harness.next_metrics(&mut || {}).await;
        if last.get("final").is_some() {
            break last;
        }
    };
    assert_contract(&last);
    assert_eq!(last["session_id"], window["session_id"]);
    harness.cancel.cancel();
}

#[test]
fn reads_an_interfaces_kernel_counters() {
    let sysfs = tempfile::tempdir().expect("sysfs");
    let dir = sysfs.path().join("class/net/eth0/statistics");
    std::fs::create_dir_all(&dir).expect("statistics");
    std::fs::write(dir.join("tx_bytes"), "12345\n").expect("tx_bytes");
    assert_eq!(
        super::interface_counter(sysfs.path(), "eth0", "tx_bytes"),
        Some(12345)
    );
    assert_eq!(
        super::interface_counter(sysfs.path(), "eth0", "tx_dropped"),
        None
    );
    for name in ["", "../eth0", ".", "a/b"] {
        assert_eq!(
            super::interface_counter(sysfs.path(), name, "tx_bytes"),
            None
        );
    }
}
