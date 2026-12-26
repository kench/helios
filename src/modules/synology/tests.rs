use std::path::Path;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{SynologyModule, SynologySettings, System, read, reported};
use crate::modules::{Module, ModuleContext};
use crate::mqtt::manager::MqttHandle;
use crate::mqtt::shadow::ShadowHandle;

/// DSM 7.2.2-72806 Update 11's `/etc.defaults/VERSION`, as on a DS220+.
const VERSION: &str = r#"majorversion="7"
minorversion="2"
major="7"
minor="2"
micro="2"
buildphase="GM"
buildnumber="72806"
smallfixnumber="11"
nano="11"
base="72806"
productversion="7.2.2"
os_name="DSM"
builddate="2024/11/15"
buildtime="15:46:28"
"#;

const SYNOINFO: &str = r#"unique="synology_geminilake_220+"
platform_name="geminilake"
upnpmodelname="DS220+"
"#;

fn root(files: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

#[test]
fn reads_dsm_s_version_and_model() {
    let root = root(&[
        ("etc.defaults/VERSION", VERSION),
        ("etc.defaults/synoinfo.conf", SYNOINFO),
    ]);
    assert_eq!(
        read(root.path()),
        Some(System {
            version: "7.2.2".into(),
            build: Some(72806),
            update: Some(11),
            model: Some("DS220+".into()),
            platform: Some("geminilake".into()),
        })
    );
}

#[test]
fn falls_back_to_the_kernel_s_model_and_leaves_out_what_it_cant_read() {
    let root = root(&[
        (
            "etc.defaults/VERSION",
            "productversion=\"7.2.1\"\nbuildnumber=\"69057\"\nsmallfixnumber=\"\"\n",
        ),
        ("etc.defaults/synoinfo.conf", "platform_name=\"v1000\"\n"),
        ("proc/sys/kernel/syno_hw_version", "DS1621+\n"),
    ]);
    let system = read(root.path()).unwrap();
    assert_eq!(system.version, "7.2.1");
    assert_eq!(system.build, Some(69057));
    assert_eq!(system.update, None, "an empty update number is left out");
    assert_eq!(system.model.as_deref(), Some("DS1621+"));
    assert_eq!(system.platform.as_deref(), Some("v1000"));
}

#[test]
fn needs_a_dsm_version() {
    assert_eq!(read(Path::new("/nonexistent")), None);
    let root = root(&[("etc.defaults/VERSION", "buildnumber=\"72806\"\n")]);
    assert_eq!(read(root.path()), None);
    let odd = root_with_version("productversion=\"7.2\u{7}\"\n");
    assert_eq!(read(odd.path()), None, "control characters aren't reported");
    let long = root_with_version(&format!("productversion=\"{}\"\n", "7".repeat(65)));
    assert_eq!(read(long.path()), None, "nor more than 64 characters");
}

fn root_with_version(text: &str) -> tempfile::TempDir {
    root(&[("etc.defaults/VERSION", text)])
}

#[test]
fn the_report_has_the_contract_s_layout() {
    let system = System {
        version: "7.2.2".into(),
        build: Some(72806),
        update: Some(11),
        model: Some("DS220+".into()),
        platform: Some("geminilake".into()),
    };
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_766_707_200);
    assert_eq!(
        Value::Object(reported(&system, at)),
        json!({
            "dsm": {"version": "7.2.2", "build": 72806, "update": 11},
            "model": "DS220+",
            "platform": "geminilake",
            "read_at": crate::mqtt::envelope::timestamp(at),
        })
    );
    let bare = System {
        version: "7.2.2".into(),
        build: None,
        update: None,
        model: None,
        platform: None,
    };
    let bare = Value::Object(reported(&bare, at));
    assert_eq!(bare["dsm"], json!({"version": "7.2.2"}));
    assert!(bare.get("model").is_none() && bare.get("platform").is_none());
}

#[test]
fn settings_are_on_unless_turned_off() {
    assert_eq!(
        SynologySettings::default().check(),
        Some(SynologySettings { enabled: true })
    );
    let off: SynologySettings = toml::from_str("enabled = false").unwrap();
    assert_eq!(off.check(), None);
    assert!(toml::from_str::<SynologySettings>("interval = 5").is_err());
}

#[tokio::test]
async fn reports_and_refuses_commands() {
    let root = root(&[
        ("etc.defaults/VERSION", VERSION),
        ("etc.defaults/synoinfo.conf", SYNOINFO),
    ]);
    let (mqtt, _requests, _status) = MqttHandle::for_test();
    let (shadows, mut reports) = ShadowHandle::for_test();
    let (commands, receiver) = mpsc::channel(1);
    let ctx = ModuleContext {
        commands: receiver,
        shadows,
        mqtt,
        sysfs: "/nonexistent".into(),
        cancel: Default::default(),
    };
    let cancel = ctx.cancel.clone();
    let module = SynologyModule::with_root(root.path());
    let running = tokio::spawn(async move { module.run(ctx).await });

    let (shadow, report) = tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .expect("a report")
        .expect("reports open");
    assert_eq!(shadow, "synology");
    assert_eq!(report["dsm"]["build"], json!(72806));
    assert_eq!(report["model"], json!("DS220+"));

    let (pending, answer) =
        crate::router::PendingCommand::for_test("synology", "reboot", json!({}));
    commands.send(pending).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .unwrap()
        .unwrap()
    {
        crate::router::Outcome::Err { code, .. } => assert_eq!(code, "UNKNOWN_COMMAND"),
        crate::router::Outcome::Ok(value) => panic!("expected a refusal, got {value}"),
    }
    cancel.cancel();
    assert_eq!(running.await.unwrap(), Ok(()));
}
