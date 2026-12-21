//! The ptz commands' arguments (helios-contract `device.smithy`, checked against
//! `ptz-commands-v1.json`). A command whose arguments don't fit is refused as `INVALID_MESSAGE`
//! and sends nothing. Whether an address parses and is local is the module's check, not the
//! arguments' shape.

use serde_json::{Map, Value};

/// VISCA over IP's port, when the command doesn't give one.
pub(crate) const DEFAULT_PORT: u16 = 52381;

/// `ptz.camera.set`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CameraSet {
    pub(crate) camera_id: String,
    pub(crate) name: Option<String>,
    /// As sent; it may not parse as an IP address.
    pub(crate) address: String,
    pub(crate) port: u16,
}

/// A command on one camera: `ptz.camera.remove`, `ptz.home`, and the presets with `preset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CameraCommand {
    pub(crate) camera_id: String,
    pub(crate) preset: Option<u8>,
}

/// `ptz.camera.set {camera_id, name?, address, port?}`.
pub(crate) fn camera_set(args: &Value) -> Result<CameraSet, String> {
    let args = object(args, &["camera_id", "name", "address", "port"])?;
    let name = match args.get("name") {
        None => None,
        Some(name) => Some(camera_name(name)?),
    };
    let address = args
        .get("address")
        .ok_or("address is required")?
        .as_str()
        .ok_or("address must be a string")?;
    if !(2..=39).contains(&address.len())
        || !address
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
    {
        return Err("address must be an IP address, with no port, zone or host name".into());
    }
    let port = match args.get("port") {
        None => DEFAULT_PORT,
        Some(port) => port
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port >= 1)
            .ok_or("port must be a whole number from 1 to 65535")?,
    };
    Ok(CameraSet {
        camera_id: camera_id(args)?,
        name,
        address: address.to_owned(),
        port,
    })
}

/// `{camera_id}`: `ptz.camera.remove` and `ptz.home`.
pub(crate) fn camera_only(args: &Value) -> Result<CameraCommand, String> {
    let args = object(args, &["camera_id"])?;
    Ok(CameraCommand {
        camera_id: camera_id(args)?,
        preset: None,
    })
}

/// `{camera_id, preset}`: `ptz.preset.recall` and `ptz.preset.save`.
pub(crate) fn preset(args: &Value) -> Result<CameraCommand, String> {
    let args = object(args, &["camera_id", "preset"])?;
    let preset = args
        .get("preset")
        .ok_or("preset is required")?
        .as_u64()
        .and_then(|preset| u8::try_from(preset).ok())
        .ok_or("preset must be a whole number from 0 to 255")?;
    Ok(CameraCommand {
        camera_id: camera_id(args)?,
        preset: Some(preset),
    })
}

/// The arguments as an object with only `allowed` members.
fn object<'a>(args: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let args = args.as_object().ok_or("the arguments must be an object")?;
    if let Some(unknown) = args.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown argument {unknown}"));
    }
    Ok(args)
}

/// `camera_id`: 1 to 32 lowercase letters, digits and hyphens, not starting with a hyphen.
fn camera_id(args: &Map<String, Value>) -> Result<String, String> {
    let id = args
        .get("camera_id")
        .ok_or("camera_id is required")?
        .as_str()
        .ok_or("camera_id must be a string")?;
    if valid_camera_id(id) {
        Ok(id.to_owned())
    } else {
        Err("camera_id must be 1 to 32 lowercase letters, digits and hyphens".into())
    }
}

/// Whether `id` is a `CameraId`.
pub(crate) fn valid_camera_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && !id.starts_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `name`: 1 to 64 characters, no control characters, and no spaces at either end.
fn camera_name(name: &Value) -> Result<String, String> {
    let name = name.as_str().ok_or("name must be a string")?;
    let control = |c: char| c < ' ' || c == '\u{7f}';
    let fits = (1..=64).contains(&name.chars().count())
        && !name.chars().any(control)
        && !name.starts_with(char::is_whitespace)
        && !name.ends_with(char::is_whitespace);
    if fits {
        Ok(name.to_owned())
    } else {
        Err(
            "name must be 1 to 64 characters, with no control characters or spaces at either end"
                .into(),
        )
    }
}
