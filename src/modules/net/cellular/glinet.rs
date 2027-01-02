//! The GL.iNet Mudi 7 (GL-E5800) adapter: `ubus` over SSH (LLD 3, section 9).
//!
//! The Mudi runs OpenWrt (GL.iNet firmware 4.10). Its cellular state lives behind `ubus` objects
//! that the `/rpc` HTTP API doesn't expose, so Helios reads them over SSH and parses the JSON:
//!
//! - `ubus call cellular.network cell_info '{"bus":"cpu"}'` — the active SIM's `network_type`,
//!   `cell_id` and a per-carrier `signal[]` array (`ca: 0` is the primary), verified live on
//!   firmware 4.10. `band` is a number the adapter labels `nNN`/`BNN` by the carrier's technology.
//! - `ubus call cellular.network info '{"bus":"cpu"}'` — the operator (`carrier`) per SIM; the
//!   active SIM is the `slot` that `cell_info` reports.
//!
//! The SSH login is the device's root account, whose password is the GL.iNet admin password, so
//! this reuses [`Credential`] (username defaults to `root`) and the sealed-credential path; no SSH
//! key is provisioned. The server's host key is accepted without pinning, matching the cleartext
//! trust model of the LAN HTTP adapters; pinning is a future hardening.
//!
//! This is a read-only client written from public documentation and a live capture, not copied
//! from any licensed implementation. `roaming` and PLMN need the AT passthrough and are left
//! unset here; the `network_type` enum is only known for 5G NR (`5`), so other technologies read
//! as unset pending a live capture (LLD 3, section 9, open questions).

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::{ChannelMsg, Disconnect, client};
use serde_json::{Map, Value};
use tokio::time::timeout;

use super::{CellularReport, Credential, NOT_AVAILABLE, Signal, http};
use crate::https::Limits;

/// The default SSH user when the credential names none (GL.iNet's root login).
const DEFAULT_USER: &str = "root";
/// The `network_type` enum value for 5G NR (the only value characterised live).
const NR_NETWORK_TYPE: i64 = 5;

/// The radio read: the active SIM's cell and per-carrier signal.
const CELL_INFO: &str = "ubus call cellular.network cell_info '{\"bus\":\"cpu\"}'";
/// The operator read: the carrier per SIM.
const INFO: &str = "ubus call cellular.network info '{\"bus\":\"cpu\"}'";

/// The default time and size limits: generous for a LAN device, but bounded so a missing or hung
/// hotspot can't stall the reporting loop.
const DEFAULT_LIMITS: Limits = Limits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(15),
    max_body: 256 * 1024,
};

/// A client for one Mudi 7.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    host: String,
    port: u16,
    source: Option<IpAddr>,
    credential: Option<Credential>,
    limits: Limits,
}

impl Client {
    /// A client for the router at `host:port`, with the connection bound to `source` (the
    /// uplink's address) when given, logging in over SSH with `credential`.
    pub(crate) fn new(
        host: &str,
        port: u16,
        source: Option<IpAddr>,
        credential: Option<Credential>,
    ) -> Self {
        Self::with_limits(host, port, source, credential, DEFAULT_LIMITS)
    }

    fn with_limits(
        host: &str,
        port: u16,
        source: Option<IpAddr>,
        credential: Option<Credential>,
        limits: Limits,
    ) -> Self {
        Self {
            host: host.to_owned(),
            port,
            source,
            credential,
            limits,
        }
    }

    /// Reads the Mudi's cellular details over SSH.
    ///
    /// # Errors
    ///
    /// [`GlinetError`] if no credential is configured, the device can't be reached, the password is
    /// rejected, a command fails, or a response isn't valid JSON.
    pub(crate) async fn fetch(&self) -> Result<CellularReport, GlinetError> {
        let credential = self.credential.as_ref().ok_or(GlinetError::NoCredential)?;
        timeout(self.limits.total_timeout, self.run(credential))
            .await
            .map_err(|_| GlinetError::Timeout(self.limits.total_timeout))?
    }

    async fn run(&self, credential: &Credential) -> Result<CellularReport, GlinetError> {
        let stream = timeout(
            self.limits.connect_timeout,
            http::connect(&self.host, self.port, self.source),
        )
        .await
        .map_err(|_| GlinetError::Timeout(self.limits.connect_timeout))?
        .map_err(|error| GlinetError::Connect(format!("{}:{}", self.host, self.port), error))?;

        let mut config = client::Config::default();
        config.inactivity_timeout = Some(self.limits.total_timeout);
        let mut handle = client::connect_stream(Arc::new(config), stream, Handler).await?;

        let user = credential.username().unwrap_or(DEFAULT_USER);
        // The password lives in the SSH transaction only; it is never logged or passed as an
        // argument.
        if !handle
            .authenticate_password(user, credential.secret())
            .await?
            .success()
        {
            return Err(GlinetError::AuthFailed);
        }

        let cell_info = self.exec(&mut handle, CELL_INFO).await?;
        let info = self.exec(&mut handle, INFO).await?;
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        let cell_info: Value =
            serde_json::from_slice(&cell_info).map_err(|_| GlinetError::Malformed)?;
        let info: Value = serde_json::from_slice(&info).map_err(|_| GlinetError::Malformed)?;
        Ok(parse(&cell_info, &info))
    }

    /// Runs one command over a fresh channel and returns its standard output, within the body
    /// limit.
    async fn exec(
        &self,
        handle: &mut client::Handle<Handler>,
        command: &'static str,
    ) -> Result<Vec<u8>, GlinetError> {
        let mut channel = handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        let mut output = Vec::new();
        let mut code = None;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { ref data } => {
                    if output.len() + data.len() <= self.limits.max_body {
                        output.extend_from_slice(&data[..]);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
        }
        match code {
            Some(0) | None => Ok(output),
            Some(status) => Err(GlinetError::Command(command, status)),
        }
    }
}

/// The SSH client handler. The Mudi is a LAN device reached like the cleartext HTTP adapters, so
/// its host key is accepted without pinning.
struct Handler;

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Why a read failed. No message includes the password.
#[derive(Debug, thiserror::Error)]
pub(crate) enum GlinetError {
    /// No credential was configured, but SSH needs one.
    #[error("the Mudi needs an SSH credential")]
    NoCredential,
    /// The TCP connection failed.
    #[error("could not connect to {0}: {1}")]
    Connect(String, io::Error),
    /// The SSH transport failed.
    #[error("SSH error: {0}")]
    Ssh(#[from] russh::Error),
    /// The SSH password was rejected.
    #[error("the SSH password was not accepted")]
    AuthFailed,
    /// A `ubus` command exited non-zero.
    #[error("`{0}` exited with status {1}")]
    Command(&'static str, u32),
    /// A response wasn't valid JSON.
    #[error("the Mudi's response was not valid JSON")]
    Malformed,
    /// A time limit passed.
    #[error("no response within {} ms", .0.as_millis())]
    Timeout(Duration),
}

/// Builds a report from a `cell_info` and an `info` document.
fn parse(cell_info: &Value, info: &Value) -> CellularReport {
    let slot = cell_info.get("slot").and_then(loose_i64);
    let network_type = cell_info.get("network_type").and_then(loose_i64);
    let carriers = cell_info.get("signal").and_then(Value::as_array);
    let primary = carriers.and_then(|carriers| {
        carriers
            .iter()
            .find(|carrier| carrier.get("ca").and_then(Value::as_i64) == Some(0))
            .or_else(|| carriers.first())
    });
    let signal = primary.map(signal_of).unwrap_or_default();
    // A 5G connection's primary signal is the NR signal; otherwise treat it as the LTE/primary.
    let (lte, nr5g) = if network_type == Some(NR_NETWORK_TYPE) {
        (Signal::default(), signal)
    } else {
        (signal, Signal::default())
    };
    let bands = carriers
        .map(|carriers| carriers.iter().filter_map(band_of).collect())
        .unwrap_or_default();

    CellularReport {
        operator: carrier_for_slot(info, slot),
        technology: technology_label(network_type),
        roaming: None,
        lte,
        nr5g,
        cell_id: cell_info
            .get("cell_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(ToOwned::to_owned),
        plmn: None,
        bands,
    }
}

/// The signal of one carrier entry, dropping the "not available" sentinel.
fn signal_of(carrier: &Value) -> Signal {
    Signal {
        rsrp_dbm: metric(carrier, "rsrp"),
        rsrq_db: metric(carrier, "rsrq"),
        sinr_db: metric(carrier, "sinr"),
        rssi_dbm: metric(carrier, "rssi"),
    }
}

/// One numeric metric of a carrier, with [`NOT_AVAILABLE`](super::NOT_AVAILABLE) mapped to absent.
fn metric(carrier: &Value, key: &str) -> Option<i64> {
    let value = carrier.get(key)?.as_i64()?;
    (value != NOT_AVAILABLE).then_some(value)
}

/// An integer from a JSON value that may be a number or a decimal string. GL.iNet's firmware
/// reports some fields (notably the SIM `slot`) as strings, so a strict numeric read would miss
/// them and a dual-SIM operator match would fall through to the first carrier.
fn loose_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

/// A carrier's band label: `nNN` when the carrier is NR, else `BNN`.
fn band_of(carrier: &Value) -> Option<String> {
    let band = carrier.get("band").and_then(loose_i64)?;
    let prefix = if carrier.get("network_type").and_then(loose_i64) == Some(NR_NETWORK_TYPE) {
        'n'
    } else {
        'B'
    };
    Some(format!("{prefix}{band}"))
}

/// Maps the `network_type` enum to a short technology label, or `None` when it isn't characterised.
fn technology_label(network_type: Option<i64>) -> Option<String> {
    match network_type {
        Some(NR_NETWORK_TYPE) => Some("5G".to_owned()),
        _ => None,
    }
}

/// The carrier name for the active `slot` from an `info` document: the entry whose `slot` matches,
/// else the first carrier found. Walks the document so it survives either an array or a
/// slot-keyed shape.
fn carrier_for_slot(info: &Value, slot: Option<i64>) -> Option<String> {
    let mut matched = None;
    let mut fallback = None;
    walk_objects(info, &mut |object| {
        let Some(carrier) = object
            .get("carrier")
            .and_then(Value::as_str)
            .filter(|carrier| !carrier.is_empty())
        else {
            return;
        };
        if slot.is_some() && object.get("slot").and_then(loose_i64) == slot {
            matched = Some(carrier.to_owned());
        } else if fallback.is_none() {
            fallback = Some(carrier.to_owned());
        }
    });
    matched.or(fallback)
}

/// Calls `visit` on every JSON object in `value`, depth first.
fn walk_objects(value: &Value, visit: &mut impl FnMut(&Map<String, Value>)) {
    match value {
        Value::Object(object) => {
            visit(object);
            for child in object.values() {
                walk_objects(child, visit);
            }
        }
        Value::Array(array) => {
            for child in array {
                walk_objects(child, visit);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::{self, Auth, Msg, Session};
    use russh::{Channel, ChannelId};
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    const PASSWORD: &str = "admin-pw";

    // The fixtures mirror live captures from a Mudi 7 on firmware 4.10 (GL.iNet), sanitised: the
    // `slot` is a number in `cell_info` but the string "2" in `info`, `bandwidth` is a float, and
    // the unused metrics read the -32768 sentinel.
    fn cell_info() -> Value {
        json!({
            "bus": "cpu", "slot": 2, "network_type": 5,
            "tac": "585400", "cell_id": "1110F4139",
            "signal": [
                {"ca": 0, "network_type": 5, "band": 41, "bandwidth": 50.0, "pci": 497,
                 "earfcn": 530190, "rsrp": -104, "rsrq": -13, "rssi": -32768, "sinr": 14,
                 "rscp": -32768, "ecio": -32768, "snr": -32768, "strength": 4},
                {"ca": 1, "network_type": 5, "band": 25, "bandwidth": 20.0, "rsrp": -119,
                 "rsrq": -20, "rssi": -32768, "sinr": -32768, "strength": 2},
                {"ca": 2, "network_type": 5, "band": 41, "bandwidth": 50.0, "rsrp": -104,
                 "rsrq": -15, "rssi": -32768, "sinr": -32768, "strength": 3}
            ],
            "ret": 0, "resp": "Success"
        })
    }

    fn info() -> Value {
        json!({
            "networks": [
                {"slot": "2", "bus": "cpu", "network_mode": "AUTO", "apn": "fast.example.com",
                 "carrier": "T-Mobile", "dl_bandwidth": "50MHz", "network_interface": "modem_cpu"}
            ],
            "ret": 0, "resp": "Success"
        })
    }

    #[test]
    fn parses_the_active_sim_signal_operator_and_bands() {
        let report = parse(&cell_info(), &info());
        // The operator matches on slot even though `info` reports it as the string "2".
        assert_eq!(report.operator.as_deref(), Some("T-Mobile"));
        assert_eq!(report.technology.as_deref(), Some("5G"));
        // A 5G connection: the primary carrier is the NR signal.
        assert_eq!(report.nr5g.rsrp_dbm, Some(-104));
        assert_eq!(report.nr5g.rsrq_db, Some(-13));
        assert_eq!(report.nr5g.sinr_db, Some(14));
        assert_eq!(report.nr5g.rssi_dbm, None, "the sentinel is absent");
        assert!(report.lte.is_empty());
        assert_eq!(report.cell_id.as_deref(), Some("1110F4139"));
        assert_eq!(report.bands, vec!["n41", "n25", "n41"]);
        assert_eq!(report.roaming, None);
    }

    #[test]
    fn a_string_slot_matches_the_active_numeric_sim() {
        // A dual-SIM `info`: the match must pick the carrier of the active slot, not the first.
        let info = json!({"networks": [
            {"slot": "1", "carrier": "Other Net"},
            {"slot": "2", "carrier": "T-Mobile"}
        ]});
        assert_eq!(
            carrier_for_slot(&info, Some(2)).as_deref(),
            Some("T-Mobile")
        );
    }

    #[test]
    fn a_non_5g_signal_is_the_lte_block_with_lte_bands() {
        let cell = json!({
            "slot": 1, "network_type": 3, "cell_id": "9",
            "signal": [{"ca": 0, "network_type": 3, "band": 2, "rsrp": -90, "rsrq": -8}]
        });
        let report = parse(&cell, &json!({}));
        assert_eq!(report.technology, None, "only 5G is characterised");
        assert_eq!(report.lte.rsrp_dbm, Some(-90));
        assert!(report.nr5g.is_empty());
        assert_eq!(report.bands, vec!["B2"]);
        assert_eq!(report.operator, None);
    }

    #[test]
    fn carrier_falls_back_when_no_slot_matches() {
        // A slot-keyed shape whose inner objects carry no `slot`: the first carrier is used.
        let info = json!({"1": {"carrier": "First"}, "2": {"carrier": "Second"}});
        assert_eq!(carrier_for_slot(&info, Some(2)).as_deref(), Some("First"));
        assert_eq!(carrier_for_slot(&json!({}), Some(1)), None);
    }

    #[test]
    fn technology_label_only_knows_5g() {
        assert_eq!(technology_label(Some(5)).as_deref(), Some("5G"));
        assert_eq!(technology_label(Some(3)), None);
        assert_eq!(technology_label(None), None);
    }

    // ---- The SSH transport, against an in-process russh server. ----

    struct TestServer {
        accept: bool,
        exit: u32,
        cell_info: String,
        info: String,
    }

    impl server::Handler for TestServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            if self.accept && password == PASSWORD {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let command = String::from_utf8_lossy(data);
            let body = if command.contains("cell_info") {
                &self.cell_info
            } else {
                &self.info
            };
            session.channel_success(channel)?;
            session.data(channel, body.clone().into_bytes())?;
            session.exit_status_request(channel, self.exit)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    fn server_config() -> server::Config {
        let keypair = Ed25519Keypair::from_seed(&[7u8; 32]);
        let mut config = server::Config::default();
        config.keys.push(PrivateKey::from(keypair));
        config
    }

    /// Starts a fake Mudi that answers with the given `cell` and `info` bodies. Returns the port
    /// it listens on.
    async fn fake_mudi(accept: bool, exit: u32, cell: String, info: String) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let config = Arc::new(server_config());
            while let Ok((stream, _)) = listener.accept().await {
                let server = TestServer {
                    accept,
                    exit,
                    cell_info: cell.clone(),
                    info: info.clone(),
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    // Bind the session so it stays alive for the client's brief exchange.
                    if let Ok(_session) = server::run_stream(config, stream, server).await {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
            }
        });
        port
    }

    fn client(port: u16, credential: Option<Credential>) -> Client {
        Client::with_limits(
            "127.0.0.1",
            port,
            None,
            credential,
            Limits {
                connect_timeout: Duration::from_secs(3),
                total_timeout: Duration::from_secs(10),
                max_body: 256 * 1024,
            },
        )
    }

    #[tokio::test]
    async fn reads_over_ssh() {
        let port = fake_mudi(true, 0, cell_info().to_string(), info().to_string()).await;
        let report = client(port, Some(Credential::password(PASSWORD.to_owned())))
            .fetch()
            .await
            .unwrap();
        assert_eq!(report.operator.as_deref(), Some("T-Mobile"));
        assert_eq!(report.technology.as_deref(), Some("5G"));
        assert_eq!(report.nr5g.rsrp_dbm, Some(-104));
    }

    #[tokio::test]
    async fn a_wrong_password_is_rejected() {
        let port = fake_mudi(false, 0, cell_info().to_string(), info().to_string()).await;
        assert!(matches!(
            client(port, Some(Credential::password("wrong".to_owned())))
                .fetch()
                .await,
            Err(GlinetError::AuthFailed)
        ));
    }

    #[tokio::test]
    async fn without_a_credential_it_will_not_connect() {
        let port = fake_mudi(true, 0, cell_info().to_string(), info().to_string()).await;
        assert!(matches!(
            client(port, None).fetch().await,
            Err(GlinetError::NoCredential)
        ));
    }

    #[tokio::test]
    async fn a_failing_command_is_an_error() {
        let port = fake_mudi(true, 1, cell_info().to_string(), info().to_string()).await;
        assert!(matches!(
            client(port, Some(Credential::password(PASSWORD.to_owned())))
                .fetch()
                .await,
            Err(GlinetError::Command(_, 1))
        ));
    }

    #[tokio::test]
    async fn malformed_json_is_an_error() {
        // The device answers with bytes that aren't JSON at all.
        let port = fake_mudi(true, 0, "}{ not json".to_owned(), "{}".to_owned()).await;
        assert!(matches!(
            client(port, Some(Credential::password(PASSWORD.to_owned())))
                .fetch()
                .await,
            Err(GlinetError::Malformed)
        ));
    }

    #[tokio::test]
    async fn an_unreachable_device_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(matches!(
            client(port, Some(Credential::password(PASSWORD.to_owned())))
                .fetch()
                .await,
            Err(GlinetError::Connect(..) | GlinetError::Ssh(_) | GlinetError::Timeout(_))
        ));
    }
}
