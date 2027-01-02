//! Cellular signal from a mobile hotspot used as an uplink (LLD 3, section 9).
//!
//! Some uplinks are mobile hotspots (Netgear Nighthawk, GL.iNet, Fujisoft, NEC). They appear to
//! the board as an ordinary Ethernet or Wi-Fi interface, so the kernel reports no modem and
//! [`snapshot`](super::snapshot) classifies them by their sysfs attributes like any other
//! adapter. To report the operator, the radio access technology and the signal for such an
//! uplink, Helios asks the hotspot over the LAN in the vendor's own way.
//!
//! Each vendor has an adapter that produces a [`CellularReport`]: [`netgear`] (Nighthawk M6 and
//! M1) and [`fujisoft`] (+F FS030W) over the plain-HTTP client in [`http`], and [`glinet`]
//! (GL.iNet Mudi 7) over SSH. The adapters are read-only clients, and their protocols were
//! written from public documentation and live captures, not copied from any GPL-licensed
//! implementation.
//!
//! [`Credential`] is the device-agnostic way to hold a hotspot's admin password (or other
//! management secret); an adapter takes one and never learns how it was stored.

pub(crate) mod credential;
pub(crate) mod fujisoft;
pub(crate) mod glinet;
pub(crate) mod http;
pub(crate) mod netgear;

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{Map, Value, json};

pub(crate) use credential::{Credential, CredentialSource};

/// The value a Netgear modem reports for a metric it can't measure (LLD 3, section 9); other
/// vendors reuse it as the "not available" sentinel.
pub(crate) const NOT_AVAILABLE: i64 = -32768;

/// The default TCP port of a hotspot's web interface (plain HTTP on the LAN).
const DEFAULT_PORT: u16 = 80;

/// A radio measurement, in dB or dBm. Every field is optional: a modem reports only what the
/// current radio access technology provides, and a sentinel reading becomes `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Signal {
    /// Reference Signal Received Power, dBm.
    pub(crate) rsrp_dbm: Option<i64>,
    /// Reference Signal Received Quality, dB.
    pub(crate) rsrq_db: Option<i64>,
    /// Signal-to-interference-plus-noise ratio, dB.
    pub(crate) sinr_db: Option<i64>,
    /// Received Signal Strength Indicator, dBm.
    pub(crate) rssi_dbm: Option<i64>,
}

impl Signal {
    /// Whether nothing was measured.
    fn is_empty(&self) -> bool {
        self.rsrp_dbm.is_none()
            && self.rsrq_db.is_none()
            && self.sinr_db.is_none()
            && self.rssi_dbm.is_none()
    }

    /// The measurement as a shadow object, or `None` when nothing was measured.
    fn to_value(self) -> Option<Value> {
        if self.is_empty() {
            return None;
        }
        Some(json!({
            "rsrp_dbm": self.rsrp_dbm,
            "rsrq_db": self.rsrq_db,
            "sinr_db": self.sinr_db,
            "rssi_dbm": self.rssi_dbm,
        }))
    }
}

/// What a hotspot reports about its cellular connection (LLD 3, section 9). Every field is
/// optional: adapters fill in what their device exposes, and the net shadow carries it under the
/// uplink's `cellular` key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CellularReport {
    /// The registered operator's display name.
    pub(crate) operator: Option<String>,
    /// The radio access technology, as the device names it (e.g. `5G`, `LTE`).
    pub(crate) technology: Option<String>,
    /// Whether the connection is roaming.
    pub(crate) roaming: Option<bool>,
    /// The LTE (or the connection's primary) signal.
    pub(crate) lte: Signal,
    /// The 5G NR signal, when the device connects over 5G.
    pub(crate) nr5g: Signal,
    /// The serving cell identity, as the device reports it.
    pub(crate) cell_id: Option<String>,
    /// The operator's PLMN as `MCC-MNC`.
    pub(crate) plmn: Option<String>,
    /// The band labels in use (e.g. `B2`, `n41`).
    pub(crate) bands: Vec<String>,
}

impl CellularReport {
    /// The report as the net shadow carries it: the fields that are set, with empty signal
    /// blocks and an empty band list left out.
    pub(crate) fn to_value(&self) -> Value {
        let mut value = json!({
            "operator": self.operator,
            "technology": self.technology,
            "roaming": self.roaming,
            "cell_id": self.cell_id,
            "plmn": self.plmn,
        });
        if let Some(lte) = self.lte.to_value() {
            value["lte"] = lte;
        }
        if let Some(nr5g) = self.nr5g.to_value() {
            value["nr5g"] = nr5g;
        }
        if !self.bands.is_empty() {
            value["bands"] = json!(self.bands);
        }
        value
    }
}

/// The hotspot vendors with an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Vendor {
    /// Netgear Nighthawk (M6, M1): the `model.json` web API ([`netgear`]).
    Netgear,
    /// Fujisoft +F FS030W: the `ajax_get.cgi` endpoints ([`fujisoft`]). Needs no credential.
    Fujisoft,
    /// GL.iNet Mudi 7 (GL-E5800): `ubus` over SSH ([`glinet`]). Needs the root SSH credential.
    Mudi,
}

/// `[[modules.net.cellular]]`: one hotspot an uplink reaches the internet through, and how to
/// read its cellular details (LLD 3, section 9).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hotspot {
    /// Which adapter reads it.
    pub(crate) vendor: Vendor,
    /// The uplink interface that reaches it, so the request leaves through that uplink (two
    /// hotspots can share a LAN address such as `192.168.1.1`).
    pub(crate) interface: String,
    /// The hotspot's management address on the LAN (its default gateway).
    pub(crate) host: String,
    /// The web interface's TCP port.
    #[serde(default = "default_port")]
    pub(crate) port: u16,
    /// The management credential, when the device needs one to read its details. Plaintext or
    /// sealed to the device (see [`CredentialSource`]).
    #[serde(default)]
    pub(crate) credential: Option<CredentialSource>,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Hotspot {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// A message naming the bad field if the interface name, host or port isn't usable.
    pub(crate) fn check(&self) -> Result<(), String> {
        if !valid_interface(&self.interface) {
            return Err(format!(
                "interface {:?} isn't an interface name (1 to 15 characters, no space, control \
                 character or {:?})",
                self.interface, '/'
            ));
        }
        if !valid_host(&self.host) {
            return Err(format!(
                "host {:?} isn't a host name or address (1 to 253 characters, no space, control \
                 character or {:?})",
                self.host, '/'
            ));
        }
        if self.port == 0 {
            return Err("port must not be 0".to_owned());
        }
        Ok(())
    }
}

/// An interface name that names a real interface: 1 to 15 characters, no `/`, space or control.
fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !name
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

/// A host the client can connect to: 1 to 253 characters, no `/`, space or control.
fn valid_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && !host
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

/// Reads each configured `hotspots`'s cellular details over the LAN, binding to the uplink
/// interface's address so the request leaves through that uplink. `identity` opens any credential
/// sealed to the device. Returns a map from interface name to the report (or an `{"error": ...}`
/// object when the read or the credential failed), for the interfaces that are present in
/// `interfaces`. A hotspot whose interface is absent is skipped.
pub(crate) async fn collect(
    hotspots: &[Hotspot],
    interfaces: &Map<String, Value>,
    identity: Option<&tokio::sync::watch::Receiver<crate::identity::manager::IdentityState>>,
) -> Map<String, Value> {
    let mut reports = Map::new();
    for hotspot in hotspots {
        let Some(interface) = interfaces.get(&hotspot.interface) else {
            continue;
        };
        let source = source_address(interface);
        let credential = match &hotspot.credential {
            None => None,
            Some(source) => {
                // The secret binds to its interface, so a sealed credential can't be replayed for
                // another uplink. helios-cloud seals with the same additional-authenticated data.
                let aad = format!("net.cellular.credential {}", hotspot.interface);
                match source.resolve(identity, aad.as_bytes()).await {
                    Ok(credential) => Some(credential),
                    Err(error) => {
                        reports.insert(
                            hotspot.interface.clone(),
                            json!({ "error": format!("credential: {error}") }),
                        );
                        continue;
                    }
                }
            }
        };
        let value = match hotspot.vendor {
            Vendor::Netgear => {
                let client = netgear::Client::new(&hotspot.host, hotspot.port, source, credential);
                match client.fetch().await {
                    Ok(report) => report.to_value(),
                    Err(error) => json!({ "error": error.to_string() }),
                }
            }
            Vendor::Fujisoft => {
                let client = fujisoft::Client::new(&hotspot.host, hotspot.port, source);
                match client.fetch().await {
                    Ok(report) => report.to_value(),
                    Err(error) => json!({ "error": error.to_string() }),
                }
            }
            Vendor::Mudi => {
                let client = glinet::Client::new(&hotspot.host, hotspot.port, source, credential);
                match client.fetch().await {
                    Ok(report) => report.to_value(),
                    Err(error) => json!({ "error": error.to_string() }),
                }
            }
        };
        reports.insert(hotspot.interface.clone(), value);
    }
    reports
}

/// An interface's first IPv4 address, to bind the connection to, so source routing sends the
/// request out of that uplink (LLD 3, sections 3.3 and 5). `None` when it has no IPv4 address.
fn source_address(interface: &Value) -> Option<IpAddr> {
    let first = interface.get("ipv4")?.as_array()?.first()?.as_str()?;
    let address = first.split('/').next().unwrap_or(first);
    address.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_signal_is_left_out_of_the_value() {
        assert!(Signal::default().to_value().is_none());
        let signal = Signal {
            rsrp_dbm: Some(-99),
            ..Signal::default()
        };
        assert_eq!(
            signal.to_value(),
            Some(json!({"rsrp_dbm": -99, "rsrq_db": null, "sinr_db": null, "rssi_dbm": null}))
        );
    }

    #[test]
    fn report_value_omits_empty_blocks_and_bands() {
        let report = CellularReport {
            operator: Some("Example Mobile".to_owned()),
            technology: Some("5G".to_owned()),
            roaming: Some(false),
            cell_id: Some("1110F4016".to_owned()),
            plmn: Some("310-260".to_owned()),
            nr5g: Signal {
                rsrp_dbm: Some(-99),
                rsrq_db: Some(-11),
                sinr_db: Some(11),
                rssi_dbm: None,
            },
            ..CellularReport::default()
        };
        let value = report.to_value();
        assert_eq!(value["operator"], json!("Example Mobile"));
        assert_eq!(value["technology"], json!("5G"));
        assert_eq!(value["roaming"], json!(false));
        assert_eq!(value["cell_id"], json!("1110F4016"));
        assert_eq!(value["plmn"], json!("310-260"));
        assert_eq!(value["nr5g"]["rsrp_dbm"], json!(-99));
        assert!(value.get("lte").is_none(), "empty LTE block left out");
        assert!(value.get("bands").is_none(), "empty band list left out");
    }

    #[test]
    fn report_value_includes_bands_when_present() {
        let report = CellularReport {
            bands: vec!["n25".to_owned(), "n41".to_owned()],
            ..CellularReport::default()
        };
        assert_eq!(report.to_value()["bands"], json!(["n25", "n41"]));
    }

    #[test]
    fn source_address_reads_the_first_ipv4() {
        let interface = json!({"ipv4": ["192.168.1.2/24", "192.168.1.3/24"]});
        assert_eq!(
            source_address(&interface),
            Some("192.168.1.2".parse().unwrap())
        );
        assert_eq!(source_address(&json!({"ipv4": []})), None);
        assert_eq!(source_address(&json!({})), None);
    }

    #[test]
    fn checks_hotspot_fields() {
        let ok = Hotspot {
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: "192.168.1.1".to_owned(),
            port: 80,
            credential: None,
        };
        assert!(ok.check().is_ok());

        let bad_interface = Hotspot {
            interface: "this-name-is-too-long".to_owned(),
            ..ok.clone()
        };
        assert!(bad_interface.check().is_err());

        let bad_host = Hotspot {
            host: "has space".to_owned(),
            ..ok.clone()
        };
        assert!(bad_host.check().is_err());

        let bad_port = Hotspot { port: 0, ..ok };
        assert!(bad_port.check().is_err());
    }

    #[test]
    fn hotspot_parses_from_config_with_defaults() {
        let hotspot: Hotspot =
            toml::from_str("vendor = \"netgear\"\ninterface = \"eth1\"\nhost = \"192.168.1.1\"\n")
                .unwrap();
        assert_eq!(hotspot.vendor, Vendor::Netgear);
        assert_eq!(hotspot.port, DEFAULT_PORT);
        assert!(hotspot.credential.is_none());
    }

    #[tokio::test]
    async fn collect_skips_absent_interfaces() {
        let hotspots = [Hotspot {
            vendor: Vendor::Netgear,
            interface: "eth9".to_owned(),
            host: "192.0.2.1".to_owned(),
            port: 80,
            credential: None,
        }];
        let reports = collect(&hotspots, &Map::new(), None).await;
        assert!(reports.is_empty(), "no interface, nothing polled");
    }

    #[tokio::test]
    async fn collect_reads_a_present_hotspot_bound_to_its_address() {
        use std::convert::Infallible;

        use http_body_util::Full;
        use hyper::body::{Bytes, Incoming};
        use hyper::service::service_fn;
        use hyper::{Request, Response};
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        // A minimal fake router that always serves a model with the modem sections filled in.
        let model = json!({
            "wwan": {"registerNetworkDisplay": "Example Mobile", "currentNWserviceType": "5G"},
            "wwanadv": {}
        })
        .to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let model = model.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |_request: Request<Incoming>| {
                        let model = model.clone();
                        async move { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(model)))) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let hotspots = [Hotspot {
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            credential: None,
        }];
        // The interface's address is bound as the source (Linux routes all of 127/8 to loopback).
        let interfaces = json!({"eth1": {"ipv4": ["127.0.0.1/8"]}})
            .as_object()
            .unwrap()
            .clone();
        let reports = collect(&hotspots, &interfaces, None).await;
        assert_eq!(reports["eth1"]["operator"], json!("Example Mobile"));
        assert_eq!(reports["eth1"]["technology"], json!("5G"));
    }

    #[tokio::test]
    async fn collect_reports_a_credential_that_cannot_be_opened() {
        let hotspots = [Hotspot {
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 80,
            credential: Some(
                toml::from_str::<CredentialSource>("sealed = { enc = \"AA\", ct = \"BB\" }\n")
                    .unwrap(),
            ),
        }];
        let interfaces = json!({"eth1": {"ipv4": ["127.0.0.1/8"]}})
            .as_object()
            .unwrap()
            .clone();
        // With no identity the sealed credential can't be opened: reported as an error, and the
        // hotspot is not polled.
        let reports = collect(&hotspots, &interfaces, None).await;
        assert!(
            reports["eth1"]["error"]
                .as_str()
                .is_some_and(|error| error.contains("credential")),
            "{reports:?}"
        );
    }

    #[tokio::test]
    async fn collect_reads_a_fujisoft_hotspot() {
        use std::convert::Infallible;

        use http_body_util::Full;
        use hyper::body::{Bytes, Incoming};
        use hyper::service::service_fn;
        use hyper::{Request, Response};
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        // A fake FS030W: the status line on one endpoint, the diagnostics line on the other.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| async move {
                        let body = if request.uri().query().unwrap_or("").contains("wan_diagnose") {
                            "-60,-32768,13,-95,-10,"
                        } else {
                            "sim_ready,3,10,Example Mobile,home,4,lte,connected,"
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            body.as_bytes(),
                        ))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let hotspots = [Hotspot {
            vendor: Vendor::Fujisoft,
            interface: "eth1".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            // A plaintext credential the FS030W does not need; it resolves but is unused.
            credential: Some(CredentialSource::Plain(
                toml::from_str("secret = \"unused\"\n").unwrap(),
            )),
        }];
        let interfaces = json!({"eth1": {"ipv4": ["127.0.0.1/8"]}})
            .as_object()
            .unwrap()
            .clone();
        let reports = collect(&hotspots, &interfaces, None).await;
        assert_eq!(reports["eth1"]["operator"], json!("Example Mobile"));
        assert_eq!(reports["eth1"]["technology"], json!("LTE"));
        assert_eq!(reports["eth1"]["lte"]["rsrp_dbm"], json!(-95));
    }
}
