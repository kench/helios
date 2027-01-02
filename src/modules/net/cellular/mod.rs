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
pub(crate) mod store;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub(crate) use credential::{Credential, CredentialSource};
pub(crate) use store::Hotspot;

/// The value a Netgear modem reports for a metric it can't measure (LLD 3, section 9); other
/// vendors reuse it as the "not available" sentinel.
pub(crate) const NOT_AVAILABLE: i64 = -32768;

/// The default TCP port of a hotspot's web interface (plain HTTP on the LAN).
pub(crate) const DEFAULT_PORT: u16 = 80;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Vendor {
    /// Netgear Nighthawk (M6, M1): the `model.json` web API ([`netgear`]).
    Netgear,
    /// Fujisoft +F FS030W: the `ajax_get.cgi` endpoints ([`fujisoft`]). Needs no credential.
    Fujisoft,
    /// GL.iNet (Mudi 7 / GL-E5800): `ubus` over SSH ([`glinet`]). Needs the root SSH credential.
    Glinet,
}

/// Reads each stored hotspot's cellular details over the LAN, binding the request to its current
/// uplink interface's address so it leaves through that uplink (two hotspots can share a LAN
/// address such as `192.168.1.1`). The address polled is the hotspot's `host` override, or, when
/// it has none, the interface's current IPv4 default gateway (auto-detected afresh each cycle, so
/// it follows DHCP changes and moves). The credential is already the plaintext the device opened
/// at set time. Returns a map from the hotspot's **name** to its report (or an `{"error": ...}`
/// object when the read failed, including when the interface is absent or has no gateway to
/// auto-detect), so the reported entry never silently vanishes when an uplink is down. Each
/// report carries the `address` actually polled.
pub(crate) async fn collect(
    hotspots: &[Hotspot],
    interfaces: &Map<String, Value>,
) -> Map<String, Value> {
    let mut reports = Map::new();
    for hotspot in hotspots {
        let Some(interface) = interfaces.get(&hotspot.interface) else {
            reports.insert(
                hotspot.name.clone(),
                json!({ "error": format!("interface {} is not present", hotspot.interface) }),
            );
            continue;
        };
        // The address to poll: the override, or the interface's current IPv4 default gateway.
        let Some(host) = hotspot.host.clone().or_else(|| gateway_address(interface)) else {
            reports.insert(
                hotspot.name.clone(),
                json!({ "error": format!(
                    "no IPv4 gateway on {}; give a host to override", hotspot.interface
                ) }),
            );
            continue;
        };
        let source = source_address(interface);
        let port = hotspot.port;
        let credential = hotspot.credential.clone();
        let mut value = match hotspot.vendor {
            Vendor::Netgear => match netgear::Client::new(&host, port, source, credential)
                .fetch()
                .await
            {
                Ok(report) => report.to_value(),
                Err(error) => json!({ "error": error.to_string() }),
            },
            Vendor::Fujisoft => match fujisoft::Client::new(&host, port, source).fetch().await {
                Ok(report) => report.to_value(),
                Err(error) => json!({ "error": error.to_string() }),
            },
            Vendor::Glinet => match glinet::Client::new(&host, port, source, credential)
                .fetch()
                .await
            {
                Ok(report) => report.to_value(),
                Err(error) => json!({ "error": error.to_string() }),
            },
        };
        // Record the address actually polled, so the console can show it (especially when
        // auto-detected), beside the reading or the error.
        if let Value::Object(object) = &mut value {
            object.insert("address".to_owned(), json!(host));
        }
        reports.insert(hotspot.name.clone(), value);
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

/// An interface's IPv4 default-route gateway, which a mobile hotspot's management address almost
/// always is (LLD 3, section 9); used to auto-detect a hotspot's `host`. `None` when the interface
/// has no IPv4 default route (it's down, or routes elsewhere).
fn gateway_address(interface: &Value) -> Option<String> {
    interface
        .get("default_routes")?
        .as_array()?
        .iter()
        .find_map(|route| {
            (route.get("family").and_then(Value::as_str) == Some("ipv4"))
                .then(|| route.get("gateway").and_then(Value::as_str))
                .flatten()
        })
        .map(str::to_owned)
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

    #[tokio::test]
    async fn collect_reports_an_absent_interface_as_an_error() {
        let hotspots = [Hotspot {
            name: "home".to_owned(),
            vendor: Vendor::Netgear,
            interface: "eth9".to_owned(),
            host: Some("192.0.2.1".to_owned()),
            port: 80,
            credential: None,
        }];
        let reports = collect(&hotspots, &Map::new()).await;
        assert!(
            reports["home"]["error"]
                .as_str()
                .is_some_and(|error| error.contains("eth9")),
            "an absent interface is reported, not dropped: {reports:?}"
        );
    }

    #[test]
    fn gateway_address_reads_the_ipv4_default_gateway() {
        let interface = json!({"default_routes": [
            {"family": "ipv6", "gateway": "fe80::1"},
            {"family": "ipv4", "gateway": "192.168.8.1"}
        ]});
        assert_eq!(gateway_address(&interface).as_deref(), Some("192.168.8.1"));
        assert_eq!(gateway_address(&json!({"default_routes": []})), None);
        assert_eq!(
            gateway_address(&json!({"default_routes": [{"family": "ipv4"}]})),
            None,
            "a default route without a gateway (a directly-attached link) doesn't count"
        );
        assert_eq!(gateway_address(&json!({})), None);
    }

    #[tokio::test]
    async fn collect_without_a_host_or_a_gateway_is_an_error() {
        let hotspots = [Hotspot {
            name: "home".to_owned(),
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: None,
            port: 80,
            credential: None,
        }];
        // The interface is up but has no IPv4 default route, so there is nothing to auto-detect.
        let interfaces = json!({"eth1": {"ipv4": ["192.168.1.2/24"]}})
            .as_object()
            .unwrap()
            .clone();
        let reports = collect(&hotspots, &interfaces).await;
        assert!(
            reports["home"]["error"]
                .as_str()
                .is_some_and(|error| error.contains("gateway")),
            "{reports:?}"
        );
    }

    #[tokio::test]
    async fn collect_auto_detects_the_host_from_the_interface_gateway() {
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
            name: "home".to_owned(),
            vendor: Vendor::Netgear,
            interface: "eth1".to_owned(),
            host: None,
            port,
            credential: None,
        }];
        // No host is set: it is auto-detected from the interface's IPv4 default gateway. The
        // interface's address is bound as the source (Linux routes all of 127/8 to loopback).
        let interfaces = json!({"eth1": {
            "ipv4": ["127.0.0.1/8"],
            "default_routes": [{"family": "ipv4", "gateway": "127.0.0.1"}]
        }})
        .as_object()
        .unwrap()
        .clone();
        let reports = collect(&hotspots, &interfaces).await;
        assert_eq!(reports["home"]["operator"], json!("Example Mobile"));
        assert_eq!(reports["home"]["technology"], json!("5G"));
        assert_eq!(
            reports["home"]["address"], "127.0.0.1",
            "the polled address is reported back"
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
            name: "fs030w".to_owned(),
            vendor: Vendor::Fujisoft,
            interface: "eth1".to_owned(),
            host: Some("127.0.0.1".to_owned()),
            port,
            // A credential the FS030W does not need; it is simply unused.
            credential: Some(Credential::password("unused".to_owned())),
        }];
        let interfaces = json!({"eth1": {"ipv4": ["127.0.0.1/8"]}})
            .as_object()
            .unwrap()
            .clone();
        let reports = collect(&hotspots, &interfaces).await;
        assert_eq!(reports["fs030w"]["operator"], json!("Example Mobile"));
        assert_eq!(reports["fs030w"]["technology"], json!("LTE"));
        assert_eq!(reports["fs030w"]["lte"]["rsrp_dbm"], json!(-95));
    }
}
