//! The Fujisoft +F FS030W adapter: the GoAhead web server's `ajax_get.cgi` endpoints (LLD 3,
//! section 9).
//!
//! Two plain-HTTP `GET`s, each returning one comma-separated line (not JSON):
//!
//! - `ajax_get_wm_wcdma_data` — modem status, operator, roaming, a 0–5 signal level, the radio
//!   access technology and the connection state, in that field order (from a 2021 field capture
//!   and firmware V7.0.2).
//! - `ajax_get_wan_diagnose_data` — the radio metrics RSSI, EC/IO, SINR, RSRP, RSRQ in that order
//!   (from disassembling `ajax_get.cgi` in firmware V7.0.2). This engineering endpoint is not in
//!   the normal UI and may be gated behind a login on some firmware; when it can't be read, the
//!   operator, technology and roaming from the first endpoint are still reported.
//!
//! The reads need no authentication on the firmware characterised (the endpoints answer without a
//! session cookie), so this adapter sends no credential. A reading of
//! [`NOT_AVAILABLE`](super::NOT_AVAILABLE) becomes absent.
//!
//! This is a read-only client written from public documentation and a firmware teardown, not
//! copied from any licensed implementation. The FS030W is an LTE/3G device, so there is no 5G
//! signal, cell identity, PLMN or band in these endpoints.

use std::net::IpAddr;
use std::time::Duration;

use hyper::body::Bytes;
use hyper::{Request, StatusCode};

use super::http::{self, HttpError};
use super::{CellularReport, NOT_AVAILABLE, Signal};
use crate::https::Limits;

/// The status read: modem status, operator, roaming, level, technology, connection.
const WCDMA_PATH: &str = "/cgi-bin/ajax_get.cgi?which_ajax=ajax_get_wm_wcdma_data";
/// The radio-metrics read (an engineering endpoint).
const DIAGNOSE_PATH: &str = "/cgi-bin/ajax_get.cgi?which_ajax=ajax_get_wan_diagnose_data";

// Field positions in the `wm_wcdma_data` line (0-based). Only the stable leading fields are read;
// the later positions drift between firmware captures.
const WCDMA_OPERATOR: usize = 3;
const WCDMA_ROAMING: usize = 4;
const WCDMA_TECHNOLOGY: usize = 6;

// Field positions in the `wan_diagnose_data` line (0-based): RSSI, EC/IO, SINR, RSRP, RSRQ.
const DIAG_RSSI: usize = 0;
const DIAG_SINR: usize = 2;
const DIAG_RSRP: usize = 3;
const DIAG_RSRQ: usize = 4;

/// The default time and size limits: generous for a LAN device, but bounded so a missing or hung
/// hotspot can't stall the reporting loop.
const DEFAULT_LIMITS: Limits = Limits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(10),
    max_body: 64 * 1024,
};

/// A client for one FS030W.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    http: http::Client,
}

impl Client {
    /// A client for the router at `host:port`, with the connection bound to `source` (the
    /// uplink's address) when given.
    pub(crate) fn new(host: &str, port: u16, source: Option<IpAddr>) -> Self {
        Self::with_limits(host, port, source, DEFAULT_LIMITS)
    }

    fn with_limits(host: &str, port: u16, source: Option<IpAddr>, limits: Limits) -> Self {
        Self {
            http: http::Client::new(host, port, source, limits),
        }
    }

    /// Reads the FS030W's cellular details. The status endpoint is required; the radio-metrics
    /// endpoint is best-effort, so the operator, technology and roaming are still reported when it
    /// can't be read.
    ///
    /// # Errors
    ///
    /// [`FujisoftError`] if the status endpoint can't be reached, answers with an error status, or
    /// returns a line that can't be parsed.
    pub(crate) async fn fetch(&self) -> Result<CellularReport, FujisoftError> {
        let status = self.get(WCDMA_PATH).await?;
        let status = std::str::from_utf8(&status).map_err(|_| FujisoftError::Malformed)?;
        let fields = split_line(status);
        if fields.len() <= WCDMA_TECHNOLOGY {
            return Err(FujisoftError::Malformed);
        }
        let mut report = parse_status(&fields);

        match self.get(DIAGNOSE_PATH).await {
            Ok(body) => {
                if let Ok(text) = std::str::from_utf8(&body) {
                    report.lte = parse_diagnose(&split_line(text));
                }
            }
            Err(error) => {
                tracing::debug!(%error, "FS030W radio metrics not read; reporting operator only");
            }
        }
        Ok(report)
    }

    /// A `GET` for `path`, returning the body when the status is a success.
    async fn get(&self, path: &str) -> Result<Bytes, FujisoftError> {
        let request = self.http.request(Request::get(path), Bytes::new())?;
        let exchange = self.http.send(request).await?;
        if !exchange.status.is_success() {
            return Err(FujisoftError::Status(exchange.status));
        }
        Ok(exchange.body)
    }
}

/// Why a read failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FujisoftError {
    /// The HTTP exchange failed.
    #[error("could not read the FS030W: {0}")]
    Transport(#[from] HttpError),
    /// The router answered with an error status.
    #[error("the FS030W answered with status {0}")]
    Status(StatusCode),
    /// The response line couldn't be parsed.
    #[error("the FS030W's response could not be parsed")]
    Malformed,
}

/// Splits a comma-separated line into trimmed fields. A trailing comma leaves an empty last field.
fn split_line(line: &str) -> Vec<&str> {
    line.trim().split(',').map(str::trim).collect()
}

/// Reads the operator, technology and roaming from a `wm_wcdma_data` line.
fn parse_status(fields: &[&str]) -> CellularReport {
    CellularReport {
        operator: non_empty(fields.get(WCDMA_OPERATOR)),
        technology: fields
            .get(WCDMA_TECHNOLOGY)
            .and_then(|t| technology_label(t)),
        roaming: fields.get(WCDMA_ROAMING).and_then(|r| match *r {
            "home" => Some(false),
            "roaming" => Some(true),
            _ => None,
        }),
        ..CellularReport::default()
    }
}

/// Reads the signal metrics from a `wan_diagnose_data` line (RSSI, EC/IO, SINR, RSRP, RSRQ).
fn parse_diagnose(fields: &[&str]) -> Signal {
    Signal {
        rsrp_dbm: metric(fields.get(DIAG_RSRP)),
        rsrq_db: metric(fields.get(DIAG_RSRQ)),
        sinr_db: metric(fields.get(DIAG_SINR)),
        rssi_dbm: metric(fields.get(DIAG_RSSI)),
    }
}

/// A trimmed field as an owned string, or `None` when it is absent or empty.
fn non_empty(field: Option<&&str>) -> Option<String> {
    field
        .map(|text| text.trim())
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned)
}

/// A radio metric: the leading signed integer (ignoring any unit suffix such as `dBm`), with the
/// [`NOT_AVAILABLE`](super::NOT_AVAILABLE) sentinel and anything unparsable treated as absent.
fn metric(field: Option<&&str>) -> Option<i64> {
    let value = leading_int(field?)?;
    (value != NOT_AVAILABLE).then_some(value)
}

/// The leading signed integer of `text`, ignoring surrounding space and any trailing unit.
fn leading_int(text: &str) -> Option<i64> {
    let text = text.trim();
    let mut end = 0;
    for (index, character) in text.char_indices() {
        if character.is_ascii_digit() || (index == 0 && (character == '-' || character == '+')) {
            end = index + character.len_utf8();
        } else {
            break;
        }
    }
    text[..end].parse().ok()
}

/// Maps the device's technology token to a short label, or `None` when there is no service.
fn technology_label(token: &str) -> Option<String> {
    let label = match token {
        "lte" => "LTE",
        "wcdma" | "umts" | "hsdpa" | "hsupa" => "3G",
        "gsm" | "gprs" | "edge" => "2G",
        "cdma" => "CDMA",
        "evdo_o" | "evdo_a" | "evdo_b" => "EV-DO",
        "no_service" | "" => return None,
        other => return Some(other.to_uppercase()),
    };
    Some(label.to_owned())
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use super::*;

    // A representative status line (operator "Example Mobile", home, level 4, LTE, connected) and
    // a matching diagnostics line (RSSI, EC/IO sentinel, SINR, RSRP, RSRQ).
    const WCDMA_LINE: &str =
        "sim_ready,3,10,Example Mobile,home,4,lte,connected,1.0 KB,2.0 KB,0,192.0.2.1,";
    const DIAGNOSE_LINE: &str = "-60,-32768,13,-95,-10,";

    #[test]
    fn parses_operator_technology_and_roaming() {
        let report = parse_status(&split_line(WCDMA_LINE));
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
        assert_eq!(report.technology.as_deref(), Some("LTE"));
        assert_eq!(report.roaming, Some(false));

        let roaming = parse_status(&split_line(
            "sim_ready,3,10,Other,roaming,2,wcdma,connected,",
        ));
        assert_eq!(roaming.roaming, Some(true));
        assert_eq!(roaming.technology.as_deref(), Some("3G"));
    }

    #[test]
    fn technology_tokens_map_to_labels() {
        assert_eq!(technology_label("lte").as_deref(), Some("LTE"));
        assert_eq!(technology_label("hsdpa").as_deref(), Some("3G"));
        assert_eq!(technology_label("edge").as_deref(), Some("2G"));
        assert_eq!(technology_label("cdma").as_deref(), Some("CDMA"));
        assert_eq!(technology_label("evdo_a").as_deref(), Some("EV-DO"));
        assert_eq!(technology_label("nsa").as_deref(), Some("NSA"));
        assert_eq!(technology_label("no_service"), None);
        assert_eq!(technology_label(""), None);
    }

    #[test]
    fn parses_metrics_and_drops_the_sentinel() {
        let signal = parse_diagnose(&split_line(DIAGNOSE_LINE));
        assert_eq!(signal.rssi_dbm, Some(-60));
        assert_eq!(signal.sinr_db, Some(13));
        assert_eq!(signal.rsrp_dbm, Some(-95));
        assert_eq!(signal.rsrq_db, Some(-10));

        // A unit suffix, a sentinel and an empty field.
        let signal = parse_diagnose(&split_line("-61dBm,,7,-32768, ,"));
        assert_eq!(signal.rssi_dbm, Some(-61));
        assert_eq!(signal.sinr_db, Some(7));
        assert_eq!(signal.rsrp_dbm, None, "sentinel is absent");
        assert_eq!(signal.rsrq_db, None, "empty is absent");
    }

    #[test]
    fn non_empty_skips_blanks() {
        let fields = split_line("a,,c");
        assert_eq!(non_empty(fields.first()).as_deref(), Some("a"));
        assert_eq!(non_empty(fields.get(1)), None);
        assert_eq!(non_empty(fields.get(9)), None);
    }

    /// The modes a fake FS030W can answer in.
    enum Mode {
        /// Both endpoints answer.
        Ok,
        /// The status endpoint answers, the diagnostics endpoint is gated (404).
        NoDiagnostics,
        /// The status endpoint errors.
        StatusError,
        /// The status endpoint answers a line with too few fields.
        ShortLine,
    }

    async fn fake_router(mode: Mode) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = std::sync::Arc::new(mode);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mode = std::sync::Arc::clone(&mode);
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let mode = std::sync::Arc::clone(&mode);
                        async move { handle(&mode, request.uri().query().unwrap_or("")) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        port
    }

    fn handle(mode: &Mode, query: &str) -> Result<Response<Full<Bytes>>, Infallible> {
        let is_diagnose = query.contains("wan_diagnose_data");
        let body = match (mode, is_diagnose) {
            (Mode::StatusError, false) => {
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            }
            (Mode::NoDiagnostics, true) => {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            }
            (Mode::ShortLine, false) => "sim_ready,3,",
            (_, true) => DIAGNOSE_LINE,
            (_, false) => WCDMA_LINE,
        };
        Ok(Response::new(Full::new(Bytes::from(body))))
    }

    fn client(port: u16) -> Client {
        Client::with_limits(
            "127.0.0.1",
            port,
            None,
            Limits {
                connect_timeout: Duration::from_secs(2),
                total_timeout: Duration::from_secs(5),
                max_body: 64 * 1024,
            },
        )
    }

    #[tokio::test]
    async fn reads_both_endpoints() {
        let port = fake_router(Mode::Ok).await;
        let report = client(port).fetch().await.unwrap();
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
        assert_eq!(report.technology.as_deref(), Some("LTE"));
        assert_eq!(report.roaming, Some(false));
        assert_eq!(report.lte.rsrp_dbm, Some(-95));
        assert_eq!(report.lte.sinr_db, Some(13));
    }

    #[tokio::test]
    async fn reports_the_operator_when_diagnostics_are_gated() {
        let port = fake_router(Mode::NoDiagnostics).await;
        let report = client(port).fetch().await.unwrap();
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
        assert!(
            report.lte.is_empty(),
            "no radio metrics without the diagnostics endpoint"
        );
    }

    #[tokio::test]
    async fn an_error_status_is_reported() {
        let port = fake_router(Mode::StatusError).await;
        assert!(matches!(
            client(port).fetch().await,
            Err(FujisoftError::Status(_))
        ));
    }

    #[tokio::test]
    async fn a_short_line_is_malformed() {
        let port = fake_router(Mode::ShortLine).await;
        assert!(matches!(
            client(port).fetch().await,
            Err(FujisoftError::Malformed)
        ));
    }

    #[tokio::test]
    async fn an_unreachable_router_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(matches!(
            client(port).fetch().await,
            Err(FujisoftError::Transport(_))
        ));
    }
}
