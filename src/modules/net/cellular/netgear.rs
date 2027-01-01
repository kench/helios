//! The Netgear Nighthawk adapter (M6 / MR6150 and M1 / MR1100): the `model.json` web API (LLD 3,
//! section 9).
//!
//! The router holds its whole state in one JSON document at `/model.json`, and a form post logs
//! in. The flow:
//!
//! 1. `GET /model.json?internalapi=1`, keeping the `sessionId` cookie it sets, and read
//!    `session.secToken`.
//! 2. `POST /Forms/config` with `token`, `session.password`, `ok_redirect` and `err_redirect`;
//!    a failed login redirects to `err_redirect` with `loginfailed`.
//! 3. `GET /model.json` again: the modem sections are now filled in.
//!
//! Signal is under `wwan.signalStrength` (`rsrp`, `rsrq`, `sinr`, `rssi`, and `nr5g*` for 5G),
//! the operator is `wwan.registerNetworkDisplay`, and the cell identity and PLMN are in
//! `wwanadv`. A reading of [`NOT_AVAILABLE`](super::NOT_AVAILABLE) means "not measured".
//!
//! This is a read-only client written from public documentation. `model.json` can also carry the
//! admin and Wi-Fi passwords, so the raw document is never logged.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, COOKIE, HOST, HeaderMap, LOCATION, SET_COOKIE, USER_AGENT};
use hyper::http::request::Builder;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use tokio::time::timeout;

use super::{CellularReport, Credential, NOT_AVAILABLE, Signal};
use crate::https::{Limits, USER_AGENT_VALUE};

/// The form's `Content-Type`.
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
/// Where a successful login is sent.
const OK_REDIRECT: &str = "/index.html";
/// Where a failed login is sent; its query marks the failure.
const ERR_REDIRECT: &str = "/index.html?loginfailed";

/// The default time and size limits: generous for a LAN device, but bounded so a missing or
/// hung hotspot can't stall the reporting loop.
const DEFAULT_LIMITS: Limits = Limits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(10),
    max_body: 512 * 1024,
};

/// A client for one Netgear router.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    host: String,
    port: u16,
    authority: String,
    source: Option<IpAddr>,
    credential: Option<Credential>,
    limits: Limits,
}

impl Client {
    /// A client for the router at `host:port`, with the connection bound to `source` (the
    /// uplink's address) when given, logging in with `credential` when the router needs it.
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
        let authority = if port == 80 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        Self {
            host: host.to_owned(),
            port,
            authority,
            source,
            credential,
            limits,
        }
    }

    /// Reads the router's cellular details: logs in if there's a credential, then parses
    /// `model.json`.
    ///
    /// # Errors
    ///
    /// [`NetgearError`] if the router can't be reached, answers with an error status, doesn't
    /// return valid `model.json`, or rejects the password.
    pub(crate) async fn fetch(&self) -> Result<CellularReport, NetgearError> {
        let initial = self
            .send(self.get("/model.json?internalapi=1", None)?)
            .await?;
        if !initial.status.is_success() {
            return Err(NetgearError::Status(initial.status));
        }
        let mut cookie = session_cookie(&initial.headers);
        let model: Value = serde_json::from_slice(&initial.body).map_err(|_| Malformed)?;

        let Some(credential) = &self.credential else {
            return Ok(parse(&model));
        };

        tracing::debug!(
            router = %self.authority,
            user = ?credential.username(),
            "logging in to the Netgear router to read cellular details"
        );
        let token = model
            .get("session")
            .and_then(|session| session.get("secToken"))
            .and_then(Value::as_str)
            .ok_or(Malformed)?;
        let form = form_encode(&[
            ("token", token),
            ("session.password", credential.secret()),
            ("ok_redirect", OK_REDIRECT),
            ("err_redirect", ERR_REDIRECT),
        ]);
        // The body holds the password for the request's lifetime; it is never logged.
        let login = self
            .send(self.post_form("/Forms/config", cookie.as_deref(), Bytes::from(form))?)
            .await?;
        if let Some(fresh) = session_cookie(&login.headers) {
            cookie = Some(fresh);
        }
        if login_failed(login.status, &login.headers) {
            return Err(NetgearError::AuthFailed);
        }

        let authed = self
            .send(self.get("/model.json", cookie.as_deref())?)
            .await?;
        if !authed.status.is_success() {
            return Err(NetgearError::Status(authed.status));
        }
        let model: Value = serde_json::from_slice(&authed.body).map_err(|_| Malformed)?;
        Ok(parse(&model))
    }

    /// A `GET` for `path`, with the session `cookie` when there is one.
    fn get(&self, path: &str, cookie: Option<&str>) -> Result<Request<Full<Bytes>>, NetgearError> {
        self.build(Request::get(path), cookie, None, Bytes::new())
    }

    /// A form `POST` of `body` to `path`, with the session `cookie` when there is one.
    fn post_form(
        &self,
        path: &str,
        cookie: Option<&str>,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, NetgearError> {
        self.build(Request::post(path), cookie, Some(FORM_CONTENT_TYPE), body)
    }

    fn build(
        &self,
        builder: Builder,
        cookie: Option<&str>,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, NetgearError> {
        let mut builder = builder
            .header(HOST, &self.authority)
            .header(USER_AGENT, USER_AGENT_VALUE);
        if let Some(content_type) = content_type {
            builder = builder.header(CONTENT_TYPE, content_type);
        }
        if let Some(cookie) = cookie {
            builder = builder.header(COOKIE, cookie);
        }
        Ok(builder.body(Full::new(body))?)
    }

    /// Sends `request` and reads the whole response, within the limits.
    async fn send(&self, request: Request<Full<Bytes>>) -> Result<Exchange, NetgearError> {
        timeout(self.limits.total_timeout, self.exchange(request))
            .await
            .map_err(|_| NetgearError::Timeout(self.limits.total_timeout))?
    }

    async fn exchange(&self, request: Request<Full<Bytes>>) -> Result<Exchange, NetgearError> {
        let tcp = timeout(self.limits.connect_timeout, self.connect())
            .await
            .map_err(|_| NetgearError::Timeout(self.limits.connect_timeout))?
            .map_err(|error| NetgearError::Connect(self.authority.clone(), error))?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        let connection = tokio::spawn(connection);
        let response = sender.send_request(request).await?;
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, self.limits.max_body)
            .collect()
            .await
            .map_err(|error| match error.downcast::<hyper::Error>() {
                Ok(error) => NetgearError::Http(*error),
                Err(_) => NetgearError::TooLarge(self.limits.max_body),
            })?
            .to_bytes();
        connection.abort();
        Ok(Exchange {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    /// Opens a TCP connection, bound to the source address when one is set (so the request
    /// leaves through that uplink).
    async fn connect(&self) -> io::Result<TcpStream> {
        let Some(source) = self.source else {
            return TcpStream::connect((self.host.as_str(), self.port)).await;
        };
        let address = lookup_host((self.host.as_str(), self.port))
            .await?
            .find(|address| address.is_ipv4() == source.is_ipv4())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the host has no address in the source address's family",
                )
            })?;
        let socket = if source.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(SocketAddr::new(source, 0))?;
        socket.connect(address).await
    }
}

/// A complete response.
struct Exchange {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

/// Why a read failed. No message includes the password or the raw `model.json`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NetgearError {
    /// The TCP connection failed.
    #[error("could not connect to {0}: {1}")]
    Connect(String, io::Error),
    /// The HTTP exchange failed.
    #[error("HTTP error: {0}")]
    Http(#[from] hyper::Error),
    /// The request couldn't be built (a bad path or header).
    #[error("invalid request: {0}")]
    Request(#[from] hyper::http::Error),
    /// The router answered with an error status.
    #[error("the router answered with status {0}")]
    Status(StatusCode),
    /// The response wasn't valid `model.json`.
    #[error("the router's response was not valid model.json")]
    Malformed,
    /// The admin password was rejected.
    #[error("the admin password was not accepted")]
    AuthFailed,
    /// The response body was larger than allowed.
    #[error("the response body is larger than {0} bytes")]
    TooLarge(usize),
    /// A time limit passed.
    #[error("no response within {} ms", .0.as_millis())]
    Timeout(Duration),
}

use NetgearError::Malformed;

/// The `name=value` of each `Set-Cookie`, joined for a `Cookie` header, or `None` when there were
/// none.
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookies: Vec<&str> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .collect();
    (!cookies.is_empty()).then(|| cookies.join("; "))
}

/// Whether a login response says the password was rejected: an auth error status, or a redirect
/// to the `loginfailed` page.
fn login_failed(status: StatusCode, headers: &HeaderMap) -> bool {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return true;
    }
    headers
        .get(LOCATION)
        .and_then(|location| location.to_str().ok())
        .is_some_and(|location| location.contains("loginfailed"))
}

/// `key=value` pairs percent-encoded and joined with `&`.
fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes `text` for a form field: the unreserved characters pass, the rest become
/// `%XX`.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex_digit(byte >> 4));
            out.push(hex_digit(byte & 0x0f));
        }
    }
    out
}

/// The uppercase hex digit for `nibble` (0–15).
fn hex_digit(nibble: u8) -> char {
    char::from(match nibble {
        0..=9 => b'0' + nibble,
        _ => b'A' + (nibble - 10),
    })
}

/// Parses a `model.json` document into a [`CellularReport`], dropping any
/// [`NOT_AVAILABLE`](super::NOT_AVAILABLE) reading.
pub(crate) fn parse(model: &Value) -> CellularReport {
    let wwan = model.get("wwan");
    let adv = model.get("wwanadv");
    let signal = wwan.and_then(|wwan| wwan.get("signalStrength"));
    CellularReport {
        operator: string_field(wwan, "registerNetworkDisplay"),
        technology: string_field(wwan, "currentNWserviceType")
            .or_else(|| string_field(wwan, "connectionText")),
        roaming: wwan
            .and_then(|wwan| wwan.get("roaming"))
            .and_then(Value::as_bool),
        lte: Signal {
            rsrp_dbm: metric(signal, "rsrp"),
            rsrq_db: metric(signal, "rsrq"),
            sinr_db: metric(signal, "sinr"),
            rssi_dbm: metric(signal, "rssi"),
        },
        nr5g: Signal {
            rsrp_dbm: metric(signal, "nr5gRsrp"),
            rsrq_db: metric(signal, "nr5gRsrq"),
            sinr_db: metric(signal, "nr5gSinr"),
            rssi_dbm: None,
        },
        cell_id: string_field(adv, "cellId"),
        plmn: match (string_field(adv, "MCC"), string_field(adv, "MNC")) {
            (Some(mcc), Some(mnc)) => Some(format!("{mcc}-{mnc}")),
            _ => None,
        },
        bands: bands(wwan),
    }
}

/// A metric under `object`, as a number or a numeric string, with the "not measured" sentinel
/// dropped.
fn metric(object: Option<&Value>, key: &str) -> Option<i64> {
    let value = object?.get(key)?;
    let number = value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))?;
    (number != NOT_AVAILABLE).then_some(number)
}

/// A non-empty, trimmed string field under `object`.
fn string_field(object: Option<&Value>, key: &str) -> Option<String> {
    let text = object?.get(key)?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// The band labels from `wwan.lteBandInfo` and `wwan.nr5gBandInfo`, each either a string or an
/// array of strings or `{band, ...}` objects.
fn bands(wwan: Option<&Value>) -> Vec<String> {
    let mut bands = Vec::new();
    for key in ["lteBandInfo", "nr5gBandInfo"] {
        match wwan.and_then(|wwan| wwan.get(key)) {
            Some(Value::String(text)) if !text.trim().is_empty() => {
                bands.push(text.trim().to_owned());
            }
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(text) = item.as_str() {
                        if !text.trim().is_empty() {
                            bands.push(text.trim().to_owned());
                        }
                    } else if let Some(band) = item.get("band") {
                        if let Some(text) = band.as_str() {
                            bands.push(text.to_owned());
                        } else if let Some(number) = band.as_i64() {
                            bands.push(number.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    bands
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    const SEC_TOKEN: &str = "tok123";
    const PASSWORD: &str = "s3cr&t pw";

    fn full_model() -> Value {
        json!({
            "session": {"secToken": SEC_TOKEN, "userRole": "Admin"},
            "wwan": {
                "registerNetworkDisplay": "Example Mobile",
                "currentNWserviceType": "5G",
                "roaming": false,
                "signalStrength": {
                    "rsrp": -95, "rsrq": -10, "sinr": 13, "rssi": -60,
                    "nr5gRsrp": -99, "nr5gRsrq": -11, "nr5gSinr": 11
                },
                "lteBandInfo": "B2",
                "nr5gBandInfo": "n41"
            },
            "wwanadv": {"cellId": "1110F4016", "MCC": "310", "MNC": "260"}
        })
    }

    fn logged_out_model() -> Value {
        json!({"session": {"secToken": SEC_TOKEN, "userRole": "Home"}, "wwan": {}})
    }

    #[test]
    fn parses_a_full_model() {
        let report = parse(&full_model());
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
        assert_eq!(report.technology.as_deref(), Some("5G"));
        assert_eq!(report.roaming, Some(false));
        assert_eq!(report.lte.rsrp_dbm, Some(-95));
        assert_eq!(report.lte.rssi_dbm, Some(-60));
        assert_eq!(report.nr5g.rsrp_dbm, Some(-99));
        assert_eq!(report.nr5g.sinr_db, Some(11));
        assert_eq!(report.cell_id.as_deref(), Some("1110F4016"));
        assert_eq!(report.plmn.as_deref(), Some("310-260"));
        assert_eq!(report.bands, vec!["B2".to_owned(), "n41".to_owned()]);
    }

    #[test]
    fn drops_the_not_available_sentinel_and_reads_numeric_strings() {
        let model = json!({
            "wwan": {"signalStrength": {"rsrp": "-101", "rsrq": -32768, "sinr": -32768}},
            "wwanadv": {}
        });
        let report = parse(&model);
        assert_eq!(report.lte.rsrp_dbm, Some(-101), "numeric string parsed");
        assert_eq!(report.lte.rsrq_db, None, "sentinel dropped");
        assert_eq!(report.lte.sinr_db, None, "sentinel dropped");
    }

    #[test]
    fn an_empty_model_yields_an_empty_report() {
        let report = parse(&json!({}));
        assert_eq!(report, CellularReport::default());
    }

    #[test]
    fn reads_bands_from_arrays() {
        let model = json!({
            "wwan": {
                "lteBandInfo": [{"band": "B2", "isPcc": true}, {"band": 66}],
                "nr5gBandInfo": ["n41"]
            }
        });
        assert_eq!(
            parse(&model).bands,
            vec!["B2".to_owned(), "66".to_owned(), "n41".to_owned()]
        );
    }

    #[test]
    fn form_encoding_escapes_reserved_characters() {
        assert_eq!(
            form_encode(&[("session.password", "s3cr&t pw")]),
            "session.password=s3cr%26t%20pw"
        );
    }

    #[test]
    fn reads_joined_set_cookies() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            "sessionId=abc; Path=/; HttpOnly".parse().unwrap(),
        );
        headers.append(SET_COOKIE, "token=xyz; Path=/".parse().unwrap());
        assert_eq!(
            session_cookie(&headers).as_deref(),
            Some("sessionId=abc; token=xyz")
        );
        assert_eq!(session_cookie(&HeaderMap::new()), None);
    }

    /// How the fake router answers.
    #[derive(Clone, Copy)]
    enum Mode {
        Ok,
        BadJson,
        ServerError,
    }

    /// A fake Netgear router: `model.json` is the logged-out document until `/Forms/config` gets
    /// the right password, then the full one. Returns the port it listens on.
    async fn fake_router(mode: Mode) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let authed = Arc::new(Mutex::new(false));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let authed = Arc::clone(&authed);
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let authed = Arc::clone(&authed);
                        async move { handle(request, authed, mode).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        port
    }

    async fn handle(
        request: Request<Incoming>,
        authed: Arc<Mutex<bool>>,
        mode: Mode,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_owned();
        if path == "/Forms/config" {
            let body = request
                .into_body()
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .unwrap_or_default();
            let form = String::from_utf8_lossy(&body);
            let good = form.contains(&format!("token={SEC_TOKEN}"))
                && form.contains(&format!("session.password={}", percent_encode(PASSWORD)));
            *authed.lock().unwrap() = good;
            let location = if good { OK_REDIRECT } else { ERR_REDIRECT };
            return Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, location)
                .header(SET_COOKIE, "sessionId=def; Path=/")
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
        // Any /model.json request.
        let is_authed = *authed.lock().unwrap();
        if matches!(mode, Mode::ServerError) {
            return Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
        let body = match mode {
            Mode::BadJson => Bytes::from_static(b"<html>not json</html>"),
            Mode::Ok if is_authed => Bytes::from(full_model().to_string()),
            Mode::Ok => Bytes::from(logged_out_model().to_string()),
            Mode::ServerError => unreachable!(),
        };
        Ok(Response::builder()
            .header(SET_COOKIE, "sessionId=abc; Path=/")
            .body(Full::new(body))
            .unwrap())
    }

    fn client(port: u16, credential: Option<Credential>) -> Client {
        Client::with_limits(
            "127.0.0.1",
            port,
            None,
            credential,
            Limits {
                connect_timeout: Duration::from_secs(2),
                total_timeout: Duration::from_secs(5),
                max_body: 512 * 1024,
            },
        )
    }

    #[tokio::test]
    async fn logs_in_then_reads_the_full_model() {
        let port = fake_router(Mode::Ok).await;
        let client = client(port, Some(Credential::password(PASSWORD.to_owned())));
        let report = client.fetch().await.unwrap();
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
        assert_eq!(report.nr5g.rsrp_dbm, Some(-99));
        assert_eq!(report.plmn.as_deref(), Some("310-260"));
    }

    #[tokio::test]
    async fn a_wrong_password_is_rejected() {
        let port = fake_router(Mode::Ok).await;
        let client = client(port, Some(Credential::password("wrong".to_owned())));
        assert!(matches!(
            client.fetch().await,
            Err(NetgearError::AuthFailed)
        ));
    }

    #[tokio::test]
    async fn without_a_credential_it_reads_what_it_can() {
        let port = fake_router(Mode::Ok).await;
        let report = client(port, None).fetch().await.unwrap();
        // The logged-out document has an empty wwan, so the report is empty but valid.
        assert_eq!(report, CellularReport::default());
    }

    #[tokio::test]
    async fn malformed_json_is_an_error() {
        let port = fake_router(Mode::BadJson).await;
        assert!(matches!(
            client(port, None).fetch().await,
            Err(NetgearError::Malformed)
        ));
    }

    #[tokio::test]
    async fn an_unreachable_router_times_out_or_fails_fast() {
        // 192.0.2.0/24 is reserved for documentation, so nothing answers there.
        let client = Client::with_limits(
            "192.0.2.1",
            80,
            None,
            None,
            Limits {
                connect_timeout: Duration::from_millis(50),
                total_timeout: Duration::from_secs(5),
                max_body: 1024,
            },
        );
        assert!(matches!(
            client.fetch().await,
            Err(NetgearError::Timeout(_) | NetgearError::Connect(..))
        ));
    }

    #[tokio::test]
    async fn a_server_error_status_is_reported() {
        let port = fake_router(Mode::ServerError).await;
        assert!(matches!(
            client(port, None).fetch().await,
            Err(NetgearError::Status(_))
        ));
    }

    #[tokio::test]
    async fn a_refused_connection_is_an_error() {
        // A bound-then-dropped port is closed, so connecting is refused at once.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(matches!(
            client(port, None).fetch().await,
            Err(NetgearError::Connect(..) | NetgearError::Timeout(_))
        ));
    }

    #[tokio::test]
    async fn binds_the_source_address_and_logs_in() {
        let port = fake_router(Mode::Ok).await;
        let client = Client::with_limits(
            "127.0.0.1",
            port,
            Some("127.0.0.1".parse().unwrap()),
            Some(Credential::password(PASSWORD.to_owned())),
            Limits {
                connect_timeout: Duration::from_secs(2),
                total_timeout: Duration::from_secs(5),
                max_body: 512 * 1024,
            },
        );
        let report = client.fetch().await.unwrap();
        assert_eq!(report.operator.as_deref(), Some("Example Mobile"));
    }

    #[test]
    fn login_failed_detects_auth_status_and_the_loginfailed_redirect() {
        assert!(login_failed(StatusCode::UNAUTHORIZED, &HeaderMap::new()));
        assert!(login_failed(StatusCode::FORBIDDEN, &HeaderMap::new()));
        let mut headers = HeaderMap::new();
        headers.insert(LOCATION, "/index.html?loginfailed".parse().unwrap());
        assert!(login_failed(StatusCode::FOUND, &headers));
        assert!(!login_failed(StatusCode::FOUND, &HeaderMap::new()));
    }
}
