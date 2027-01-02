//! A small plain-HTTP/1.1 client shared by the hotspot adapters (LLD 3, section 9).
//!
//! A hotspot's admin interface is plain HTTP on the LAN, so this is deliberately not the HTTPS
//! client in [`crate::https`]; it reuses that module's [`Limits`] and user-agent. It opens one
//! TCP connection per request, bound to an uplink's source address when one is given (so the
//! request leaves through that uplink), sends one request and reads the whole response within the
//! time and size limits.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{HOST, HeaderMap, USER_AGENT};
use hyper::http::request::Builder;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use tokio::time::timeout;

use crate::https::{Limits, USER_AGENT_VALUE};

/// A plain-HTTP client bound to one LAN host.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    host: String,
    port: u16,
    authority: String,
    source: Option<IpAddr>,
    limits: Limits,
}

impl Client {
    /// A client for `host:port`, with the connection bound to `source` (the uplink's address)
    /// when given.
    pub(crate) fn new(host: &str, port: u16, source: Option<IpAddr>, limits: Limits) -> Self {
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
            limits,
        }
    }

    /// The `host[:port]` this client talks to, for logging.
    pub(crate) fn authority(&self) -> &str {
        &self.authority
    }

    /// Finishes a request for this host, adding the `Host` and `User-Agent` headers. The caller
    /// sets the method, path and any other header on `builder`; `body` is empty for a `GET`.
    ///
    /// # Errors
    ///
    /// [`HttpError::Request`] if the request can't be built (a bad path or header).
    pub(crate) fn request(
        &self,
        builder: Builder,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, HttpError> {
        Ok(builder
            .header(HOST, &self.authority)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .body(Full::new(body))?)
    }

    /// Sends `request` and reads the whole response, within the total timeout.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the host can't be reached, the exchange fails, the body is larger than the
    /// limit, or a time limit passes.
    pub(crate) async fn send(&self, request: Request<Full<Bytes>>) -> Result<Exchange, HttpError> {
        timeout(self.limits.total_timeout, self.exchange(request))
            .await
            .map_err(|_| HttpError::Timeout(self.limits.total_timeout))?
    }

    async fn exchange(&self, request: Request<Full<Bytes>>) -> Result<Exchange, HttpError> {
        let tcp = timeout(self.limits.connect_timeout, self.connect())
            .await
            .map_err(|_| HttpError::Timeout(self.limits.connect_timeout))?
            .map_err(|error| HttpError::Connect(self.authority.clone(), error))?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        let connection = tokio::spawn(connection);
        let response = sender.send_request(request).await?;
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, self.limits.max_body)
            .collect()
            .await
            .map_err(|error| match error.downcast::<hyper::Error>() {
                Ok(error) => HttpError::Http(*error),
                Err(_) => HttpError::TooLarge(self.limits.max_body),
            })?
            .to_bytes();
        connection.abort();
        Ok(Exchange {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    /// Opens a TCP connection, bound to the source address when one is set (so the request leaves
    /// through that uplink).
    async fn connect(&self) -> io::Result<TcpStream> {
        connect(&self.host, self.port, self.source).await
    }
}

/// Opens a TCP connection to `host:port`, bound to `source` when one is given (so the request
/// leaves through that uplink). Shared with the adapters that don't speak HTTP, such as the SSH
/// one.
///
/// # Errors
///
/// An [`io::Error`] if the host can't be resolved in the source's address family, or the
/// connection can't be made.
pub(crate) async fn connect(
    host: &str,
    port: u16,
    source: Option<IpAddr>,
) -> io::Result<TcpStream> {
    let Some(source) = source else {
        return TcpStream::connect((host, port)).await;
    };
    let address = lookup_host((host, port))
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

/// A complete response.
pub(crate) struct Exchange {
    /// The status code.
    pub(crate) status: StatusCode,
    /// The response headers.
    pub(crate) headers: HeaderMap,
    /// The whole response body, within the size limit.
    pub(crate) body: Bytes,
}

/// Why an HTTP exchange failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpError {
    /// The TCP connection failed.
    #[error("could not connect to {0}: {1}")]
    Connect(String, io::Error),
    /// The HTTP exchange failed.
    #[error("HTTP error: {0}")]
    Http(#[from] hyper::Error),
    /// The request couldn't be built (a bad path or header).
    #[error("invalid request: {0}")]
    Request(#[from] hyper::http::Error),
    /// The response body was larger than allowed.
    #[error("the response body is larger than {0} bytes")]
    TooLarge(usize),
    /// A time limit passed.
    #[error("no response within {} ms", .0.as_millis())]
    Timeout(Duration),
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use tokio::net::TcpListener;

    use super::*;

    const LIMITS: Limits = Limits {
        connect_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(5),
        max_body: 64 * 1024,
    };

    /// A fake server bound to `addr` that answers every request with `body`. Returns its address.
    async fn serve(addr: &str, body: &'static [u8]) -> Option<std::net::SocketAddr> {
        let listener = TcpListener::bind(addr).await.ok()?;
        let local = listener.local_addr().ok()?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let service = service_fn(move |_request: Request<Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(body))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Some(local)
    }

    async fn get(client: &Client, path: &str) -> Result<Exchange, HttpError> {
        let request = client.request(Request::get(path), Bytes::new())?;
        client.send(request).await
    }

    #[test]
    fn authority_includes_a_nonstandard_port() {
        assert_eq!(
            Client::new("192.168.1.1", 80, None, LIMITS).authority(),
            "192.168.1.1"
        );
        assert_eq!(
            Client::new("192.168.1.1", 8080, None, LIMITS).authority(),
            "192.168.1.1:8080"
        );
    }

    #[tokio::test]
    async fn reads_a_response_body() {
        let address = serve("127.0.0.1:0", b"hello").await.unwrap();
        let client = Client::new("127.0.0.1", address.port(), None, LIMITS);
        let exchange = get(&client, "/").await.unwrap();
        assert!(exchange.status.is_success());
        assert_eq!(exchange.body.as_ref(), b"hello");
    }

    #[tokio::test]
    async fn binds_an_ipv4_source() {
        let address = serve("127.0.0.1:0", b"ok").await.unwrap();
        let client = Client::new(
            "127.0.0.1",
            address.port(),
            Some("127.0.0.1".parse().unwrap()),
            LIMITS,
        );
        assert_eq!(get(&client, "/").await.unwrap().body.as_ref(), b"ok");
    }

    #[tokio::test]
    async fn binds_an_ipv6_source_when_loopback_is_available() {
        // Skip where the test host has no IPv6 loopback.
        let Some(address) = serve("[::1]:0", b"ok6").await else {
            return;
        };
        let client = Client::new("::1", address.port(), Some("::1".parse().unwrap()), LIMITS);
        assert_eq!(get(&client, "/").await.unwrap().body.as_ref(), b"ok6");
    }

    #[tokio::test]
    async fn a_source_in_the_wrong_family_is_a_connect_error() {
        let address = serve("127.0.0.1:0", b"x").await.unwrap();
        // An IPv6 source for an IPv4-only host: no address in the source's family.
        let client = Client::new(
            "127.0.0.1",
            address.port(),
            Some("::1".parse().unwrap()),
            LIMITS,
        );
        assert!(matches!(
            get(&client, "/").await,
            Err(HttpError::Connect(..))
        ));
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_rejected() {
        let address = serve("127.0.0.1:0", b"0123456789").await.unwrap();
        let limits = Limits {
            max_body: 4,
            ..LIMITS
        };
        let client = Client::new("127.0.0.1", address.port(), None, limits);
        assert!(matches!(
            get(&client, "/").await,
            Err(HttpError::TooLarge(4))
        ));
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_connect_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let client = Client::new("127.0.0.1", port, None, LIMITS);
        assert!(matches!(
            get(&client, "/").await,
            Err(HttpError::Connect(..) | HttpError::Timeout(_))
        ));
    }

    #[tokio::test]
    async fn a_slow_connect_times_out() {
        // 192.0.2.0/24 is reserved for documentation, so the connection never completes.
        let limits = Limits {
            connect_timeout: Duration::from_millis(50),
            ..LIMITS
        };
        let client = Client::new("192.0.2.1", 80, None, limits);
        assert!(matches!(
            get(&client, "/").await,
            Err(HttpError::Timeout(_) | HttpError::Connect(..))
        ));
    }

    #[tokio::test]
    async fn a_stalled_response_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // Accept the connection but never answer.
            while let Ok((stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(stream);
            }
        });
        let limits = Limits {
            total_timeout: Duration::from_millis(200),
            ..LIMITS
        };
        let client = Client::new("127.0.0.1", port, None, limits);
        assert!(matches!(
            get(&client, "/").await,
            Err(HttpError::Timeout(_))
        ));
    }
}
