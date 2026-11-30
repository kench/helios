//! SOBA's DynamoDB tables, through DynamoDB's JSON API (LLD 14, section 2): signed with SigV4
//! and the device's credentials-provider credentials, over Helios's own HTTPS client. No AWS
//! SDK.
//!
//! | Table | Call | Used |
//! | --- | --- | --- |
//! | `BarcodeScans` | `PutItem` if `attribute_not_exists(ticket_id)`, `GetItem` | the first scan |
//! | `BevyTickets` | `GetItem` (`event_id`, `id`) | `purchaser_name`, `ticket_type` |
//! | `TwitchAccountsBevyTickets` | `GetItem` (`bevy_ticket_id`) | `twitch_id`, `bevy_event_id` |
//! | `TwitchAccounts` | `GetItem` (`id`) | `display_name`, `broadcaster_type`, `user_type` |

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_credential_types::provider::ProvideCredentials;
use hyper::Request;
use hyper::body::Bytes;
use rustls::ClientConfig;
use serde_json::{Map, Value, json};

use crate::https::{self, Endpoint, HttpsError, Limits};
use crate::sigv4;

/// Each call's limits: a check should take well under a second on a working network.
const LIMITS: Limits = Limits {
    connect_timeout: Duration::from_secs(2),
    total_timeout: Duration::from_secs(3),
    max_body: 64 * 1024,
};

/// The tables' names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TableNames {
    pub(crate) scans: String,
    pub(crate) tickets: String,
    pub(crate) registrations: String,
    pub(crate) accounts: String,
}

/// A Bevy ticket's details.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Ticket {
    pub(crate) purchaser_name: Option<String>,
    pub(crate) ticket_type: Option<String>,
}

/// A ticket's link to a Twitch account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Registration {
    pub(crate) twitch_id: i64,
    pub(crate) event_id: Option<i64>,
}

/// A Twitch account's details.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Account {
    pub(crate) display_name: Option<String>,
    /// `partner`, `affiliate` or empty.
    pub(crate) broadcaster_type: Option<String>,
    /// `staff` for Twitch staff.
    pub(crate) user_type: Option<String>,
}

/// How a conditional put of a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Put {
    /// The scan is recorded.
    Recorded,
    /// The ticket was scanned before; the first scan stays.
    AlreadyScanned,
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallError {
    /// Worth trying again later: no network or credentials, a timeout, a 5xx, throttling, or a
    /// signature the clock may have spoiled.
    Retry(String),
    /// A setup problem that retrying won't fix (`AccessDeniedException`, a missing table, a
    /// request DynamoDB refuses): the error's short name.
    Fatal(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retry(why) | Self::Fatal(why) => f.write_str(why),
        }
    }
}

/// A boxed call.
pub(crate) type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, CallError>> + Send + 'a>>;

/// The calls the check-in makes, so tests can stand in for DynamoDB.
pub(crate) trait Tables: Send + Sync + 'static {
    /// Records a scan unless the ticket has one already.
    fn put_scan(&self, event: i64, ticket: i64, barcode: &str, scan_time: i64) -> Call<'_, Put>;
    /// When the ticket was first scanned (Unix seconds), if it was.
    fn first_scan(&self, event: i64, ticket: i64) -> Call<'_, Option<i64>>;
    /// The Bevy ticket, if SOBA's tables have it.
    fn ticket(&self, event: i64, ticket: i64) -> Call<'_, Option<Ticket>>;
    /// The ticket's Twitch account link, if any.
    fn registration(&self, ticket: i64) -> Call<'_, Option<Registration>>;
    /// The Twitch account, if its row hasn't expired.
    fn account(&self, twitch_id: i64) -> Call<'_, Option<Account>>;
}

/// DynamoDB in `region`.
pub(crate) struct DynamoClient {
    endpoint: Endpoint,
    host: String,
    region: String,
    tables: TableNames,
    tls: Arc<ClientConfig>,
    credentials: Arc<dyn ProvideCredentials>,
}

impl std::fmt::Debug for DynamoClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamoClient")
            .field("host", &self.host)
            .field("region", &self.region)
            .field("tables", &self.tables)
            .finish_non_exhaustive()
    }
}

impl DynamoClient {
    /// DynamoDB's regional endpoint, `dynamodb.<region>.amazonaws.com`.
    ///
    /// # Errors
    ///
    /// A message if the TLS settings can't be built or the region isn't a host label.
    pub(crate) fn new(
        region: &str,
        tables: TableNames,
        roots: rustls::RootCertStore,
        credentials: Arc<dyn ProvideCredentials>,
    ) -> Result<Self, String> {
        let host = format!("dynamodb.{region}.amazonaws.com");
        let endpoint = Endpoint::new(&host, 443).map_err(|error| error.to_string())?;
        Self::at(endpoint, host, region, tables, roots, credentials)
    }

    /// The same API at another endpoint (tests).
    pub(crate) fn at(
        endpoint: Endpoint,
        host: String,
        region: &str,
        tables: TableNames,
        roots: rustls::RootCertStore,
        credentials: Arc<dyn ProvideCredentials>,
    ) -> Result<Self, String> {
        let tls =
            crate::identity::tls::server_auth_config(roots, crate::identity::tls::Alpn::Http1)
                .map_err(|error| error.to_string())?;
        Ok(Self {
            endpoint,
            host,
            region: region.to_owned(),
            tables,
            tls,
            credentials,
        })
    }

    /// One call: `operation` (`PutItem`, `GetItem`) with `body`. Returns the answer's JSON, or
    /// the error's short name (`ConditionalCheckFailedException`...) and whether it's fatal.
    async fn call(&self, operation: &str, body: &Value) -> Result<Value, CallError> {
        let credentials = self
            .credentials
            .provide_credentials()
            .await
            .map_err(|_| CallError::Retry("no AWS credentials".into()))?;
        let body = serde_json::to_vec(body).unwrap_or_default();
        let target = format!("DynamoDB_20120810.{operation}");
        let headers = [
            ("content-type", "application/x-amz-json-1.0"),
            ("x-amz-target", target.as_str()),
        ];
        let request = sigv4::Request {
            method: "POST",
            host: &self.host,
            path: "/",
            query: &[],
            headers: &headers,
            body: &body,
        };
        let scope = sigv4::Scope {
            region: &self.region,
            service: "dynamodb",
            sign_body: false,
        };
        let signed = sigv4::sign(&request, &credentials, scope, SystemTime::now())
            .map_err(|error| CallError::Fatal(error.to_string()))?;
        let mut builder = Request::post("/");
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        for (name, value) in signed {
            builder = builder.header(name, value);
        }
        let response = https::send(
            &self.endpoint,
            Arc::clone(&self.tls),
            builder,
            Bytes::from(body),
            LIMITS,
        )
        .await
        .map_err(|error| {
            CallError::Retry(match error {
                HttpsError::Timeout(_) => "timeout".to_owned(),
                HttpsError::Connect(_) => "no connection".to_owned(),
                HttpsError::Tls(_) => "TLS".to_owned(),
                other => format!("HTTP: {other}"),
            })
        })?;
        let answer: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if response.status.is_success() {
            return Ok(answer);
        }
        let name = error_name(&answer);
        Err(classify(response.status.as_u16(), &name))
    }
}

/// The short name of a DynamoDB error: `__type` without its namespace.
pub(crate) fn error_name(answer: &Value) -> String {
    answer["__type"]
        .as_str()
        .and_then(|kind| kind.rsplit('#').next())
        .unwrap_or("UnknownError")
        .to_owned()
}

/// Whether an error is worth retrying.
pub(crate) fn classify(status: u16, name: &str) -> CallError {
    const RETRY: [&str; 9] = [
        "ThrottlingException",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "InternalServerError",
        "ServiceUnavailable",
        "LimitExceededException",
        // Credentials that expired, or a clock still wrong at boot (before NTP).
        "ExpiredTokenException",
        "InvalidSignatureException",
        "UnrecognizedClientException",
    ];
    if status >= 500 || RETRY.contains(&name) {
        CallError::Retry(format!("{name} ({status})"))
    } else {
        CallError::Fatal(name.to_owned())
    }
}

fn number(value: i64) -> Value {
    json!({"N": value.to_string()})
}

/// A `GetItem` of `attributes` from `table` by `key`.
pub(crate) fn get_item(table: &str, key: Value, attributes: &[&str]) -> Value {
    let names: Map<String, Value> = attributes
        .iter()
        .enumerate()
        .map(|(index, name)| (format!("#a{index}"), json!(name)))
        .collect();
    let projection: Vec<String> = (0..attributes.len())
        .map(|index| format!("#a{index}"))
        .collect();
    json!({
        "TableName": table,
        "Key": key,
        "ProjectionExpression": projection.join(", "),
        "ExpressionAttributeNames": names,
    })
}

/// The scan's conditional `PutItem`.
pub(crate) fn put_scan_item(
    table: &str,
    event: i64,
    ticket: i64,
    barcode: &str,
    scan_time: i64,
) -> Value {
    json!({
        "TableName": table,
        "Item": {
            "event_id": number(event),
            "ticket_id": number(ticket),
            "barcode": {"S": barcode},
            "scan_time": number(scan_time),
        },
        "ConditionExpression": "attribute_not_exists(ticket_id)",
    })
}

/// A string attribute of a `GetItem` answer's item.
fn string(item: &Value, name: &str) -> Option<String> {
    item[name]["S"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// A number attribute of a `GetItem` answer's item.
fn integer(item: &Value, name: &str) -> Option<i64> {
    item[name]["N"].as_str().and_then(|text| text.parse().ok())
}

/// The item in a `GetItem` answer, if there is one.
fn item(answer: &Value) -> Option<&Value> {
    answer.get("Item").filter(|item| item.is_object())
}

impl Tables for DynamoClient {
    fn put_scan(&self, event: i64, ticket: i64, barcode: &str, scan_time: i64) -> Call<'_, Put> {
        let body = put_scan_item(&self.tables.scans, event, ticket, barcode, scan_time);
        Box::pin(async move {
            match self.call("PutItem", &body).await {
                Ok(_) => Ok(Put::Recorded),
                Err(CallError::Fatal(name)) if name == "ConditionalCheckFailedException" => {
                    Ok(Put::AlreadyScanned)
                }
                Err(error) => Err(error),
            }
        })
    }

    fn first_scan(&self, event: i64, ticket: i64) -> Call<'_, Option<i64>> {
        let key = json!({"event_id": number(event), "ticket_id": number(ticket)});
        let body = get_item(&self.tables.scans, key, &["scan_time"]);
        Box::pin(async move {
            let answer = self.call("GetItem", &body).await?;
            Ok(item(&answer).and_then(|item| integer(item, "scan_time")))
        })
    }

    fn ticket(&self, event: i64, ticket: i64) -> Call<'_, Option<Ticket>> {
        let key = json!({"event_id": number(event), "id": number(ticket)});
        let body = get_item(
            &self.tables.tickets,
            key,
            &["purchaser_name", "ticket_type"],
        );
        Box::pin(async move {
            let answer = self.call("GetItem", &body).await?;
            Ok(item(&answer).map(|item| Ticket {
                purchaser_name: string(item, "purchaser_name"),
                ticket_type: string(item, "ticket_type"),
            }))
        })
    }

    fn registration(&self, ticket: i64) -> Call<'_, Option<Registration>> {
        let key = json!({"bevy_ticket_id": number(ticket)});
        let body = get_item(
            &self.tables.registrations,
            key,
            &["twitch_id", "bevy_event_id"],
        );
        Box::pin(async move {
            let answer = self.call("GetItem", &body).await?;
            Ok(item(&answer).and_then(|item| {
                Some(Registration {
                    twitch_id: integer(item, "twitch_id")?,
                    event_id: integer(item, "bevy_event_id"),
                })
            }))
        })
    }

    fn account(&self, twitch_id: i64) -> Call<'_, Option<Account>> {
        let key = json!({"id": number(twitch_id)});
        let body = get_item(
            &self.tables.accounts,
            key,
            &["display_name", "broadcaster_type", "user_type"],
        );
        Box::pin(async move {
            let answer = self.call("GetItem", &body).await?;
            Ok(item(&answer).map(|item| Account {
                display_name: string(item, "display_name"),
                broadcaster_type: string(item, "broadcaster_type"),
                user_type: string(item, "user_type"),
            }))
        })
    }
}
