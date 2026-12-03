use std::collections::BTreeMap;
use std::sync::Mutex;

use tokio::sync::{mpsc, oneshot};

use super::dynamo::{Account, Call, DynamoClient, Registration, TableNames, Ticket};
use super::log::{Line, ScanLog};
use super::screen::{display_show, parse_code};
use super::*;
use crate::identity::testing::{MockResponse, MockService};
use crate::mqtt::manager::MqttHandle;
use crate::mqtt::shadow::{ShadowHandle, TestReports};
use crate::router::PendingCommand;

fn la() -> TimeZone {
    jiff::tz::db().get("America/Los_Angeles").unwrap()
}

/// 2026-11-29 19:42:00 in Los Angeles (03:42 UTC the next day).
const SCAN_TIME: i64 = 1_796_010_120;

fn at(time: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(time).unwrap())
}

#[test]
fn reads_bevy_codes() {
    assert_eq!(parse_code(b"1048:77047"), Some((1048, 77047)));
    assert_eq!(parse_code(b" 768:62005\r\n"), Some((768, 62005)));
    for bad in [
        &b"1048"[..],
        b"1048:",
        b":77047",
        b"1048:77047:1",
        b"10a8:77047",
        b"0:77047",
        b"1048:-5",
        b"12345678901:1",
        b"\xff\xfe",
        b"https://example.com",
    ] {
        assert_eq!(parse_code(bad), None, "{bad:?}");
    }
}

fn account(name: &str, broadcaster: &str, user: &str) -> Account {
    Account {
        display_name: Some(name.into()),
        broadcaster_type: Some(broadcaster.into()).filter(|s: &String| !s.is_empty()),
        user_type: Some(user.into()).filter(|s: &String| !s.is_empty()),
    }
}

fn ticket(purchaser: &str, kind: &str) -> Ticket {
    Ticket {
        purchaser_name: Some(purchaser.into()),
        ticket_type: Some(kind.into()),
    }
}

fn fields(shown: &Shown) -> (String, String, String) {
    let args = display_show(shown, &la(), 5);
    assert_eq!(args["template"], "result");
    assert_eq!(args["duration_s"], 5);
    let f = &args["fields"];
    (
        f["outcome"].as_str().unwrap().into(),
        f["title"].as_str().unwrap().into(),
        f["body"].as_str().unwrap().into(),
    )
}

#[test]
fn shows_the_attendee_and_their_twitch_statuses() {
    let checked_in = Shown::Attendee {
        first_scan: None,
        ticket: ticket("shroud_irl", "General Admission"),
        twitch: Twitch::Found(account("Shroud", "partner", "staff")),
    };
    assert_eq!(
        fields(&checked_in),
        (
            "accepted".into(),
            "Shroud".into(),
            "General Admission\nTwitch Partner \u{b7} Twitch Staff".into()
        )
    );

    let affiliate = Shown::Attendee {
        first_scan: None,
        ticket: ticket("someone", "VIP"),
        twitch: Twitch::Found(account("Someone", "affiliate", "")),
    };
    assert_eq!(fields(&affiliate).2, "VIP\nTwitch Affiliate");

    // Neither: no status line. Admin and global_mod no longer mean anything.
    let neither = Shown::Attendee {
        first_scan: None,
        ticket: ticket("viewer", "General Admission"),
        twitch: Twitch::Found(account("Viewer", "", "admin")),
    };
    assert_eq!(fields(&neither).2, "General Admission");

    // A rescan warns, with the first scan's local time.
    let rescan = Shown::Attendee {
        first_scan: Some(Some(SCAN_TIME)),
        ticket: ticket("shroud_irl", "General Admission"),
        twitch: Twitch::Found(account("Shroud", "partner", "")),
    };
    let (outcome, title, body) = fields(&rescan);
    assert_eq!((outcome.as_str(), title.as_str()), ("warning", "Shroud"));
    assert_eq!(
        body,
        "Already scanned at 7:42 PM\nGeneral Admission\nTwitch Partner"
    );
    let unknown_time = Shown::Attendee {
        first_scan: Some(None),
        ticket: Ticket::default(),
        twitch: Twitch::NotLinked,
    };
    assert_eq!(
        fields(&unknown_time),
        (
            "warning".into(),
            "Checked in".into(),
            "Already scanned".into()
        )
    );
}

#[test]
fn falls_back_to_the_purchaser_name() {
    for (twitch, line) in [
        (Twitch::Expired, Some("Twitch details unavailable")),
        (
            Twitch::Unavailable,
            Some("Twitch details unavailable (no connection)"),
        ),
        (Twitch::NotLinked, None),
    ] {
        let shown = Shown::Attendee {
            first_scan: None,
            ticket: ticket("Purchaser Name", "Day pass"),
            twitch,
        };
        let (outcome, title, body) = fields(&shown);
        assert_eq!(
            (outcome.as_str(), title.as_str()),
            ("accepted", "Purchaser Name")
        );
        let mut expected = "Day pass".to_owned();
        if let Some(line) = line {
            expected = format!("{expected}\n{line}");
        }
        assert_eq!(body, expected);
    }
    // An account with no display name still falls back.
    let shown = Shown::Attendee {
        first_scan: None,
        ticket: ticket("Purchaser Name", "Day pass"),
        twitch: Twitch::Found(Account::default()),
    };
    assert_eq!(fields(&shown).1, "Purchaser Name");
}

#[test]
fn shows_the_other_outcomes() {
    let code = "1048:77047".to_owned();
    for (shown, expected) in [
        (
            Shown::NotFound { code: code.clone() },
            ("rejected", "Ticket not found"),
        ),
        (
            Shown::OtherEvent { code: code.clone() },
            ("rejected", "Ticket for another event"),
        ),
        (
            Shown::NotATicket { code: code.clone() },
            ("rejected", "Not a ticket"),
        ),
        (Shown::Offline, ("warning", "Saved, not checked")),
        (
            Shown::NotSetUp {
                error: "AccessDeniedException".into(),
            },
            ("rejected", "Check-in isn't set up"),
        ),
        (
            Shown::RecordedNoDetails { first_scan: None },
            ("accepted", "Checked in"),
        ),
        (
            Shown::RecordedNoDetails {
                first_scan: Some(Some(SCAN_TIME)),
            },
            ("warning", "Checked in"),
        ),
    ] {
        let (outcome, title, _) = fields(&shown);
        assert_eq!((outcome.as_str(), title.as_str()), expected);
    }
    assert!(
        fields(&Shown::NotFound { code: code.clone() })
            .2
            .starts_with("1048:77047\n")
    );
}

#[test]
fn clips_long_and_odd_text_to_the_template_limits() {
    let shown = Shown::Attendee {
        first_scan: None,
        ticket: ticket(&"N".repeat(80), &"T\u{7}".repeat(200)),
        twitch: Twitch::NotLinked,
    };
    let (_, title, body) = fields(&shown);
    assert_eq!(title.chars().count(), 40);
    assert_eq!(body.chars().count(), 160);
    assert!(!body.contains('\u{7}'));
    let code = Shown::NotATicket {
        code: "x".repeat(500),
    };
    assert_eq!(fields(&code).2.chars().count(), 160);
}

#[test]
fn checks_its_settings() {
    let parse = |text: &str| toml::from_str::<CheckinSettings>(text).map_err(|e| e.to_string());
    let settings = parse("events = [1048]").unwrap().check().unwrap().unwrap();
    assert_eq!(settings.events, [1048]);
    assert_eq!(settings.tables().scans, "BarcodeScans");
    assert_eq!(settings.csv_dir, "/init/efad/mp_sd/checkins");
    assert_eq!(
        parse("events = [1]\nenabled = false").unwrap().check(),
        Ok(None)
    );
    assert!(parse("events = [1]\nengine = 1").is_err());
    for (text, wanted) in [
        ("", "needs 1 to 10"),
        ("events = [1,2,3,4,5,6,7,8,9,10,11]", "needs 1 to 10"),
        ("events = [0]", "isn't a Bevy event ID"),
        ("events = [5, 5]", "twice"),
        ("events = [1]\nregion = \"US West\"", "isn't an AWS region"),
        (
            "events = [1]\nscans_table = \"a b\"",
            "isn't a DynamoDB table name",
        ),
        (
            "events = [1]\ntickets_table = \"ab\"",
            "isn't a DynamoDB table name",
        ),
        ("events = [1]\ndisplay_s = 0", "display_s"),
        ("events = [1]\noffline_queue = 5001", "offline_queue"),
        ("events = [1]\ncsv_dir = \"checkins\"", "absolute path"),
        (
            "events = [1]\ncsv_helper = \"helper.sock\"",
            "csv_helper must be an absolute path",
        ),
    ] {
        let error = parse(text).unwrap().check().unwrap_err();
        assert!(error.contains(wanted), "{text}: {error}");
    }
    assert!(
        parse("events = [1]\ncsv_dir = \"\"")
            .unwrap()
            .check()
            .is_ok()
    );
}

#[tokio::test]
async fn writes_the_scan_log_as_csv() {
    let dir = tempfile::tempdir().unwrap();
    let log = ScanLog::new(dir.path().join("checkins"), la());
    let line = Line {
        scan_time: SCAN_TIME,
        ticket: Some((1048, 77047)),
        barcode: "1048:77047".into(),
        result: log::Result::CheckedIn,
    };
    // 7:42 PM in Los Angeles on the 29th, though it's the 30th in UTC.
    assert_eq!(
        log.format(&line),
        "2026-11-29T19:42:00-08:00,1796010120,1048,77047,1048:77047,checked_in"
    );
    log.append(&line).await.unwrap();
    log.append(&Line {
        scan_time: SCAN_TIME + 5,
        ticket: None,
        barcode: "a,\"b\"\nc".into(),
        result: log::Result::NotATicket,
    })
    .await
    .unwrap();
    let event = std::fs::read_to_string(dir.path().join("checkins/2026-11-29-1048.csv")).unwrap();
    assert_eq!(
        event,
        format!("{}\r\n{}\r\n", log::HEADER, log.format(&line))
    );
    let other = std::fs::read_to_string(dir.path().join("checkins/2026-11-29-other.csv")).unwrap();
    let last = other.lines().nth(1).unwrap();
    assert!(last.ends_with(",,,\"a,\"\"b\"\"c\",not_a_ticket"), "{last}");
    assert_eq!(
        log::parse(last).unwrap()[4],
        "a,\"b\"c",
        "quoted fields read back"
    );
    assert_eq!(log::parse("a,\"unclosed"), None);

    // A folder that can't be made is an error, not a panic.
    let blocked = ScanLog::new(dir.path().join("checkins/2026-11-29-1048.csv/x"), la());
    assert!(blocked.append(&line).await.is_err());
}

#[tokio::test]
async fn reads_back_the_scans_still_queued() {
    let dir = tempfile::tempdir().unwrap();
    let log = ScanLog::new(dir.path().to_owned(), la());
    let line = |offset: i64, ticket: i64, result| Line {
        scan_time: SCAN_TIME + offset,
        ticket: Some((1048, ticket)),
        barcode: format!("1048:{ticket}"),
        result,
    };
    // 1 was queued then recorded; 2 is still queued; 3 checked in; 4 queued yesterday.
    for line in [
        line(0, 1, log::Result::Queued),
        line(1, 2, log::Result::Queued),
        line(2, 3, log::Result::CheckedIn),
        line(30, 1, log::Result::CheckedIn),
        line(-86_000, 4, log::Result::Queued),
    ] {
        log.append(&line).await.unwrap();
    }
    // A damaged last line (a power cut mid-write) is skipped.
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.path().join("2026-11-29-1048.csv"))
        .unwrap()
        .write_all(b"2026-11-29T19:50:00-08:00,17960")
        .unwrap();
    // Files from older days and other files are left alone.
    std::fs::write(
        dir.path().join("2026-11-01-1048.csv"),
        format!(
            "{}\r\n2026-11-01T10:00:00-07:00,1793638800,1048,9,1048:9,queued\r\n",
            log::HEADER
        ),
    )
    .unwrap();
    let queued = log.queued(at(SCAN_TIME + 60));
    let tickets: Vec<i64> = queued.iter().map(|scan| scan.ticket).collect();
    assert_eq!(tickets, [4, 2], "oldest first");
    assert_eq!(queued[1].barcode, "1048:2");
    assert_eq!(queued[1].scan_time, SCAN_TIME + 1);
    assert!(
        ScanLog::new(dir.path().join("none"), la())
            .queued(at(SCAN_TIME))
            .is_empty()
    );
}

#[test]
fn builds_dynamodb_requests_and_reads_errors() {
    assert_eq!(
        dynamo::put_scan_item("BarcodeScans", 1048, 77047, "1048:77047", SCAN_TIME),
        json!({
            "TableName": "BarcodeScans",
            "Item": {
                "event_id": {"N": "1048"},
                "ticket_id": {"N": "77047"},
                "barcode": {"S": "1048:77047"},
                "scan_time": {"N": "1796010120"},
            },
            "ConditionExpression": "attribute_not_exists(ticket_id)",
        })
    );
    assert_eq!(
        dynamo::get_item(
            "BevyTickets",
            json!({"event_id": {"N": "1048"}, "id": {"N": "77047"}}),
            &["purchaser_name", "ticket_type"]
        ),
        json!({
            "TableName": "BevyTickets",
            "Key": {"event_id": {"N": "1048"}, "id": {"N": "77047"}},
            "ProjectionExpression": "#a0, #a1",
            "ExpressionAttributeNames": {"#a0": "purchaser_name", "#a1": "ticket_type"},
        })
    );
    assert_eq!(
        dynamo::error_name(&json!({
            "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException"
        })),
        "ConditionalCheckFailedException"
    );
    assert_eq!(dynamo::error_name(&Value::Null), "UnknownError");
    assert!(matches!(
        dynamo::classify(500, "InternalServerError"),
        CallError::Retry(_)
    ));
    assert!(matches!(
        dynamo::classify(503, "Anything"),
        CallError::Retry(_)
    ));
    assert!(matches!(
        dynamo::classify(400, "ThrottlingException"),
        CallError::Retry(_)
    ));
    assert!(matches!(
        dynamo::classify(400, "InvalidSignatureException"),
        CallError::Retry(_)
    ));
    assert_eq!(
        dynamo::classify(400, "AccessDeniedException"),
        CallError::Fatal("AccessDeniedException".into())
    );
    assert_eq!(CallError::Retry("timeout".into()).to_string(), "timeout");
}

fn tables() -> TableNames {
    CheckinSettings::default().tables()
}

async fn client(service: &MockService) -> DynamoClient {
    let credentials: Arc<dyn aws_credential_types::provider::ProvideCredentials> =
        Arc::new(aws_credential_types::Credentials::new(
            "AKIDEXAMPLE",
            "secret",
            Some("token".into()),
            None,
            "test",
        ));
    DynamoClient::at(
        crate::https::Endpoint::new("localhost", service.port).unwrap(),
        format!("localhost:{}", service.port),
        "us-west-2",
        tables(),
        service.roots(),
        credentials,
    )
    .unwrap()
}

#[tokio::test]
async fn calls_dynamodb_signed_and_reads_its_answers() {
    let service = MockService::start().await;
    let client = client(&service).await;
    let conditional = r#"{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException","message":"The conditional request failed"}"#;
    service.respond(MockResponse::json(200, "{}"));
    service.respond(MockResponse::json(400, conditional));
    service.respond(MockResponse::json(
        200,
        r#"{"Item":{"scan_time":{"N":"1796010120"}}}"#,
    ));
    service.respond(MockResponse::json(
        200,
        r#"{"Item":{"purchaser_name":{"S":" shroud_irl "},"ticket_type":{"S":"VIP"}}}"#,
    ));
    service.respond(MockResponse::json(200, "{}"));
    service.respond(MockResponse::json(
        200,
        r#"{"Item":{"twitch_id":{"N":"37402112"},"bevy_event_id":{"N":"1048"}}}"#,
    ));
    service.respond(MockResponse::json(
        200,
        r#"{"Item":{"display_name":{"S":"Shroud"},"broadcaster_type":{"S":"partner"},"user_type":{"S":""}}}"#,
    ));
    service.respond(MockResponse::json(
        400,
        r#"{"__type":"com.amazon.coral.service#AccessDeniedException","message":"no"}"#,
    ));
    service.respond(MockResponse::json(500, "{}"));

    assert_eq!(
        client.put_scan(1048, 77047, "1048:77047", SCAN_TIME).await,
        Ok(Put::Recorded)
    );
    assert_eq!(
        client.put_scan(1048, 77047, "1048:77047", SCAN_TIME).await,
        Ok(Put::AlreadyScanned)
    );
    assert_eq!(client.first_scan(1048, 77047).await, Ok(Some(SCAN_TIME)));
    assert_eq!(
        client.ticket(1048, 77047).await,
        Ok(Some(Ticket {
            purchaser_name: Some("shroud_irl".into()),
            ticket_type: Some("VIP".into()),
        }))
    );
    assert_eq!(client.ticket(1048, 1).await, Ok(None), "no item");
    assert_eq!(
        client.registration(77047).await,
        Ok(Some(Registration {
            twitch_id: 37_402_112,
            event_id: Some(1048),
        }))
    );
    assert_eq!(
        client.account(37_402_112).await,
        Ok(Some(account("Shroud", "partner", "")))
    );
    assert_eq!(
        client.account(1).await,
        Err(CallError::Fatal("AccessDeniedException".into()))
    );
    assert!(matches!(
        client.first_scan(1, 1).await,
        Err(CallError::Retry(_))
    ));

    let requests = service.requests();
    let put = &requests[0];
    assert_eq!((put.method.as_str(), put.path.as_str()), ("POST", "/"));
    assert_eq!(put.headers["x-amz-target"], "DynamoDB_20120810.PutItem");
    assert_eq!(put.headers["content-type"], "application/x-amz-json-1.0");
    let authorization = put.headers["authorization"].to_str().unwrap();
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
    assert!(authorization.contains("/us-west-2/dynamodb/aws4_request"));
    assert!(
        authorization.contains("x-amz-target"),
        "the target is signed"
    );
    assert_eq!(put.headers["x-amz-security-token"], "token");
    assert_eq!(put.json()["Item"]["ticket_id"], json!({"N": "77047"}));
    assert_eq!(
        requests[3].headers["x-amz-target"],
        "DynamoDB_20120810.GetItem"
    );
    assert_eq!(requests[3].json()["TableName"], "BevyTickets");
    assert_eq!(
        requests[5].json()["Key"],
        json!({"bevy_ticket_id": {"N": "77047"}})
    );
    assert_eq!(requests[6].json()["TableName"], "TwitchAccounts");

    // Nothing listening: retry later.
    let closed = DynamoClient::at(
        crate::https::Endpoint::new("localhost", 1).unwrap(),
        "localhost:1".into(),
        "us-west-2",
        tables(),
        service.roots(),
        Arc::new(aws_credential_types::Credentials::new(
            "A", "s", None, None, "t",
        )),
    )
    .unwrap();
    assert!(matches!(
        closed.ticket(1, 1).await,
        Err(CallError::Retry(_))
    ));
    assert!(
        DynamoClient::new(
            "us-west-2",
            tables(),
            service.roots(),
            Arc::new(aws_credential_types::Credentials::new(
                "A", "s", None, None, "t"
            ))
        )
        .is_ok()
    );
}

/// A stand-in for SOBA's tables.
#[derive(Default)]
struct FakeTables {
    /// Recorded scans: (event, ticket) → scan time.
    scans: Mutex<BTreeMap<(i64, i64), i64>>,
    tickets: BTreeMap<(i64, i64), Ticket>,
    registrations: BTreeMap<i64, Registration>,
    accounts: BTreeMap<i64, Account>,
    /// While set, every call fails with it.
    failing: Mutex<Option<CallError>>,
}

impl FakeTables {
    fn fail(&self, error: Option<CallError>) {
        *self.failing.lock().unwrap() = error;
    }

    fn check(&self) -> Result<(), CallError> {
        self.failing.lock().unwrap().clone().map_or(Ok(()), Err)
    }
}

impl Tables for FakeTables {
    fn put_scan(&self, event: i64, ticket: i64, _: &str, scan_time: i64) -> Call<'_, Put> {
        Box::pin(async move {
            self.check()?;
            let mut scans = self.scans.lock().unwrap();
            if scans.contains_key(&(event, ticket)) {
                return Ok(Put::AlreadyScanned);
            }
            scans.insert((event, ticket), scan_time);
            Ok(Put::Recorded)
        })
    }

    fn first_scan(&self, event: i64, ticket: i64) -> Call<'_, Option<i64>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.scans.lock().unwrap().get(&(event, ticket)).copied())
        })
    }

    fn ticket(&self, event: i64, ticket: i64) -> Call<'_, Option<Ticket>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.tickets.get(&(event, ticket)).cloned())
        })
    }

    fn registration(&self, ticket: i64) -> Call<'_, Option<Registration>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.registrations.get(&ticket).copied())
        })
    }

    fn account(&self, twitch_id: i64) -> Call<'_, Option<Account>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.accounts.get(&twitch_id).cloned())
        })
    }
}

fn fake_tables() -> FakeTables {
    FakeTables {
        tickets: [
            ((1048, 77047), ticket("shroud_irl", "General Admission")),
            ((1048, 11111), ticket("Linked Elsewhere", "VIP")),
            ((1048, 22222), ticket("Expired Account", "VIP")),
        ]
        .into(),
        registrations: [
            (
                77047,
                Registration {
                    twitch_id: 37_402_112,
                    event_id: Some(1048),
                },
            ),
            (
                11111,
                Registration {
                    twitch_id: 5,
                    event_id: Some(999),
                },
            ),
            (
                22222,
                Registration {
                    twitch_id: 6,
                    event_id: None,
                },
            ),
        ]
        .into(),
        accounts: [(37_402_112, account("Shroud", "partner", "staff"))].into(),
        ..FakeTables::default()
    }
}

struct Setup {
    barcode: BarcodeHandle,
    tables: Arc<FakeTables>,
    dispatched: mpsc::UnboundedReceiver<(Command, oneshot::Sender<Outcome>)>,
    reports: TestReports,
    commands: mpsc::Sender<PendingCommand>,
    cancel: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<Result<(), ModuleError>>,
}

fn start_with(tables: Arc<FakeTables>, csv_dir: &std::path::Path, retry: Duration) -> Setup {
    let barcode = BarcodeHandle::default();
    let (router, dispatched) = RouterHandle::for_test_dispatch();
    let settings = CheckinSettings {
        events: vec![1048],
        csv_dir: csv_dir.display().to_string(),
        offline_queue: 3,
        ..CheckinSettings::default()
    };
    let module = Arc::new(CheckinModule {
        retry_interval: retry,
        ..CheckinModule::new(
            settings,
            barcode.clone(),
            Arc::clone(&tables) as Arc<dyn Tables>,
            router,
            la(),
        )
    });
    let (mqtt, _requests, _status) = MqttHandle::for_test();
    let (shadows, reports) = ShadowHandle::for_test();
    let (commands, receiver) = mpsc::channel(4);
    let cancel = tokio_util::sync::CancellationToken::new();
    let ctx = ModuleContext {
        commands: receiver,
        shadows,
        mqtt,
        sysfs: "/nonexistent".into(),
        cancel: cancel.clone(),
    };
    let task = tokio::spawn(async move { module.run(ctx).await });
    Setup {
        barcode,
        tables,
        dispatched,
        reports,
        commands,
        cancel,
        task,
    }
}

impl Setup {
    async fn first_report(&mut self) -> Value {
        Value::Object(self.reports.recv().await.unwrap().1)
    }

    /// Scans `code` and returns what the display was asked to show.
    async fn scan(&mut self, code: &str, time: i64) -> Value {
        self.barcode.publish(ScanEvent {
            bytes: code.as_bytes().to_vec(),
            truncated: false,
            at: at(time),
        });
        self.shown().await
    }

    async fn shown(&mut self) -> Value {
        let (command, reply) = tokio::time::timeout(Duration::from_secs(5), self.dispatched.recv())
            .await
            .expect("a display.show")
            .unwrap();
        assert_eq!(
            (command.module.as_str(), command.name.as_str()),
            ("display", "show")
        );
        assert!(command.local);
        let _ = reply.send(Outcome::Ok(Value::Null));
        command.args["fields"].clone()
    }

    async fn command(&self, name: &str, args: Value) -> Outcome {
        let (pending, answer) = PendingCommand::for_test(MODULE, name, args);
        self.commands.send(pending).await.unwrap();
        answer.await.unwrap()
    }

    async fn status(&self) -> Value {
        match self.command("status", Value::Null).await {
            Outcome::Ok(status) => status,
            Outcome::Err { message, .. } => panic!("{message}"),
        }
    }
}

#[tokio::test]
async fn checks_tickets_in_and_shows_who_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let mut setup = start_with(Arc::new(fake_tables()), dir.path(), RETRY_INTERVAL);
    let first = setup.first_report().await;
    assert_eq!(first["events"], json!([1048]));
    assert_eq!(first["csv"]["dir"], dir.path().display().to_string());

    let shown = setup.scan("1048:77047", SCAN_TIME).await;
    assert_eq!(shown["outcome"], "accepted");
    assert_eq!(shown["title"], "Shroud");
    assert_eq!(
        shown["body"],
        "General Admission\nTwitch Partner \u{b7} Twitch Staff"
    );
    assert_eq!(
        setup.tables.scans.lock().unwrap().get(&(1048, 77047)),
        Some(&SCAN_TIME)
    );

    // Again: the first scan stays, and the screen warns with its time.
    let again = setup.scan("1048:77047", SCAN_TIME + 600).await;
    assert_eq!(again["outcome"], "warning");
    assert!(
        again["body"]
            .as_str()
            .unwrap()
            .starts_with("Already scanned at 7:42 PM\n")
    );
    assert_eq!(
        setup.tables.scans.lock().unwrap().get(&(1048, 77047)),
        Some(&SCAN_TIME)
    );

    // Linked to another event's registration: no Twitch details; an expired account says so.
    let elsewhere = setup.scan("1048:11111", SCAN_TIME + 1).await;
    assert_eq!(
        (elsewhere["title"].as_str(), elsewhere["body"].as_str()),
        (Some("Linked Elsewhere"), Some("VIP"))
    );
    let expired = setup.scan("1048:22222", SCAN_TIME + 2).await;
    assert_eq!(expired["body"], "VIP\nTwitch details unavailable");

    // Not in SOBA's tables: recorded anyway.
    let unknown = setup.scan("1048:99999", SCAN_TIME + 3).await;
    assert_eq!(
        (unknown["outcome"].as_str(), unknown["title"].as_str()),
        (Some("rejected"), Some("Ticket not found"))
    );
    assert!(
        setup
            .tables
            .scans
            .lock()
            .unwrap()
            .contains_key(&(1048, 99999))
    );

    // Another event, and not a ticket: neither is recorded.
    let other = setup.scan("2000:12345", SCAN_TIME + 4).await;
    assert_eq!(other["title"], "Ticket for another event");
    let not = setup.scan("hello", SCAN_TIME + 5).await;
    assert_eq!(not["title"], "Not a ticket");
    assert_eq!(setup.tables.scans.lock().unwrap().len(), 4);

    let status = setup.status().await;
    for (count, expected) in [
        ("checked_in", 3),
        ("rescans", 1),
        ("not_found", 1),
        ("other_event", 1),
        ("not_a_ticket", 1),
        ("queued", 0),
    ] {
        assert_eq!(status[count], expected, "{count}");
    }
    assert_eq!(status["error"], Value::Null);
    let text = serde_json::to_string(&status).unwrap();
    assert!(
        !text.contains("Shroud") && !text.contains("77047"),
        "no names or tickets: {text}"
    );

    // The log has every scan, and no names.
    let event_log = std::fs::read_to_string(dir.path().join("2026-11-29-1048.csv")).unwrap();
    let results: Vec<&str> = event_log
        .lines()
        .skip(1)
        .map(|line| line.rsplit(',').next().unwrap())
        .collect();
    assert_eq!(
        results,
        [
            "checked_in",
            "rescan",
            "checked_in",
            "checked_in",
            "not_found"
        ]
    );
    assert!(!event_log.contains("Shroud") && !event_log.contains("General"));
    assert!(dir.path().join("2026-11-29-2000.csv").exists());
    assert!(dir.path().join("2026-11-29-other.csv").exists());

    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn queues_scans_while_offline_and_records_them_later() {
    let dir = tempfile::tempdir().unwrap();
    // Recent, not SCAN_TIME: a restart reads back only today's and yesterday's log files.
    let scan_time = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
        - 60;
    let tables = Arc::new(fake_tables());
    tables.fail(Some(CallError::Retry("no connection".into())));
    let mut setup = start_with(Arc::clone(&tables), dir.path(), Duration::from_millis(100));
    setup.first_report().await;

    let shown = setup.scan("1048:77047", scan_time).await;
    assert_eq!(
        (shown["outcome"].as_str(), shown["title"].as_str()),
        (Some("warning"), Some("Saved, not checked"))
    );
    // The same ticket again isn't queued twice; the queue holds 3, dropping the oldest.
    setup.scan("1048:77047", scan_time + 1).await;
    for (offset, ticket) in [(2, 1), (3, 2), (4, 3)] {
        setup
            .scan(&format!("1048:{ticket}"), scan_time + offset)
            .await;
    }
    let status = setup.status().await;
    assert_eq!(status["queued"], 3);

    // Back online: the queue drains on the next retry, keeping each scan's own time.
    tables.fail(None);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, reported) = setup.reports.recv().await.unwrap();
            if reported["queued"] == 0 {
                assert_eq!(reported["recorded_later"], 3);
                break;
            }
        }
    })
    .await
    .unwrap();
    let scans = tables.scans.lock().unwrap().clone();
    assert_eq!(scans.get(&(1048, 1)), Some(&(scan_time + 2)));
    assert!(
        !scans.contains_key(&(1048, 77047)),
        "dropped from memory, still queued in the log"
    );

    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();

    // A restart picks up what the log still has queued: 77047.
    let mut setup = start_with(Arc::clone(&tables), dir.path(), Duration::from_millis(100));
    let first = setup.first_report().await;
    assert_eq!(first["queued"], 1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while setup.reports.recv().await.unwrap().1["queued"] != 0 {}
    })
    .await
    .unwrap();
    assert!(tables.scans.lock().unwrap().contains_key(&(1048, 77047)));
    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn reports_setup_problems_and_changes_events_by_command() {
    let dir = tempfile::tempdir().unwrap();
    let tables = Arc::new(fake_tables());
    tables.fail(Some(CallError::Fatal("AccessDeniedException".into())));
    let mut setup = start_with(Arc::clone(&tables), dir.path(), RETRY_INTERVAL);
    setup.first_report().await;
    let shown = setup.scan("1048:77047", SCAN_TIME).await;
    assert_eq!(
        (shown["outcome"].as_str(), shown["title"].as_str()),
        (Some("rejected"), Some("Check-in isn't set up"))
    );
    let status = setup.status().await;
    assert_eq!(
        (status["failed"].as_i64(), status["error"].as_str()),
        (Some(1), Some("AccessDeniedException"))
    );
    assert_eq!(status["queued"], 0, "not retried");

    // Lookups failing after the scan is recorded: checked in, without details.
    tables.fail(None);
    let ok = setup.scan("1048:77047", SCAN_TIME + 1).await;
    assert_eq!(ok["outcome"], "accepted");
    assert_eq!(setup.status().await["error"], Value::Null);

    // events: replaced until restart; bad lists refused.
    match setup
        .command("events", json!({"events": [2000, 1048]}))
        .await
    {
        Outcome::Ok(answer) => assert_eq!(answer, json!({"events": [2000, 1048]})),
        Outcome::Err { message, .. } => panic!("{message}"),
    }
    let other = setup.scan("2000:5", SCAN_TIME + 2).await;
    assert_eq!(other["title"], "Ticket not found", "2000 is checked in now");
    for args in [
        json!({"events": []}),
        json!({"events": ["1048"]}),
        json!({}),
    ] {
        assert!(
            matches!(
                setup.command("events", args.clone()).await,
                Outcome::Err { code, .. } if code == codes::INVALID_MESSAGE
            ),
            "{args}"
        );
    }
    assert!(matches!(
        setup.command("reset", Value::Null).await,
        Outcome::Err { code, .. } if code == codes::UNKNOWN_COMMAND
    ));
    assert_eq!(setup.status().await["events"], json!([2000, 1048]));

    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn reports_a_scan_log_it_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-folder");
    std::fs::write(&file, "").unwrap();
    let mut setup = start_with(Arc::new(fake_tables()), &file, RETRY_INTERVAL);
    setup.first_report().await;
    let shown = setup.scan("1048:77047", SCAN_TIME).await;
    assert_eq!(shown["outcome"], "accepted", "check-in goes on");
    assert!(setup.status().await["csv"]["error"].is_string());
    setup.cancel.cancel();
    setup.task.await.unwrap().unwrap();
}

#[test]
fn the_helper_takes_only_log_lines_for_log_files() {
    for good in [
        "2026-11-29-1048.csv",
        "2026-11-29-other.csv",
        "2026-01-01-1234567890.csv",
    ] {
        assert!(log::valid_file_name(good), "{good}");
    }
    for bad in [
        "../2026-11-29-1048.csv",
        "2026-11-29-1048.csv/x",
        "2026-11-29-1048.txt",
        "2026-11-29-.csv",
        "2026-11-29-10a8.csv",
        "26-11-29-1048.csv",
        "2026-11-29-12345678901.csv",
        "autorun.sh",
        "",
    ] {
        assert!(!log::valid_file_name(bad), "{bad}");
    }
    let dir = tempfile::tempdir().unwrap();
    let line = "2026-11-29T19:42:00-08:00,1796010120,1048,77047,1048:77047,checked_in";
    let request = |file: &str, line: &str| json!({"file": file, "line": line}).to_string();
    assert_eq!(
        log::serve_request(dir.path(), &request("2026-11-29-1048.csv", line)),
        Ok(())
    );
    let written = std::fs::read_to_string(dir.path().join("2026-11-29-1048.csv")).unwrap();
    assert_eq!(written, format!("{}\r\n{line}\r\n", log::HEADER));
    for (request, wanted) in [
        ("not json".to_owned(), "not a JSON request"),
        (
            json!({"file": "2026-11-29-1048.csv"}).to_string(),
            "needs file and line",
        ),
        (
            request("../../etc/passwd", line),
            "isn't a scan log file name",
        ),
        (request("2026-11-29-1048.csv", "a,b\nc,d,e,f"), "line break"),
        (
            request("2026-11-29-1048.csv", &"x".repeat(1025)),
            "too long",
        ),
        (request("2026-11-29-1048.csv", "a,b,c"), "six CSV fields"),
        (
            request("2026-11-29-1048.csv", "a,\"b,c,d,e,f"),
            "six CSV fields",
        ),
    ] {
        let error = log::serve_request(dir.path(), &request).unwrap_err();
        assert!(error.contains(wanted), "{request}: {error}");
    }
    // Writing fails cleanly when the folder can't be made.
    let blocked = dir.path().join("2026-11-29-1048.csv");
    assert!(log::serve_request(&blocked, &request("2026-11-29-1048.csv", line)).is_err());
}

#[test]
fn the_helper_answers_each_request_on_a_connection() {
    use std::io::{BufRead as _, Write as _};
    let dir = tempfile::tempdir().unwrap();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    let path = dir.path().to_owned();
    let helper = std::thread::spawn(move || log::serve_connection(&path, server));
    let mut writer = client.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(client);
    let mut answer = String::new();
    let line = "2026-11-29T19:42:00-08:00,1796010120,1048,77047,1048:77047,checked_in";
    writeln!(
        writer,
        "{}",
        json!({"file": "2026-11-29-1048.csv", "line": line})
    )
    .unwrap();
    reader.read_line(&mut answer).unwrap();
    assert_eq!(answer, "ok\n");
    answer.clear();
    writeln!(writer, "{}", json!({"file": "x.csv", "line": line})).unwrap();
    reader.read_line(&mut answer).unwrap();
    assert!(answer.starts_with("error "), "{answer}");
    // An over-long request ends the connection.
    answer.clear();
    writeln!(writer, "{}", "x".repeat(5000)).unwrap();
    reader.read_line(&mut answer).unwrap();
    assert_eq!(answer, "error request too long\n");
    helper.join().unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_the_scan_log_through_the_helper() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("helper.sock");
    let logs = dir.path().join("checkins");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let served = logs.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = log::serve_connection(&served, stream.unwrap());
        }
    });
    let scan_log = ScanLog::new(logs.clone(), la()).with_helper(socket.clone());
    let line = Line {
        scan_time: SCAN_TIME,
        ticket: Some((1048, 77047)),
        barcode: "1048:77047".into(),
        result: log::Result::CheckedIn,
    };
    scan_log.append(&line).await.unwrap();
    scan_log.append(&line).await.unwrap();
    let written = std::fs::read_to_string(logs.join("2026-11-29-1048.csv")).unwrap();
    assert_eq!(written.lines().count(), 3, "a header and two lines");
    // Reading back needs no helper.
    assert!(scan_log.queued(at(SCAN_TIME)).is_empty());

    // The helper's refusal comes back as the error; no helper at all is an error too.
    let refused = ScanLog::new(dir.path().join("x"), la()).with_helper(socket);
    let bad = Line {
        barcode: "a\u{7}".repeat(300),
        ..line.clone()
    };
    assert!(
        refused.append(&bad).await.is_ok(),
        "control characters are dropped, not refused"
    );
    let none = ScanLog::new(logs, la()).with_helper(dir.path().join("none.sock"));
    assert!(none.append(&line).await.is_err());
}
