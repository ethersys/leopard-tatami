use super::*;
use rocket::http::{ContentType as HttpContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use rocket::tokio::net::TcpListener;
use rocket::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

const ORIGIN: &str = "https://www.example.com";
const VALID: &str = "first-name=Jo&last-name=&email=jo%40example.org&subject=contact\
    &message=Bonjour&website-ref=&privacy-consent=accepted";

/// Accepts every e-mail and reports the SMTP commands and content lines it receives
async fn smtp_server() -> (u16, UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = unbounded_channel();
    rocket::tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sender = sender.clone();
            rocket::tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                let mut in_data = false;
                write.write_all(b"220 test\r\n").await.unwrap();
                while let Ok(Some(line)) = lines.next_line().await {
                    let reply = if in_data {
                        in_data = line != ".";
                        if in_data {
                            ""
                        } else {
                            "250 ok\r\n"
                        }
                    } else if line == "DATA" {
                        in_data = true;
                        "354 go\r\n"
                    } else {
                        "250 ok\r\n"
                    };
                    let _ = sender.send(line);
                    if write.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, receiver)
}

async fn client(rate_limit: Option<usize>) -> (Client, UnboundedReceiver<String>) {
    let (port, received) = smtp_server().await;
    let mailer = Mailer {
        from: "form@example.com".parse().unwrap(),
        to: "owner@example.com".parse().unwrap(),
        transport: AsyncSmtpTransport::builder_dangerous("127.0.0.1")
            .port(port)
            .build(),
        transport_fallback: AsyncFileTransport::new(std::env::temp_dir()),
        server_host: "example.com",
        error_message: "error",
        redirect_to: "/sent",
    };
    let antispam = AntiSpam {
        signer: TokenSigner {
            secret: b"secret".to_vec(),
            min_delay: Duration::ZERO,
            max_age: Duration::from_secs(60),
        },
        used_tokens: UsedTokens::default(),
        rate_limiter: rate_limit.map(RateLimiter::new),
        allowed_origin: "*",
        form_origins: Some(vec![ORIGIN.to_string()]),
        expected_subject: Some("contact".to_string()),
        require_consent: true,
    };
    let client = Client::untracked(mount(rocket::build(), mailer, antispam))
        .await
        .unwrap();
    (client, received)
}

async fn new_token(client: &Client) -> String {
    let response = client.get("/contact/token").dispatch().await;
    response.into_string().await.unwrap()
}

async fn post(client: &Client, body: String, origin: Option<&'static str>) -> bool {
    let mut request = client
        .post("/contact")
        .header(HttpContentType::Form)
        .header(Header::new("X-Real-IP", "203.0.113.1"))
        .body(body);
    if let Some(origin) = origin {
        request.add_header(Header::new("Origin", origin));
    }
    request.dispatch().await.status() == Status::SeeOther
}

async fn send(client: &Client, fields: &str) -> bool {
    let body = format!("{fields}&token={}", new_token(client).await);
    post(client, body, Some(ORIGIN)).await
}

#[rocket::async_test]
async fn legitimate_messages_are_sent() {
    let (client, mut received) = client(Some(5)).await;
    assert!(send(&client, VALID).await);
    assert!(send(&client, VALID).await);
    let mut lines = vec![];
    while let Ok(line) = received.try_recv() {
        lines.push(line);
    }
    assert_eq!(lines.iter().filter(|line| *line == "Bonjour").count(), 2);
}

#[rocket::async_test]
async fn bot_submissions_are_rejected() {
    let (client, mut received) = client(None).await;
    for (from, to) in [
        ("website-ref=", "website-ref=x"),
        ("website-ref=", "company=x"),
        ("last-name=", "last-name=x"),
        ("subject=contact", "subject=SEO"),
        ("&privacy-consent=accepted", ""),
    ] {
        assert!(!send(&client, &VALID.replace(from, to)).await, "{}", to);
    }
    assert!(!post(&client, VALID.to_string(), Some(ORIGIN)).await);
    for origin in [None, Some("https://evil.example")] {
        let body = format!("{VALID}&token={}", new_token(&client).await);
        assert!(!post(&client, body, origin).await);
    }
    assert!(received.try_recv().is_err());
}

#[rocket::async_test]
async fn a_token_cannot_be_replayed() {
    let (client, _received) = client(None).await;
    let body = format!("{VALID}&token={}", new_token(&client).await);
    assert!(post(&client, body.clone(), Some(ORIGIN)).await);
    assert!(!post(&client, body, Some(ORIGIN)).await);
}

#[rocket::async_test]
async fn submissions_are_rate_limited() {
    let (client, _received) = client(Some(2)).await;
    assert!(send(&client, VALID).await);
    assert!(send(&client, VALID).await);
    assert!(!send(&client, VALID).await);
}

/// The only recipient is the configured one, whatever the visitor types
#[rocket::async_test]
async fn visitors_cannot_add_recipients() {
    let (client, mut received) = client(None).await;
    let injection = "%0D%0ABcc%3A%20victim%40example.net%0D%0A";
    let fields = VALID
        .replace("first-name=Jo", &format!("first-name=Jo{injection}"))
        .replace("example.org", &format!("example.org{injection}"))
        .replace(
            "message=Bonjour",
            "message=Bonjour%0D%0A.%0D%0ARCPT%20TO%3A%3Cvictim%40example.net%3E",
        );
    assert!(send(&client, &format!("{fields}&to=victim%40example.net")).await);

    let mut lines = vec![];
    while let Ok(line) = received.try_recv() {
        lines.push(line);
    }
    let data = lines.iter().position(|line| line == "DATA").unwrap();
    let recipients: Vec<_> = lines[..data]
        .iter()
        .filter(|line| line.starts_with("RCPT"))
        .collect();
    assert_eq!(recipients, ["RCPT TO:<owner@example.com>"]);

    let end = data + lines[data..].iter().position(String::is_empty).unwrap();
    let headers = &lines[data..end];
    assert!(!headers
        .iter()
        .any(|line| line.to_lowercase().starts_with("bcc")));
    // The message content cannot end the DATA phase early
    assert_eq!(lines.iter().filter(|line| *line == ".").count(), 1);
    assert_eq!(lines.last().unwrap(), ".");
}
