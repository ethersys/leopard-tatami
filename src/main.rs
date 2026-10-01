#[macro_use]
extern crate log;

use hmac::{Hmac, Mac};
use lettre::message::header;
use lettre::message::header::ContentType;
use lettre::message::header::MessageId;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{AsyncTransport, Message};
use rand::RngCore;
use rocket::form::Form;
use rocket::http::Header;
use rocket::response::Redirect;
use rocket::{get, post, routes, FromForm, Responder, State};
use sha2::Sha256;
use std::fmt::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

type AsyncSmtpTransport = lettre::AsyncSmtpTransport<lettre::Tokio1Executor>;
type AsyncFileTransport = lettre::AsyncFileTransport<lettre::Tokio1Executor>;

struct Mailer {
    pub from: Mailbox,
    pub to: Mailbox,

    pub transport: AsyncSmtpTransport,
    pub transport_fallback: AsyncFileTransport,

    pub server_host: &'static str,
    pub error_message: &'static str,
    pub redirect_to: &'static str,
}

/// Anti-spam token: `<unix timestamp>.<hex HMAC-SHA256 of the timestamp>`.
/// The page fetches one before the form is filled, and a submission is only
/// accepted if its token is authentic, at least `min_delay` old and at most
/// `max_age` old. Bots posting directly to `/contact` have no valid token.
struct TokenSigner {
    pub secret: Vec<u8>,
    pub min_delay: Duration,
    pub max_age: Duration,
    pub allowed_origin: &'static str,
}

impl TokenSigner {
    fn mac(&self, timestamp: u64) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).unwrap();
        mac.update(timestamp.to_string().as_bytes());
        mac
    }

    fn issue(&self) -> String {
        let timestamp = now();
        let mut token = format!("{timestamp}.");
        for byte in self.mac(timestamp).finalize().into_bytes() {
            let _ = write!(token, "{byte:02x}");
        }
        token
    }

    fn check(&self, token: &str) -> Result<(), &'static str> {
        let (timestamp, signature) = token.split_once('.').ok_or("malformed token")?;
        let timestamp: u64 = timestamp.parse().map_err(|_| "malformed token")?;
        let signature = decode_hex(signature).ok_or("malformed token")?;
        self.mac(timestamp)
            .verify_slice(&signature)
            .map_err(|_| "invalid token signature")?;

        let age = now().saturating_sub(timestamp);
        if age < self.min_delay.as_secs() {
            return Err("form submitted too fast");
        }
        if age > self.max_age.as_secs() {
            return Err("token expired");
        }
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

#[derive(Responder)]
struct TokenResponse {
    token: String,
    allow_origin: Header<'static>,
    cache_control: Header<'static>,
}

#[get("/contact/token")]
fn token(signer: &State<TokenSigner>) -> TokenResponse {
    TokenResponse {
        token: signer.issue(),
        allow_origin: Header::new("Access-Control-Allow-Origin", signer.allowed_origin),
        cache_control: Header::new("Cache-Control", "no-store"),
    }
}

#[derive(FromForm)]
struct ContactForm {
    #[field(name = "first-name")]
    first_name: String,
    #[field(name = "last-name")]
    last_name: String,
    email: String,
    subject: String,
    message: String,
    // 🕵️ Honeypot field — should stay empty
    company: Option<String>,
    // Anti-spam token obtained from `/contact/token`
    token: Option<String>,
}

#[post("/contact", data = "<form>")]
async fn contact(
    form: Form<ContactForm>,
    mailer: &State<Mailer>,
    signer: &State<TokenSigner>,
) -> Result<Redirect, &'static str> {
    let ContactForm {
        first_name,
        last_name,
        email,
        subject,
        message,
        company,
        token,
    } = form.into_inner();

    // 🛡️ Honeypot check: if filled, it's likely a bot
    if let Some(ref trap) = company {
        if !trap.trim().is_empty() {
            warn!("Honeypot field 'company' filled → spam detected");
            return Err("You cant do that");
        }
    }

    if let Err(reason) = signer.check(token.as_deref().unwrap_or_default()) {
        warn!("Anti-spam token rejected ({reason}) → spam detected");
        return Err(mailer.error_message);
    }

    let message_uuid = Uuid::new_v4();
    let message_id = format!("<{message_uuid}@{}>", mailer.server_host);

    let email = Message::builder()
        .from(mailer.from.clone())
        .to(mailer.to.clone())
        .subject(format!("{first_name} {last_name} <{email}> – {subject}"))
        .header(ContentType::TEXT_PLAIN)
        .header(header::MIME_VERSION_1_0)
        .header(MessageId::from(message_id))
        .body(message)
        .unwrap();

    let time = Instant::now();
    match mailer.transport.send(email.clone()).await {
        Ok(_) => {
            info!("e-mail took {:?} to send", time.elapsed());
            Ok(Redirect::to(mailer.redirect_to))
        }
        Err(err) => {
            error!("couldn't send e-mail: {:?}", err);
            error!(
                "  attempting to save e-mail as file: {:?}",
                mailer.transport_fallback.send(email).await,
            );
            Err(mailer.error_message)
        }
    }
}

// Rocket is launched and dropped inside the tokio runtime: the SMTP connection pool
// needs a running reactor when it is dropped, otherwise shutting down panics
#[rocket::main]
async fn main() -> Result<(), Box<rocket::Error>> {
    let _rocket = build().await.launch().await.map_err(Box::new)?;
    Ok(())
}

// The `async` is required to build the SMTP transport inside a tokio reactor
#[allow(clippy::unused_async)]
async fn build() -> rocket::Rocket<rocket::Build> {
    let _ = dotenvy::dotenv();

    let from = std::env::var("LH_FROM").unwrap();
    let from_name = std::env::var("LH_NAME").unwrap_or("LoutreHublot".to_string());
    let from_addr = from.parse().unwrap();

    let credentials = Credentials::new(
        std::env::var("LH_USER").unwrap_or(from),
        std::env::var("LH_PASSWORD").unwrap(),
    );

    let server_host = match std::env::var("LH_SERVER") {
        Ok(server_host) => Box::leak(server_host.into_boxed_str()),
        Err(_) => panic!("Missing LH_SERVER variable"),
    };

    let transport = AsyncSmtpTransport::relay(server_host)
        .unwrap()
        .authentication(vec![Mechanism::Plain])
        .credentials(credentials)
        .build();

    let error_message = match std::env::var("LH_ERROR_MESSAGE") {
        Ok(error_message) => Box::leak(error_message.into_boxed_str()),
        Err(_) => "An error occurred while sending the form.",
    };

    let redirect_to = match std::env::var("LH_REDIRECT") {
        Ok(redirect) => Box::leak(redirect.into_boxed_str()),
        Err(_) => "/",
    };

    let mailer = Mailer {
        from: Mailbox::new(Some(from_name), from_addr),
        to: Mailbox::new(None, std::env::var("LH_TO").unwrap().parse().unwrap()),

        transport,
        transport_fallback: AsyncFileTransport::new("."),

        server_host,
        error_message,
        redirect_to,
    };

    // A random secret is fine, but tokens issued before a restart become invalid
    let secret = match std::env::var("LH_TOKEN_SECRET") {
        Ok(secret) => secret.into_bytes(),
        Err(_) => {
            let mut secret = vec![0; 32];
            rand::thread_rng().fill_bytes(&mut secret);
            secret
        }
    };

    let duration_var = |name: &str, default: u64| {
        Duration::from_secs(
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default),
        )
    };

    // The token is not a secret (anyone can fetch one), CORS only keeps browsers tidy
    let allowed_origin = match std::env::var("LH_ALLOWED_ORIGIN") {
        Ok(origin) => Box::leak(origin.into_boxed_str()),
        Err(_) => "*",
    };

    let signer = TokenSigner {
        secret,
        min_delay: duration_var("LH_TOKEN_MIN_DELAY", 3),
        max_age: duration_var("LH_TOKEN_MAX_AGE", 4 * 3600),
        allowed_origin,
    };

    rocket::build()
        .manage(mailer)
        .manage(signer)
        .mount("/", routes![contact, token])
}
