#[macro_use]
extern crate log;

mod antispam;

use antispam::{now, RateLimiter, TokenSigner, UsedTokens, PURGE_INTERVAL};
use lettre::message::header;
use lettre::message::header::ContentType;
use lettre::message::header::MessageId;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{AsyncTransport, Message};
use rand::RngCore;
use rocket::fairing::AdHoc;
use rocket::form::Form;
use rocket::http::Header;
use rocket::request::{FromRequest, Outcome};
use rocket::response::Redirect;
use rocket::{get, post, routes, FromForm, Request, Responder, State};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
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

/// Every anti-spam check; the optional ones are disabled when not configured
struct AntiSpam {
    pub signer: TokenSigner,
    pub used_tokens: UsedTokens,
    pub rate_limiter: Option<RateLimiter>,
    pub allowed_origin: &'static str,
    pub form_origins: Option<Vec<String>>,
    pub expected_subject: Option<String>,
    pub require_consent: bool,
}

impl AntiSpam {
    fn check(&self, form: &ContactForm, sender: &Sender) -> Result<(), &'static str> {
        // Fields hidden from humans: if filled, it's likely a bot
        let is_filled = |trap: &Option<String>| trap.as_ref().is_some_and(|t| !t.trim().is_empty());
        if is_filled(&form.website_ref) || is_filled(&form.company) {
            return Err("honeypot field filled");
        }

        if let Some(subject) = &self.expected_subject {
            if form.subject != *subject || !form.last_name.is_empty() {
                return Err("fixed fields altered");
            }
        }
        if self.require_consent && form.privacy_consent.as_deref() != Some("accepted") {
            return Err("missing consent");
        }
        if let Some(origins) = &self.form_origins {
            if !sender.origin.as_ref().is_some_and(|o| origins.contains(o)) {
                return Err("unexpected origin");
            }
        }

        let now = now();
        let token = self
            .signer
            .check(form.token.as_deref().unwrap_or_default(), now)?;
        if let Some(limiter) = &self.rate_limiter {
            if !limiter.allow(sender.ip, now) {
                return Err("too many submissions");
            }
        }
        if !self.used_tokens.consume(&token) {
            return Err("token already used");
        }
        Ok(())
    }

    fn purge(&self) {
        let now = now();
        self.used_tokens.purge(now);
        if let Some(limiter) = &self.rate_limiter {
            limiter.purge(now);
        }
    }
}

struct Sender {
    /// From the header set by the reverse proxy (`ip_header`, `X-Real-IP` by default)
    ip: Option<IpAddr>,
    origin: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Sender {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self {
            ip: request.real_ip(),
            origin: request.headers().get_one("Origin").map(str::to_string),
        })
    }
}

#[derive(Responder)]
struct TokenResponse {
    token: String,
    allow_origin: Header<'static>,
    cache_control: Header<'static>,
}

#[get("/contact/token")]
fn token(antispam: &State<Arc<AntiSpam>>) -> TokenResponse {
    TokenResponse {
        token: antispam.signer.issue(now()),
        allow_origin: Header::new("Access-Control-Allow-Origin", antispam.allowed_origin),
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
    #[field(name = "website-ref")]
    website_ref: Option<String>,
    // Former honeypot, to be removed once no cached page uses it anymore
    company: Option<String>,
    #[field(name = "privacy-consent")]
    privacy_consent: Option<String>,
    // Anti-spam token obtained from `/contact/token`
    token: Option<String>,
}

#[post("/contact", data = "<form>")]
async fn contact(
    form: Form<ContactForm>,
    mailer: &State<Mailer>,
    antispam: &State<Arc<AntiSpam>>,
    sender: Sender,
) -> Result<Redirect, &'static str> {
    if let Err(reason) = antispam.check(&form, &sender) {
        warn!("Submission rejected ({reason}) → spam detected");
        return Err(mailer.error_message);
    }

    let ContactForm {
        first_name,
        last_name,
        email,
        subject,
        message,
        ..
    } = form.into_inner();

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

    let antispam = AntiSpam {
        signer: TokenSigner {
            secret,
            min_delay: duration_var("LH_TOKEN_MIN_DELAY", 3),
            max_age: duration_var("LH_TOKEN_MAX_AGE", 4 * 3600),
        },
        used_tokens: UsedTokens::default(),
        rate_limiter: std::env::var("LH_RATE_LIMIT_PER_HOUR").ok().map(|limit| {
            RateLimiter::new(
                limit
                    .parse()
                    .expect("LH_RATE_LIMIT_PER_HOUR must be a number"),
            )
        }),
        allowed_origin,
        form_origins: std::env::var("LH_FORM_ORIGINS").ok().map(|origins| {
            origins
                .split(',')
                .map(|origin| origin.trim().to_string())
                .collect()
        }),
        expected_subject: std::env::var("LH_EXPECTED_SUBJECT").ok(),
        require_consent: std::env::var("LH_REQUIRE_CONSENT").is_ok_and(|v| v == "true"),
    };

    mount(rocket::build(), mailer, antispam)
}

fn mount(
    rocket: rocket::Rocket<rocket::Build>,
    mailer: Mailer,
    antispam: AntiSpam,
) -> rocket::Rocket<rocket::Build> {
    let antispam = Arc::new(antispam);
    let to_purge = antispam.clone();

    rocket
        .manage(mailer)
        .manage(antispam)
        .mount("/", routes![contact, token])
        .attach(AdHoc::on_liftoff("Anti-spam purge", |_| {
            Box::pin(async move {
                rocket::tokio::spawn(async move {
                    let mut interval = rocket::tokio::time::interval(PURGE_INTERVAL);
                    loop {
                        interval.tick().await;
                        to_purge.purge();
                    }
                });
            })
        }))
}

#[cfg(test)]
mod tests;
