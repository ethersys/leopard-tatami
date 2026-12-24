//! Anti-spam checks. Everything is kept in memory only: nothing is written to disk or logged
//! about the sender, and a restart forgets everything.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;
use std::convert::TryInto;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often expired IPs and tokens must be purged
pub const PURGE_INTERVAL: Duration = Duration::from_secs(60);
/// One hour minus the purge interval, so that no IP is ever kept for more than an hour
const RATE_WINDOW_SECS: u64 = 3600 - PURGE_INTERVAL.as_secs();

const NONCE_LEN: usize = 16;
type Nonce = [u8; NONCE_LEN];

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Anti-spam token: `<unix timestamp>.<hex nonce>.<hex HMAC-SHA256 of both>`.
/// The page fetches one before the form is filled, and a submission is only
/// accepted if its token is authentic, at least `min_delay` old and at most
/// `max_age` old. Bots posting directly to `/contact` have no valid token.
pub struct TokenSigner {
    pub secret: Vec<u8>,
    pub min_delay: Duration,
    pub max_age: Duration,
}

/// Identifies an authentic token, whatever the way it was spelled
#[derive(Debug)]
pub struct ValidToken {
    nonce: Nonce,
    expires_at: u64,
}

impl TokenSigner {
    fn mac(&self, timestamp: u64, nonce: &Nonce) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).unwrap();
        mac.update(&timestamp.to_be_bytes());
        mac.update(nonce);
        mac
    }

    pub fn issue(&self, now: u64) -> String {
        let mut nonce = [0; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let signature = self.mac(now, &nonce).finalize().into_bytes();
        format!("{now}.{}.{}", encode_hex(&nonce), encode_hex(&signature))
    }

    pub fn check(&self, token: &str, now: u64) -> Result<ValidToken, &'static str> {
        const MALFORMED: &str = "malformed token";
        let mut parts = token.splitn(3, '.');
        let mut part = || parts.next().ok_or(MALFORMED);
        let timestamp: u64 = part()?.parse().map_err(|_| MALFORMED)?;
        let nonce = decode_hex(part()?).ok_or(MALFORMED)?;
        let nonce: Nonce = nonce.try_into().map_err(|_| MALFORMED)?;
        let signature = decode_hex(part()?).ok_or(MALFORMED)?;
        self.mac(timestamp, &nonce)
            .verify_slice(&signature)
            .map_err(|_| "invalid token signature")?;

        let age = now.saturating_sub(timestamp);
        if age < self.min_delay.as_secs() {
            return Err("form submitted too fast");
        }
        if age > self.max_age.as_secs() {
            return Err("token expired");
        }
        Ok(ValidToken {
            nonce,
            expires_at: timestamp + self.max_age.as_secs(),
        })
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// Remembers the tokens already used, until they expire
#[derive(Default)]
pub struct UsedTokens(Mutex<HashMap<Nonce, u64>>);

impl UsedTokens {
    /// Returns `false` if the token was already used
    pub fn consume(&self, token: &ValidToken) -> bool {
        self.0
            .lock()
            .unwrap()
            .insert(token.nonce, token.expires_at)
            .is_none()
    }

    pub fn purge(&self, now: u64) {
        self.0
            .lock()
            .unwrap()
            .retain(|_, expires_at| *expires_at >= now);
    }
}

/// Limits the number of submissions per IP over a sliding window of about one hour
pub struct RateLimiter {
    limit: usize,
    hits: Mutex<HashMap<IpAddr, Vec<u64>>>,
}

impl RateLimiter {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            hits: Mutex::default(),
        }
    }

    /// An unknown or local address is never limited: it would be shared by every visitor
    pub fn allow(&self, ip: Option<IpAddr>, now: u64) -> bool {
        let Some(key) = ip.and_then(rate_key) else {
            return true;
        };
        let mut hits = self.hits.lock().unwrap();
        let hits = hits.entry(key).or_default();
        hits.retain(|hit| is_recent(*hit, now));
        if hits.len() >= self.limit {
            return false;
        }
        hits.push(now);
        true
    }

    pub fn purge(&self, now: u64) {
        self.hits.lock().unwrap().retain(|_, hits| {
            hits.retain(|hit| is_recent(*hit, now));
            !hits.is_empty()
        });
    }
}

fn is_recent(hit: u64, now: u64) -> bool {
    now.saturating_sub(hit) < RATE_WINDOW_SECS
}

/// IPv6 addresses are grouped by /64, which is what a single subscriber usually gets
fn rate_key(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) if ip.is_loopback() || ip.is_private() || ip.is_unspecified() => None,
        IpAddr::V6(ip) if ip.is_loopback() || ip.is_unspecified() => None,
        IpAddr::V6(ip) => Some(Ipv6Addr::from(u128::from(ip) >> 64 << 64).into()),
        ip => Some(ip),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> TokenSigner {
        TokenSigner {
            secret: b"secret".to_vec(),
            min_delay: Duration::from_secs(3),
            max_age: Duration::from_secs(100),
        }
    }

    fn ip(ip: &str) -> Option<IpAddr> {
        Some(ip.parse().unwrap())
    }

    #[test]
    fn token_age_is_enforced() {
        let token = signer().issue(1000);
        assert_eq!(
            signer().check(&token, 1002).unwrap_err(),
            "form submitted too fast"
        );
        assert!(signer().check(&token, 1003).is_ok());
        assert!(signer().check(&token, 1100).is_ok());
        assert_eq!(signer().check(&token, 1101).unwrap_err(), "token expired");
    }

    #[test]
    fn forged_or_malformed_tokens_are_rejected() {
        let token = signer().issue(1000);
        let forged = token.replacen("1000", "1001", 1);
        assert_eq!(
            signer().check(&forged, 1010).unwrap_err(),
            "invalid token signature"
        );
        for token in ["", "1000", "1000.ab", "1000.ab.cd", "x.y.z", "1000.é.é"] {
            assert_eq!(signer().check(token, 1010).unwrap_err(), "malformed token");
        }
    }

    #[test]
    fn tokens_issued_in_the_same_second_differ() {
        assert_ne!(signer().issue(1000), signer().issue(1000));
    }

    #[test]
    fn a_token_is_used_once_even_respelled() {
        let used = UsedTokens::default();
        let token = signer().issue(1000);
        assert!(used.consume(&signer().check(&token, 1010).unwrap()));
        let respelled = token.to_uppercase();
        assert!(!used.consume(&signer().check(&respelled, 1010).unwrap()));

        used.purge(1100);
        assert_eq!(used.0.lock().unwrap().len(), 1);
        used.purge(1101);
        assert!(used.0.lock().unwrap().is_empty());
    }

    #[test]
    fn rate_limit_applies_per_ip() {
        let limiter = RateLimiter::new(2);
        assert!(limiter.allow(ip("203.0.113.1"), 0));
        assert!(limiter.allow(ip("203.0.113.1"), 1));
        assert!(!limiter.allow(ip("203.0.113.1"), 2));
        assert!(limiter.allow(ip("203.0.113.2"), 2));
        assert!(limiter.allow(ip("203.0.113.1"), 3600));
    }

    #[test]
    fn ipv6_is_limited_per_64() {
        let limiter = RateLimiter::new(1);
        assert!(limiter.allow(ip("2001:db8:0:1::1"), 0));
        assert!(!limiter.allow(ip("2001:db8:0:1:ffff::2"), 0));
        assert!(limiter.allow(ip("2001:db8:0:2::1"), 0));
    }

    #[test]
    fn unknown_and_local_addresses_are_not_limited() {
        let limiter = RateLimiter::new(1);
        for address in [None, ip("127.0.0.1"), ip("::1"), ip("10.0.0.1")] {
            assert!(limiter.allow(address, 0));
            assert!(limiter.allow(address, 0));
        }
        assert!(limiter.hits.lock().unwrap().is_empty());
    }

    #[test]
    fn no_ip_is_kept_more_than_an_hour() {
        let limiter = RateLimiter::new(5);
        limiter.allow(ip("203.0.113.1"), 0);
        // Worst case: the last purge before the hour is up
        limiter.purge(3600 - PURGE_INTERVAL.as_secs());
        assert!(limiter.hits.lock().unwrap().is_empty());
    }
}
