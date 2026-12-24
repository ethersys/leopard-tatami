# **loutre_hublot**
_Contact form mailing API_

**loutre_hublot** is a small microservice that exposes a `/contact` endpoint where a form can point to. Sending a request to the endpoint will cause an e-mail to be sent to a configured e-mail mailbox. It is intended to be used as a backend for a contact form in a static website, as it doesn't require the referring page to include dynamic content.

## Usage

  * Compile **loutre_hublot**
  * Set the following environment variables (`.env`s are loaded):
    ```bash
    LH_SERVER=mail.example.com
    LH_NAME="Sender's displayed name" # optional, defaults to "LoutreHublot"
    LH_FROM=loutre-hublot@example.com
    LH_USER=loutre-hublot@example.com # optional, defaults to LH_FROM
    LH_PASSWORD=hunter2
    
    LH_TO=myself@example.com
    
    # kinda optional
    LH_ERROR_MESSAGE="An error occurred, you can try to contact me at myself@example.com"
    LH_REDIRECT=https://example.com/#success

    # anti-spam token (all optional)
    LH_TOKEN_SECRET=some-long-random-string # defaults to a random secret regenerated at each start
    LH_TOKEN_MIN_DELAY=3 # seconds between fetching the token and submitting, defaults to 3
    LH_TOKEN_MAX_AGE=14400 # seconds, defaults to 4 hours
    LH_ALLOWED_ORIGIN=https://example.com # CORS origin for /contact/token, defaults to *

    # anti-spam checks (all optional, each one is disabled when its variable is missing)
    LH_FORM_ORIGINS=https://example.com,https://www.example.com # accepted Origin headers
    LH_EXPECTED_SUBJECT="Contact from the website" # exact `subject`; `last-name` must then be empty
    LH_REQUIRE_CONSENT=true # requires privacy-consent=accepted
    LH_RATE_LIMIT_PER_HOUR=5 # per IP (/64 for IPv6)
    ```
  * Start **loutre_hublot** as a daemon (using systemd, screen, tmux or anything you prefer over these)
      * You can create a [`Rocket.toml`](https://rocket.rs/v0.4/guide/configuration/#rockettoml) file to configure the port amongst other things
  * Configure your reverse proxy to forward `/contact*` to **loutre_hublot**s endpoint
  * In your contact form, use `/contact` as the action, and set the method to POST. Use the following field names:
      * `first-name`
      * `last-name`
      * `email`
      * `subject`
      * `message`
      * `website-ref`: honeypot, must stay empty (hide it with CSS). `company`, its former name, is still checked.
      * `privacy-consent`: `accepted`, see `LH_REQUIRE_CONSENT`
      * `token`: anti-spam token, fetched with `GET /contact/token` once the page is loaded and copied into a hidden field. Submissions without a valid token, sent less than `LH_TOKEN_MIN_DELAY` seconds after fetching it or with an expired token are rejected. A token can only be used once: fetch a new one after each submission.

## Privacy

IP addresses are only used by the rate limit. They are kept in memory for one hour at most, never logged by **loutre_hublot** nor written to disk. The IP is read from the `X-Real-IP` header ([`ip_header`](https://rocket.rs/guide/v0.5/configuration/)): the reverse proxy must overwrite it, otherwise it can be spoofed. Without this header, the rate limit does not apply.

## Upcoming features (or not)

  * Simple built-in captcha
