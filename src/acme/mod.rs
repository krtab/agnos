//! A minimal ACME client ([RFC 8555]), implementing only what agnos needs:
//! accounts, orders, DNS-01 challenges and certificate issuance.
//!
//! The module is independent from the rest of agnos.
//!
//! # ACME in a nutshell
//!
//! ACME is the protocol with which a client proves to a certificate authority
//! (CA), such as Let's Encrypt, that it controls domain names, and obtains
//! certificates for them. Obtaining a certificate goes through these steps:
//!
//! 1. **Directory.** The server publishes, at a well-known URL, a JSON object
//!    listing the URLs of its endpoints: `newNonce`, `newAccount`, `newOrder`.
//!    See [`Directory::new`].
//! 2. **Account.** Every request is signed with an account key. The request
//!    to `newAccount` holds the public key, and the server answers with the
//!    URL of the account, which identifies the key in all later requests.
//!    Asking for an account with a key that already has one returns it, so
//!    accounts are never stored locally: the key is the account. See
//!    [`Account::new`].
//! 3. **Order.** The client asks for a certificate for a set of identifiers,
//!    here domain names. The order lists one authorization per domain name,
//!    and the URL to finalize it. See [`Account::new_order`].
//! 4. **Authorizations and challenges.** An authorization is the proof that
//!    the account controls a domain name. The server offers several
//!    challenges to obtain it; agnos uses DNS-01: publish a TXT record,
//!    derived from the token of the challenge and the account key, at
//!    `_acme-challenge.<domain>`, then tell the server that the challenge is
//!    ready. The server looks the record up, and the authorization becomes
//!    valid. An authorization still valid from an earlier order is reused
//!    without a new challenge. See [`Account::dns_value`] and
//!    [`Account::validate`].
//! 5. **Finalization.** Once all its authorizations are valid, the order is
//!    ready. The client sends a certificate signing request (CSR) for the
//!    domain names, signed with the private key of the certificate, which
//!    never leaves the client. The server then issues the certificate. See
//!    [`Order::wait_ready`] and [`Order::finalize`].
//! 6. **Download.** The order then points to the certificate chain, which is
//!    downloaded. See [`Order::certificate`].
//!
//! Some mechanisms apply to all requests:
//!
//! - **Signed POSTs.** All requests but the ones to the directory and to
//!   `newNonce` are POSTs whose body is signed with the account key (see the
//!   `jws` module). Even reading an object is a POST, with an empty payload
//!   ("POST-as-GET"), so that every request is authenticated.
//! - **Nonces.** Each signed request carries a nonce, a single-use value from
//!   the server that prevents replaying requests. Every response holds a new
//!   one in its `Replay-Nonce` header, kept for the next request; `newNonce`
//!   provides one when none is at hand. The server may reject a nonce with a
//!   `badNonce` error, in which case the request is retried with a new one.
//! - **Errors.** Failed requests return a "problem document": a JSON object
//!   with an error type (a URN such as `urn:ietf:params:acme:error:badNonce`)
//!   and a human readable detail.
//! - **Polling.** Validating a challenge and issuing a certificate happen
//!   asynchronously: the client polls the authorization or order until its
//!   status changes, waiting as long as the server asks with `Retry-After`
//!   headers. See [`Polling`] and [`Status`].
//!
//! [RFC 8555]: https://www.rfc-editor.org/rfc/rfc8555

mod csr;
mod jws;
mod types;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use reqwest::header::{HeaderMap, CONTENT_TYPE, LOCATION, RETRY_AFTER};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::time::Instant;

use jws::{b64, AccountKey};
pub use types::{Authorization, Identifier, Status};
use types::{DirectoryUrls, OrderState, Problem};

/// How many times a request rejected because of a bad nonce is retried with
/// a new one. RFC 8555 (section 6.5) expects clients to retry, and servers
/// such as Pebble reject a fraction of valid nonces to check that they do.
const BAD_NONCE_RETRIES: usize = 5;

/// How many times a request is retried when the server is overloaded or
/// rate limits it (HTTP 503 or 429), if it asks to retry soon enough.
const BUSY_RETRIES: usize = 3;

/// Longest `Retry-After` delay after which a failed request is retried.
/// Longer ones, e.g. from Let's Encrypt's rate limits, which last hours, make
/// the request fail instead.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Maximum length of a non-JSON error body included in error messages.
const MAX_ERROR_BODY: usize = 500;

/// Cap of the durations used to compute deadlines, so that they cannot
/// overflow: as good as forever.
const FOREVER: Duration = Duration::from_secs(365 * 24 * 3600);

/// How to poll the ACME server while waiting for it to do something.
#[derive(Debug, Clone, Copy)]
pub struct Polling {
    /// Time between two polls, unless the server asks to wait longer
    pub interval: Duration,
    /// Time after which to give up
    pub timeout: Duration,
}

/// An ACME server, identified by its directory URL.
pub struct Directory {
    http: reqwest::Client,
    urls: DirectoryUrls,
    /// Unused nonces returned by the server
    nonces: Mutex<Vec<String>>,
}

impl Directory {
    /// Fetch the directory at `url`, using `http` for all requests to the
    /// server.
    pub async fn new(http: reqwest::Client, url: &str) -> anyhow::Result<Arc<Self>> {
        let urls = async { parse_json(http.get(url).send().await?.error_for_status()?).await }
            .await
            .with_context(|| format!("Fetching the ACME directory at {url}"))?;
        Ok(Arc::new(Self {
            http,
            urls,
            nonces: Mutex::new(Vec::new()),
        }))
    }

    fn store_nonce(&self, nonce: Option<String>) {
        if let Some(nonce) = nonce {
            self.nonces.lock().unwrap().push(nonce);
        }
    }

    async fn nonce(&self) -> anyhow::Result<String> {
        if let Some(nonce) = self.nonces.lock().unwrap().pop() {
            return Ok(nonce);
        }
        let rsp = self
            .http
            .head(&self.urls.new_nonce)
            .send()
            .await?
            .error_for_status()?;
        replay_nonce(rsp.headers())
            .ok_or_else(|| anyhow!("No Replay-Nonce header in the newNonce response"))
    }

    /// Send a request signed with `key` to `url` (RFC 8555, section 6.2).
    ///
    /// The request is retried with a new nonce when the server rejects the
    /// one used, and after the delay asked by the server when it is
    /// overloaded or rate limits it, if that delay is short.
    ///
    /// Returns the response if successful, and the [`Problem`] reported by
    /// the server otherwise.
    async fn post(
        &self,
        key: &AccountKey,
        kid: Option<&str>,
        url: &str,
        payload: Option<&Value>,
    ) -> anyhow::Result<reqwest::Response> {
        let mut bad_nonces = 0;
        let mut busy_retries = 0;
        // A nonce to use instead of one from the pool, for retries.
        let mut retry_nonce = None;
        loop {
            let nonce = match retry_nonce.take() {
                Some(nonce) => nonce,
                None => self.nonce().await?,
            };
            let body = key.jws(kid, &nonce, url, payload)?;
            tracing::trace!("POST {url}");
            let rsp = self
                .http
                .post(url)
                .header(CONTENT_TYPE, "application/jose+json")
                .body(body.to_string())
                .send()
                .await?;
            let fresh_nonce = replay_nonce(rsp.headers());
            let status = rsp.status();
            if status.is_success() {
                self.store_nonce(fresh_nonce);
                return Ok(rsp);
            }
            let retry_after = retry_after(rsp.headers());
            let problem = parse_problem(status, &rsp.bytes().await?);
            if problem.kind == Problem::BAD_NONCE && bad_nonces < BAD_NONCE_RETRIES {
                tracing::debug!("Nonce rejected by the ACME server, retrying with a new one.");
                bad_nonces += 1;
                // Retry with the nonce of this very response: one from the
                // pool may be as stale as the rejected one.
                retry_nonce = fresh_nonce;
                continue;
            }
            let busy = matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
            );
            let retry_delay = retry_after
                .filter(|&delay| busy && busy_retries < BUSY_RETRIES && delay <= MAX_RETRY_AFTER);
            if let Some(delay) = retry_delay {
                tracing::info!(
                    "ACME server busy ({problem}), retrying in {}s.",
                    delay.as_secs()
                );
                busy_retries += 1;
                tokio::time::sleep(delay).await;
                retry_nonce = fresh_nonce;
                continue;
            }
            self.store_nonce(fresh_nonce);
            let mut err = anyhow::Error::new(problem).context(format!("ACME request to {url}"));
            if let Some(delay) = retry_after {
                err = err.context(format!(
                    "The ACME server asks to retry in {}s",
                    delay.as_secs()
                ));
            }
            return Err(err);
        }
    }
}

/// The nonce returned in a response, to sign the next request with.
fn replay_nonce(headers: &HeaderMap) -> Option<String> {
    headers
        .get("Replay-Nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// The delay asked by the server before the next request, from the
/// `Retry-After` header, which holds either a number of seconds or a date
/// (RFC 9110, section 10.2.3).
fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    parse_retry_after(headers.get(RETRY_AFTER)?.to_str().ok()?, SystemTime::now())
}

fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

/// The error of an HTTP response with status `status` and body `body`: the
/// problem document it holds (RFC 8555, section 6.7), or a description of
/// the response if it holds none, e.g. when it comes from a proxy.
fn parse_problem(status: StatusCode, body: &[u8]) -> Problem {
    match serde_json::from_slice::<Problem>(body) {
        Ok(problem) if !problem.kind.is_empty() || problem.detail.is_some() => problem,
        _ => Problem {
            detail: Some(format!(
                "HTTP status {status}: {}",
                truncate(String::from_utf8_lossy(body).trim(), MAX_ERROR_BODY)
            )),
            ..Problem::default()
        },
    }
}

/// `s`, cut to at most `max` bytes, on a character boundary.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// The set of `domains`, lowercased as domain names are case-insensitive.
fn domain_set<'a>(domains: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    domains
        .into_iter()
        .map(|d| d.to_ascii_lowercase())
        .collect()
}

/// Deserialize the JSON body of `rsp`.
async fn parse_json<T: DeserializeOwned>(rsp: reqwest::Response) -> anyhow::Result<T> {
    let url = rsp.url().clone();
    let body = rsp.bytes().await?;
    serde_json::from_slice(&body).with_context(|| format!("Parsing the response from {url}"))
}

/// The `Location` header of `rsp`, the URL of the object it created.
fn location(rsp: &reqwest::Response) -> anyhow::Result<String> {
    rsp.headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("No Location header in the response from {}", rsp.url()))
}

/// Repeatedly wait and `fetch` a value, until it is no longer `pending`.
///
/// Each wait is the polling interval, or longer if the server asks so with
/// a `Retry-After` header (RFC 8555, sections 7.4 and 7.5.1). The first wait
/// honors `retry_after`, taken from the response that started the polled
/// operation. The last fetch happens at the deadline, unless the server asks
/// to wait past it.
async fn poll<T>(
    polling: Polling,
    mut retry_after: Option<Duration>,
    mut fetch: impl AsyncFnMut() -> anyhow::Result<(T, Option<Duration>)>,
    pending: impl Fn(&T) -> bool,
) -> anyhow::Result<T> {
    let Polling { interval, timeout } = polling;
    let deadline = Instant::now() + timeout.min(FOREVER);
    loop {
        let delay = retry_after
            .map_or(interval, |r| r.max(interval))
            .min(FOREVER);
        let mut wake = Instant::now() + delay;
        let last = wake >= deadline;
        if last {
            if delay > interval {
                bail!(
                    "The ACME server asks to wait {}s, past the {}s timeout",
                    delay.as_secs(),
                    timeout.as_secs()
                )
            }
            wake = deadline;
        }
        tokio::time::sleep_until(wake).await;
        let (value, next_retry_after) = fetch().await?;
        retry_after = next_retry_after;
        if !pending(&value) {
            return Ok(value);
        }
        if last {
            bail!("Timed out after {}s", timeout.as_secs())
        }
    }
}

/// An ACME account.
pub struct Account {
    directory: Arc<Directory>,
    key: AccountKey,
    /// The account URL, used as key ID in requests
    url: String,
}

impl Account {
    /// Find the account of `key` on the server, or create it with the given
    /// `contact` URLs (e.g. "mailto:admin@example.org") if there is none,
    /// agreeing to the terms of service.
    ///
    /// The key can be an RSA, ECDSA P-256 or ECDSA P-384 key.
    pub async fn new(
        directory: Arc<Directory>,
        key: PKey<Private>,
        contact: Vec<String>,
    ) -> anyhow::Result<Arc<Self>> {
        let key = AccountKey::new(key)?;
        let payload = json!({
            "termsOfServiceAgreed": true,
            "contact": contact,
        });
        let rsp = directory
            .post(&key, None, &directory.urls.new_account, Some(&payload))
            .await?;
        let url = location(&rsp)?;
        Ok(Arc::new(Self {
            directory,
            key,
            url,
        }))
    }

    async fn post(&self, url: &str, payload: Option<&Value>) -> anyhow::Result<reqwest::Response> {
        self.directory
            .post(&self.key, Some(&self.url), url, payload)
            .await
    }

    /// Fetch the object at `url` with a POST-as-GET request, along with the
    /// delay the server asks to wait before fetching it again, if any.
    async fn get<T: DeserializeOwned>(&self, url: &str) -> anyhow::Result<(T, Option<Duration>)> {
        let rsp = self.post(url, None).await?;
        let retry_after = retry_after(rsp.headers());
        Ok((parse_json(rsp).await?, retry_after))
    }

    /// Ask the server for a certificate for `domains`.
    pub async fn new_order(self: &Arc<Self>, domains: &[String]) -> anyhow::Result<Order> {
        let identifiers: Vec<_> = domains
            .iter()
            .map(|d| json!({"type": "dns", "value": d}))
            .collect();
        let payload = json!({ "identifiers": identifiers });
        let rsp = self
            .post(&self.directory.urls.new_order, Some(&payload))
            .await?;
        let url = location(&rsp)?;
        let state: OrderState = parse_json(rsp).await?;
        // The server may normalize the domains, e.g. lowercase them, but must
        // not order another set of them.
        let ordered = domain_set(state.identifiers.iter().map(|id| &id.value));
        if ordered != domain_set(domains) {
            bail!("The ACME server created an order for other domains: {ordered:?}");
        }
        Ok(Order {
            account: self.clone(),
            url,
            state,
        })
    }

    async fn authorization(&self, url: &str) -> anyhow::Result<(Authorization, Option<Duration>)> {
        let (mut auth, retry_after): (Authorization, _) = self.get(url).await?;
        auth.url = url.to_owned();
        Ok((auth, retry_after))
    }

    /// The content of the TXT record for the DNS-01 challenge of `auth`.
    pub fn dns_value(&self, auth: &Authorization) -> anyhow::Result<String> {
        self.key.dns_value(&auth.dns_challenge()?.token)
    }

    /// Tell the server that the DNS-01 challenge of `auth` is ready to be
    /// validated, and wait for `auth` to be valid.
    pub async fn validate(&self, auth: &Authorization, polling: Polling) -> anyhow::Result<()> {
        let challenge = auth.dns_challenge()?;
        let rsp = self.post(&challenge.url, Some(&json!({}))).await?;
        let auth = poll(
            polling,
            retry_after(rsp.headers()),
            async || self.authorization(&auth.url).await,
            |auth| auth.status == Status::Pending,
        )
        .await?;
        if auth.status != Status::Valid {
            let errors: Vec<String> = auth
                .challenges
                .iter()
                .filter_map(|c| Some(format!("{} challenge: {}", c.kind, c.error.as_ref()?)))
                .collect();
            let errors = if errors.is_empty() {
                "no challenge error reported".to_owned()
            } else {
                errors.join("; ")
            };
            bail!("Authorization status is {:?}: {errors}", auth.status)
        }
        Ok(())
    }
}

/// An order for a certificate.
pub struct Order {
    account: Arc<Account>,
    url: String,
    state: OrderState,
}

impl Order {
    /// Fetch the authorizations of the order.
    pub async fn authorizations(&self) -> anyhow::Result<Vec<Authorization>> {
        let mut auths = Vec::with_capacity(self.state.authorizations.len());
        for url in &self.state.authorizations {
            auths.push(self.account.authorization(url).await?.0);
        }
        Ok(auths)
    }

    /// Poll the order while its status is one of `pending`, waiting first
    /// for `retry_after` if the server asked so.
    async fn wait_while(
        &mut self,
        pending: &[Status],
        retry_after: Option<Duration>,
        polling: Polling,
    ) -> anyhow::Result<()> {
        if pending.contains(&self.state.status) {
            self.state = poll(
                polling,
                retry_after,
                async || self.account.get(&self.url).await,
                |state: &OrderState| pending.contains(&state.status),
            )
            .await?;
        }
        Ok(())
    }

    fn check_status(&self, expected: Status) -> anyhow::Result<()> {
        if self.state.status != expected {
            match &self.state.error {
                Some(error) => bail!("Order status is {:?}: {error}", self.state.status),
                None => bail!("Order status is {:?}", self.state.status),
            }
        }
        Ok(())
    }

    /// Wait for the order to be ready to be finalized, once all its
    /// authorizations are valid.
    pub async fn wait_ready(&mut self, polling: Polling) -> anyhow::Result<()> {
        self.wait_while(&[Status::Pending], None, polling).await?;
        self.check_status(Status::Ready)
    }

    /// Request the certificate for the private key `pkey`, and wait for it
    /// to be issued.
    pub async fn finalize(&mut self, pkey: &PKey<Private>, polling: Polling) -> anyhow::Result<()> {
        // The domains of the order rather than the requested ones: the server
        // may have normalized them (e.g. lowercased or deduplicated).
        let csr = csr::gen_csr(pkey, &self.state.identifiers)?;
        let payload = json!({ "csr": b64(csr.to_der()?) });
        let rsp = self
            .account
            .post(&self.state.finalize, Some(&payload))
            .await?;
        let retry_after = retry_after(rsp.headers());
        self.state = parse_json(rsp).await?;
        // The order should now be processing, but a server lagging behind may
        // still report it as ready (or pending).
        let pending = [Status::Pending, Status::Ready, Status::Processing];
        self.wait_while(&pending, retry_after, polling).await?;
        self.check_status(Status::Valid)
    }

    /// Download the certificate chain, in PEM format, once the order is
    /// valid. `pkey` is the private key given to [`Order::finalize`].
    pub async fn certificate(&self, pkey: &PKey<Private>) -> anyhow::Result<Vec<u8>> {
        let url = self
            .state
            .certificate
            .as_ref()
            .ok_or_else(|| anyhow!("The order has no certificate"))?;
        let chain = self.account.post(url, None).await?.text().await?;
        let certs = X509::stack_from_pem(chain.as_bytes())
            .with_context(|| format!("Parsing the certificate chain downloaded from {url}"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| anyhow!("The certificate chain downloaded from {url} is empty"))?;
        if !leaf.public_key()?.public_eq(pkey) {
            bail!("The certificate downloaded from {url} is not for the key of the CSR");
        }
        // Serialize the parsed certificates, rather than writing whatever was
        // received to disk.
        let mut pem = Vec::new();
        for cert in certs {
            pem.extend(cert.to_pem()?);
        }
        Ok(pem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_seconds_and_date() {
        let now = httpdate::parse_http_date("Fri, 11 Dec 2026 10:00:00 GMT").unwrap();
        let parse = |v| parse_retry_after(v, now);
        assert_eq!(parse("120"), Some(Duration::from_secs(120)));
        assert_eq!(parse(" 7 "), Some(Duration::from_secs(7)));
        assert_eq!(
            parse("Fri, 11 Dec 2026 10:01:30 GMT"),
            Some(Duration::from_secs(90))
        );
        assert_eq!(parse("Fri, 11 Dec 2026 09:00:00 GMT"), Some(Duration::ZERO));
        assert_eq!(parse("soon"), None);
    }

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// Poll a value that is pending for the first `pending_fetches` fetches,
    /// the first wait being `first_retry_after`, and the server then asking
    /// each time to retry after `retry_after`. Returns the result and the
    /// times of the fetches, in seconds from the start.
    async fn poll_pending(
        interval: Duration,
        timeout: Duration,
        first_retry_after: Option<Duration>,
        retry_after: Option<Duration>,
        pending_fetches: usize,
    ) -> (anyhow::Result<usize>, Vec<u64>) {
        let start = Instant::now();
        let mut fetches = Vec::new();
        let res = poll(
            Polling { interval, timeout },
            first_retry_after,
            async || {
                fetches.push(start.elapsed().as_secs());
                Ok((fetches.len(), retry_after))
            },
            |&n| n <= pending_fetches,
        )
        .await;
        (res, fetches)
    }

    #[tokio::test(start_paused = true)]
    async fn poll_until_done() {
        let (res, fetches) = poll_pending(S(5), S(150), None, None, 2).await;
        assert_eq!(res.unwrap(), 3);
        assert_eq!(fetches, [5, 10, 15]);
    }

    #[tokio::test(start_paused = true)]
    async fn poll_last_fetch_at_deadline() {
        let (res, fetches) = poll_pending(S(5), S(12), None, None, usize::MAX).await;
        assert!(res.is_err());
        assert_eq!(fetches, [5, 10, 12]);
        // Even with a timeout shorter than the interval, the server is polled.
        let (res, fetches) = poll_pending(S(5), S(3), None, None, usize::MAX).await;
        assert!(res.is_err());
        assert_eq!(fetches, [3]);
    }

    #[tokio::test(start_paused = true)]
    async fn poll_honors_retry_after() {
        // Longer than the interval: waited.
        let (res, fetches) = poll_pending(S(5), S(150), Some(S(20)), Some(S(30)), 2).await;
        assert_eq!(res.unwrap(), 3);
        assert_eq!(fetches, [20, 50, 80]);
        // Shorter than the interval: the interval is waited.
        let (_, fetches) = poll_pending(S(5), S(150), Some(S(1)), Some(S(1)), 1).await;
        assert_eq!(fetches, [5, 10]);
        // Past the deadline: give up without waiting.
        let (res, fetches) = poll_pending(S(5), S(150), Some(S(200)), None, 0).await;
        assert!(res.is_err());
        assert!(fetches.is_empty());
        let (res, fetches) = poll_pending(S(5), S(150), None, Some(S(100)), usize::MAX).await;
        assert!(res.is_err());
        assert_eq!(fetches, [5, 105]);
    }

    #[tokio::test(start_paused = true)]
    async fn poll_huge_durations() {
        let (res, fetches) = poll_pending(S(5), S(150), None, Some(S(u64::MAX)), 1).await;
        assert!(res.is_err());
        assert_eq!(fetches, [5]);
        let (res, fetches) = poll_pending(S(5), S(u64::MAX), None, None, 1).await;
        assert_eq!(res.unwrap(), 2);
        assert_eq!(fetches, [5, 10]);
    }

    #[test]
    fn problem_or_raw_body() {
        let problem = parse_problem(
            StatusCode::FORBIDDEN,
            br#"{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "no"}"#,
        );
        assert_eq!(problem.kind, "urn:ietf:params:acme:error:unauthorized");
        // JSON, but not a problem document.
        let problem = parse_problem(StatusCode::BAD_GATEWAY, br#"{"error": "upstream"}"#);
        let detail = problem.detail.unwrap();
        assert!(detail.contains("502"));
        assert!(detail.contains(r#"{"error": "upstream"}"#));
        let problem = parse_problem(StatusCode::BAD_GATEWAY, "é".repeat(400).as_bytes());
        assert!(problem.detail.unwrap().ends_with("..."));
    }
}
