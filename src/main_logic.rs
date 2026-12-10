use base64::Engine;

use futures_util::future::join_all;

use hickory_proto::rr::Name;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private};
use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::{sync::Arc, time::Duration};
use tracing::{debug_span, instrument, Instrument};
use uncased::{Uncased, UncasedStr};

use anyhow::{anyhow, bail, Context};
use sha2::Digest;
use tokio::io::AsyncWriteExt;

use crate::barrier::Barrier;
use crate::config;
use crate::dns::DnsChallenges;

pub fn create_restricted_file<T>(path: impl AsRef<std::path::Path>) -> anyhow::Result<T>
where
    std::fs::File: Into<T>,
{
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut open_opt = std::fs::OpenOptions::new();
    open_opt.write(true).create(true).truncate(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opt.mode(0o640);
    }
    let std_file = open_opt.open(path)?;
    Ok(std_file.into())
}

/// Options given on the command line.
#[derive(Debug)]
pub struct CliOpts {
    /// Interval between two polls of the ACME server.
    pub poll_interval: Duration,
    /// Number of polls before giving up on a step.
    pub poll_attempts: usize,
    /// Renew certificates even if they are not about to expire.
    pub force_renew: bool,
}

async fn try_load(path: impl AsRef<Path>) -> anyhow::Result<Option<Vec<u8>>> {
    match tokio::fs::read(path.as_ref()).await {
        Ok(buf) => Ok(Some(buf)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// From RFC 8555:
///
/// > A client fulfills this challenge by constructing a key authorization from
/// > the "token" value provided in the challenge and the client's account key.
/// > The client then computes the SHA-256 digest of the key authorization. The
/// > record provisioned to the DNS contains the base64url encoding of this
/// > digest.
///
/// This function computes the digest base64 encoding from the key
/// authorization.
fn key_auth_to_dns_txt(key_auth: &str) -> String {
    static BASE64_ENGINE: base64::engine::GeneralPurpose = {
        let alpha = base64::alphabet::URL_SAFE;
        let config = base64::engine::general_purpose::NO_PAD;
        base64::engine::GeneralPurpose::new(&alpha, config)
    };
    let hash = sha2::Sha256::digest(key_auth.as_bytes());
    BASE64_ENGINE.encode(hash)
}

// The code here relies on a [`Barrier`] shared by all accounts, certificates
// and authorizations, so that every challenge token is published before any
// challenge validation is requested. See "Why challenge validations are
// synchronized" at the end of this file.

/// Entry point at the [`config::Account`] level.
///
/// # Arguments
///
/// - `config_account`: One of the ACME account of the user configuration
/// - `acme_dir`: A directory object representing an ACME server
/// - `handle`: The DNS Worker which will reply to the challenge
/// - `barrier`: A synchronisation barrier
/// - `cli_opts`: Options given on the command line
#[instrument(name = "", level="debug",skip_all,fields(account = %config_account.email))]
pub async fn process_config_account(
    config_account: config::Account,
    acme_dir: Arc<acme2::Directory>,
    handle: DnsChallenges,
    barrier: Barrier,
    cli_opts: Arc<CliOpts>,
) -> anyhow::Result<()> {
    tracing::info!("Processing account {}", &config_account.email);
    let priv_key = {
        let buf = try_load(&config_account.private_key_path).await?;
        match buf {
            None => bail!(
                "Private key for account <{}>, expected to be located at {} does not exist. \
                Consider generating it with agnos-generate-accounts-keys.",
                config_account.email,
                config_account.private_key_path.display()
            ),
            Some(buf) => openssl::pkey::PKey::private_key_from_pem(&buf)?,
        }
    };
    let account = acme2::AccountBuilder::new(acme_dir.clone())
        .contact(vec![format!("mailto:{}", config_account.email)])
        .terms_of_service_agreed(true)
        .private_key(priv_key)
        .build()
        .await?;
    let barriers = vec![barrier; config_account.certificates.len()];
    let certs_fut = config_account
        .certificates
        .into_iter()
        .zip(barriers)
        .map(|(cert, barrier)| {
            process_config_certificate(
                cert,
                account.clone(),
                handle.clone(),
                barrier,
                cli_opts.clone(),
            )
        });
    for res in join_all(certs_fut).await.into_iter() {
        res?;
    }
    Ok(())
}

/// Human readable description of the type of `key`, for log messages.
fn describe_key<T: HasPublic>(key: &PKeyRef<T>) -> String {
    match config::CertKeyType::of_key(key) {
        Some(key_type) => key_type.to_string(),
        None => format!("unsupported ({:?}, {} bits)", key.id(), key.bits()),
    }
}

/// Load the certificate private key at `path`. Returns `None`, after
/// logging why, if there is none or it cannot be parsed.
async fn load_key(path: &Path) -> anyhow::Result<Option<PKey<Private>>> {
    let Some(pem) = try_load(path).await? else {
        tracing::info!("No certificate private key found at {}.", path.display());
        return Ok(None);
    };
    match PKey::private_key_from_pem(&pem) {
        Ok(pkey) => Ok(Some(pkey)),
        Err(e) => {
            tracing::info!(
                "Ignoring certificate private key at {}, which could not be parsed ({e}).",
                path.display()
            );
            Ok(None)
        }
    }
}

/// Whether the certificate chain on disk can be kept: it covers all the
/// domains, does not expire soon, and its key is of the configured type and
/// is `existing_key`, the certificate private key on disk.
async fn chain_is_fresh(
    config_cert: &config::Certificate,
    existing_key: Option<&PKey<Private>>,
) -> anyhow::Result<bool> {
    let cert_chain = try_load(&config_cert.fullchain_output_file).await?;
    Ok(match cert_chain {
        None => {
            tracing::info!("Certificate not found on disk, continuing...");
            false
        }
        Some(chain) => {
            tracing::info!("Certificate chain found on disk, checking its validity");
            // An unparsable chain (e.g. truncated by a full disk) is renewed
            // rather than failing every later run.
            let chain = match openssl::x509::X509::stack_from_pem(&chain) {
                Ok(chain) => chain,
                Err(e) => {
                    tracing::info!(
                        "Certificate chain at {} could not be parsed ({e}), renewing it.",
                        config_cert.fullchain_output_file.display()
                    );
                    return Ok(false);
                }
            };
            // The first certificate of the chain is the leaf, i.e. the one
            // whose private key is `key_output_file`.
            let Some(leaf) = chain.first() else {
                tracing::info!("Certificate chain is empty, renewing it.");
                return Ok(false);
            };
            let leaf_key = leaf.public_key()?;
            let mut need_renewal = false;
            let days = config_cert.renewal_days_advance;
            let today_plus_validity = openssl::asn1::Asn1Time::days_from_now(days)?;
            // ACME servers lowercase the domains in certificates, hence
            // comparing them uncased.
            let mut missing_certs: HashSet<&UncasedStr> = config_cert
                .domains
                .iter()
                .map(Uncased::as_uncased_str)
                .collect();
            for cert in chain {
                for entry in cert.subject_name().entries() {
                    if let Ok(name) = entry.data().as_utf8() {
                        missing_certs.remove(UncasedStr::new(&name));
                    }
                }
                if let Some(alt_names) = cert.subject_alt_names() {
                    for entry in alt_names {
                        if let Some(name) = entry.dnsname() {
                            missing_certs.remove(UncasedStr::new(name));
                        }
                    }
                }
                let end = cert.not_after();
                let to_renew = end < today_plus_validity;
                tracing::debug!(
                    "Found certificate for {:?} ending: {}. Need renewal: {}",
                    cert.subject_name(),
                    end,
                    to_renew
                );
                if to_renew {
                    need_renewal = true;
                    break;
                }
            }
            if !missing_certs.is_empty() {
                tracing::info!(
                    "Updating certificates for domains missing from the chain: {:?}",
                    missing_certs
                );
                false
            } else if need_renewal {
                tracing::info!(
                    "A certificate in the chain expires in {d} days or less, renewing it.",
                    d = days
                );
                false
            } else if !config_cert.key_type.matches(&leaf_key) {
                tracing::info!(
                    "Certificate key type ({}) does not match configured key_type ({}), renewing it.",
                    describe_key(&leaf_key),
                    config_cert.key_type
                );
                false
            } else if !existing_key.is_some_and(|key| key.public_eq(&leaf_key)) {
                tracing::info!(
                    "No certificate private key matching the certificate at {}, renewing it.",
                    config_cert.key_output_file.display()
                );
                false
            } else {
                tracing::info!("No certificate in the chain requires renewal.");
                true
            }
        }
    })
}

/// Entry point at the [`config::Certificate`] level.
///
/// # Arguments
///
/// - `config_cert`: One of the ACME certificate of the user configuration
/// - `account`: The ACME account to which the certificate belongs
/// - `handle`: The DNS Worker which will reply to the challenge
/// - `barrier`: A synchronisation barrier
/// - `cli_opts`: Options given on the command line
#[instrument(name = "", level="debug",skip_all,fields(cert = %config_cert.fullchain_output_file.display()))]
pub async fn process_config_certificate(
    config_cert: config::Certificate,
    account: Arc<acme2::Account>,
    handle: DnsChallenges,
    barrier: Barrier,
    cli_opts: Arc<CliOpts>,
) -> anyhow::Result<()> {
    tracing::info!(
        "Processing certificate {}",
        &config_cert.fullchain_output_file.display()
    );
    let existing_key = load_key(&config_cert.key_output_file).await?;
    if cli_opts.force_renew {
        tracing::info!("Renewal forced from the command line.");
    } else if chain_is_fresh(&config_cert, existing_key.as_ref()).await? {
        return Ok(());
    }
    tracing::debug!("Building order...");
    let mut order = acme2::OrderBuilder::new(account);
    let cert_domains = config_cert
        .domains
        .iter()
        .map(|d| d.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    for domain in config_cert.domains {
        order.add_dns_identifier(domain.into_string());
    }
    let order = order.build().await?;

    tracing::debug!("Obtaining authorizations");
    let authorizations = order.authorizations().await?;

    tracing::info!("Processing authorizations");
    let n_auth_total = authorizations.len();
    let authorizations_fut = join_all(authorizations.into_iter().enumerate().map(
        |(n_auth, auth)| {
            let handle = handle.clone();
            let barrier = barrier.clone();
            let cli_opts = cli_opts.clone();
            let span = debug_span!("",domain = %auth.identifier.value, wildcard = auth.wildcard);
            async move {
                tracing::debug!("Processing authorization {}/{}", n_auth + 1, n_auth_total);
                if matches!(auth.status, acme2::AuthorizationStatus::Valid) {
                    tracing::debug!("Authorization already valid, skipping challenge validation.");
                    return Ok(());
                }
                let challenge = auth.get_challenge("dns-01").unwrap();
                let key = challenge
                    .key_authorization()?
                    .ok_or_else(|| anyhow!("Challenge's key was None"))?;
                let txt_value = key_auth_to_dns_txt(&key);
                tracing::debug!("TXT value: {}", txt_value);
                // TODO: to check when clarifying FQDNs.
                let domain_validated: Name = format!("{}.", auth.identifier.value).parse()?;
                tracing::info!(
                    "Adding challenge {} to dns zone for domain '{}'.",
                    &txt_value,
                    &domain_validated
                );
                handle.add_token(domain_validated, txt_value);
                // Do not request validation before all tokens are published,
                // see "Why challenge validations are synchronized" below.
                barrier.wait().await;
                tracing::debug!("Requesting challenge validation from acme server.");
                let challenge = challenge.validate().await?;
                let domain = auth.identifier.value.clone();
                let challenge = challenge
                    .wait_done(cli_opts.poll_interval, cli_opts.poll_attempts)
                    .await
                    .with_context(|| {
                        format!("Waiting for the challenge for {domain} to be validated")
                    })?;
                if !matches!(challenge.status, acme2::ChallengeStatus::Valid) {
                    bail!(
                        "Challenge status is not valid, challenge status is: {:?}",
                        challenge.status
                    )
                }
                tracing::debug!("Requesting authorization validation from acme server.");
                let authorization = auth
                    .wait_done(cli_opts.poll_interval, cli_opts.poll_attempts)
                    .await
                    .with_context(|| {
                        format!("Waiting for the authorization for {domain} to be valid")
                    })?;
                if !matches!(authorization.status, acme2::AuthorizationStatus::Valid) {
                    bail!(
                        "Authorization status is not valid, authorization status is: {:?}",
                        authorization.status
                    )
                }
                Ok(())
            }
            .instrument(span)
        },
    ));
    // This clone never waits: drop it, or the barrier would never open.
    drop(barrier);
    for res in authorizations_fut.await {
        res?
    }
    tracing::info!("Waiting for order to be ready on ACME server.");
    let order = order
        .wait_ready(cli_opts.poll_interval, cli_opts.poll_attempts)
        .await
        .with_context(|| format!("Waiting for the order for {cert_domains} to be ready"))?;
    if !matches!(order.status, acme2::OrderStatus::Ready) {
        bail!(
            "Order status is not Ready, order status is: {:?}",
            order.status
        )
    }

    // Reuse the existing key if asked to and it is of the configured type,
    // unless renewal is forced, otherwise generate a new one, to be written
    // to disk.
    let reuse_key = config_cert.reuse_private_key && !cli_opts.force_renew;
    let (pkey, new_pkey_pem) = match existing_key {
        Some(pkey) if reuse_key && config_cert.key_type.matches(&pkey) => (pkey, None),
        old_key => {
            if let Some(old_key) = &old_key {
                if reuse_key {
                    tracing::warn!(
                        "Existing certificate private key at {} is of type {} \
                        but configured key_type is {}, generating a new one.",
                        config_cert.key_output_file.display(),
                        describe_key(old_key),
                        config_cert.key_type
                    );
                }
            }
            let key_type = config_cert.key_type;
            let pkey = tokio::task::spawn_blocking(move || key_type.generate()).await??;
            let pem = pkey.private_key_to_pem_pkcs8()?;
            (pkey, Some(pem))
        }
    };
    let order = order.finalize(acme2::Csr::Automatic(pkey)).await?;
    tracing::info!("Waiting for certificate signature by the ACME server.");
    let order = order
        .wait_done(cli_opts.poll_interval, cli_opts.poll_attempts)
        .await
        .with_context(|| format!("Waiting for the certificate for {cert_domains} to be issued"))?;
    if !matches!(order.status, acme2::OrderStatus::Valid) {
        bail!(
            "Order status is not valid, order status is: {:?}",
            order.status
        )
    }
    tracing::info!("Downloading certificate.");
    let cert = order
        .certificate()
        .await?
        .ok_or_else(|| anyhow!("Certificate was None"))?;
    assert!(cert.len() > 1);

    // Write the key first: if writing the chain then fails, the old chain no
    // longer matches the key on disk, so the next run renews the certificate.
    if let Some(pkey_pem) = new_pkey_pem {
        tracing::info!(
            "Writing certificate key to file {}.",
            config_cert.key_output_file.display()
        );
        {
            let mut private_key_file: tokio::fs::File =
                create_restricted_file(&config_cert.key_output_file)?;
            private_key_file.write_all(&pkey_pem).await?;
            // tokio files write in the background: flush to get the errors.
            private_key_file.flush().await?;
        }
    }
    tracing::info!(
        "Writing certificate to file {}.",
        config_cert.fullchain_output_file.display()
    );
    {
        let mut certificate_file: tokio::fs::File =
            create_restricted_file(&config_cert.fullchain_output_file)?;
        for c in cert {
            certificate_file.write_all(&c.to_pem()?).await?;
            certificate_file.write_all(b"\n").await?;
        }
        certificate_file.flush().await?;
    }
    Ok(())
}

// # Why challenge validations are synchronized
//
// agnos publishes every challenge token at `_acme-challenge.<domain>`, and
// several challenges can share the same name. A certificate for both
// `example.org` and `*.example.org` has two authorizations, both validated by
// TXT records at `_acme-challenge.example.org`. Other certificates, possibly
// of other accounts, may also cover the same domains.
//
// The ACME server looks the TXT records up through a caching recursive
// resolver. If agnos published one token, asked for its validation, and only
// then published the next one, the resolver could cache the answer containing
// only the first token. The validation of the second challenge would then see
// that cached answer, without its token, and fail. This is what happened with
// Let's Encrypt in early versions of agnos, which processed the challenges one
// after the other.
//
// To avoid this, every challenge task adds its token to the DNS zone, then
// waits at a single [`Barrier`] shared by all accounts and certificates, and
// only asks the ACME server to validate its challenge once every task has
// added its token. Tokens are never removed while agnos runs, so from then on
// every answer contains all the tokens for the queried name.
//
// The number of tasks that will wait is not known in advance: certificates
// that are still fresh and authorizations that are already valid have no
// challenge to publish, and a task may fail before publishing its token. Hence
// the adaptive barrier, where such tasks just drop their clone when they
// return.
//
// The hidden `--no-wait` command line flag bypasses the barrier, to reproduce
// the issue.
