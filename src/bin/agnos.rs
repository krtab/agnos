#![allow(unreachable_code)]
#![forbid(missing_docs, rustdoc::broken_intra_doc_links)]
//! Agnos is a single-binary program allowing you to easily obtain certificates (including wildcards) from [Let's Encrypt](https://letsencrypt.org/) using [DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) challenges. It answers Let's Encrypt DNS queries on its own, bypassing the need for API calls to your DNS provider.
//!
//! More info in the repository's [README](https://github.com/krtab/agnos#readme).

use clap::{Arg, ArgAction};
use futures_util::future::join_all;
use reqwest::Certificate;
use std::{io::IsTerminal, sync::Arc, time::Duration};

use tracing_subscriber::prelude::*;

use agnos::acme;
use agnos::barrier::Barrier;
use agnos::config::Config;
use agnos::dns::DnsWorker;
use agnos::main_logic::*;

static ACME_URL_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
static ACME_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Timeout of each HTTP request to the ACME server.
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether to color the output, according to the `--color` and `--no-color`
/// command line options.
fn use_colors(cli_ops: &clap::ArgMatches) -> bool {
    if cli_ops.get_flag("no-color") {
        return false;
    }
    match cli_ops.get_one::<String>("color").unwrap().as_str() {
        "always" => true,
        "never" => false,
        // Logs are written to stdout. Following https://no-color.org, an
        // empty NO_COLOR is ignored.
        _ => {
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        }
    }
}

#[tokio::main]
// #[instrument]
async fn main() -> anyhow::Result<()> {
    let cli_ops = clap::command!()
        .arg_required_else_help(true)
        .arg(
            Arg::new("config")
                .required(true)
                .action(ArgAction::Set)
                .value_name("config.toml")
                .help("Path to the configuration file."),
        )
        .arg(
            Arg::new("color")
                .long("color")
                .value_name("when")
                .value_parser(["auto", "always", "never"])
                .default_value("auto")
                .help(
                    "When to color the output. With 'auto', colors are used \
                    if the output is a terminal and the NO_COLOR environment \
                    variable is not set.",
                ),
        )
        .arg(
            // Kept for backward compatibility, same as `--color never`.
            Arg::new("no-color")
                .long("no-color")
                .conflicts_with("color")
                .action(ArgAction::SetTrue)
                .hide(true),
        )
        .arg(
            Arg::new("debug")
                .long("debug")
                .help("Activates debug output.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("quiet")
                .short('q')
                .long("quiet")
                .conflicts_with("debug")
                .help(
                    "Only output warnings and errors, so that a successful \
                    run prints nothing. Useful in cron jobs.",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-staging")
                .long("no-staging")
                .help(
                    "Use Let's Encrypt production server \
                    for certificate validation. Set this \
                    flag once you have tested your \
                    configuration.",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("acme-url")
                .long("acme-url")
                .action(ArgAction::Set)
                .value_name("url")
                .conflicts_with("no-staging")
                .help(
                    "Use the given URL as ACME server. Incompatible \
                    with the '--no-staging' option.",
                ),
        )
        .arg(
            Arg::new("acme-serv-ca")
                .long("acme-serv-ca")
                .action(ArgAction::Set)
                .value_name("acme_ca_root.pem")
                .help(
                    "The root certificate (in PEM format) of the ACME server's HTTPS interface. \
                    Mostly useful when testing with the pebbles ACME server.",
                ),
        )
        .arg(
            Arg::new("force-renew")
                .long("force-renew")
                .action(ArgAction::SetTrue)
                .help(
                    "Renew all certificates with new private keys, even those that are \
                    not about to expire or have reuse_private_key set. Useful to rotate \
                    keys immediately.",
                ),
        )
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue)
                .hide(true),
        )
        .arg(
            Arg::new("poll-interval")
                .long("poll-interval")
                .value_name("seconds")
                .value_parser(clap::value_parser!(u64).range(1..))
                .default_value("5")
                .help("Seconds between two polls of the ACME server."),
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .value_name("seconds")
                .value_parser(clap::value_parser!(u64).range(1..))
                .default_value("150")
                .help(
                    "Seconds to wait for each step (challenge validation, \
                    certificate issuance...) before giving up.",
                ),
        )
        .get_matches();

    let poll_interval: u64 = *cli_ops.get_one("poll-interval").unwrap();
    let timeout: u64 = *cli_ops.get_one("timeout").unwrap();
    let polling = acme::PollingConf {
        interval: Duration::from_secs(poll_interval),
        timeout: Duration::from_secs(timeout),
    };
    let cli_opts = Arc::new(CliOpts {
        force_renew: cli_ops.get_flag("force-renew"),
    });

    let tracing_filter = std::env::var("RUST_LOG").unwrap_or(if cli_ops.get_flag("debug") {
        format!("info,{}=debug,hickory_server=off", env!("CARGO_CRATE_NAME"))
    } else if cli_ops.get_flag("quiet") {
        "warn,hickory_server=off".to_owned()
    } else {
        "info,hickory_server=off".to_owned()
    });

    tracing_subscriber::fmt()
        .with_env_filter(tracing_filter)
        .with_ansi(use_colors(&cli_ops))
        .finish()
        .with(tracing_error::ErrorLayer::default())
        .init();

    let config_file =
        tokio::fs::read_to_string(cli_ops.get_one::<String>("config").unwrap()).await?;
    let config: Config = toml::from_str(&config_file)?;

    let dns_worker = DnsWorker::new(config.dns_listen_addr).await?;
    let dns_handle = dns_worker.challenges();

    let acme_url = if cli_ops.get_flag("no-staging") {
        ACME_URL.to_string()
    } else if let Some(url) = cli_ops.get_one::<String>("acme-url") {
        url.clone()
    } else {
        ACME_URL_STAGING.to_string()
    };
    let mut http_client_bldr = reqwest::ClientBuilder::new()
        .user_agent(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
        // A request that never completes would block every certificate, see
        // "Why challenge validations are synchronized" in `main_logic.rs`.
        .timeout(HTTP_TIMEOUT);
    if let Some(cert_path) = cli_ops.get_one::<String>("acme-serv-ca") {
        let file_content = std::fs::read(cert_path)?;
        let certif = Certificate::from_pem(&file_content)?;
        http_client_bldr = http_client_bldr.tls_certs_merge([certif]);
    }
    let acme_dir =
        Arc::new(acme::Directory::new(http_client_bldr.build()?, &acme_url, polling).await?);
    // See "Why challenge validations are synchronized" at the end of
    // `main_logic.rs`.
    let barriers = vec![Barrier::new(cli_ops.get_flag("no-wait")); config.accounts.len()];
    let accounts_futures = config
        .accounts
        .into_iter()
        .zip(barriers)
        .map(|(acc, barrier)| {
            process_config_account(
                acc,
                acme_dir.clone(),
                dns_handle.clone(),
                barrier,
                cli_opts.clone(),
            )
        });
    let acme_fut = join_all(accounts_futures);
    let dns_worker_fut = dns_worker.run();
    let accounts_ress = tokio::select! {
        res = acme_fut => res,
        _ = dns_worker_fut => unreachable!("DNS worker should run endlessly.")
    };
    for res in accounts_ress {
        res?;
    }
    Ok(())
}
