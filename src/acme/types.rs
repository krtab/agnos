//! The ACME objects agnos reads, limited to the fields it uses (RFC 8555,
//! section 7.1).

use std::fmt;

use anyhow::anyhow;
use serde::Deserialize;
use uncased::Uncased;

/// URLs of the ACME directory.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DirectoryUrls {
    pub(super) new_nonce: String,
    pub(super) new_account: String,
    pub(super) new_order: String,
}

/// The status of an order, authorization or challenge (RFC 8555, section
/// 7.1.6).
///
/// An order is `pending` until all its authorizations are valid, then
/// `ready` to be finalized, `processing` while the certificate is issued,
/// and finally `valid`, or `invalid` if anything failed.
///
/// An authorization is `pending` until one of its challenges is validated,
/// then `valid`, or `invalid` if the challenge failed. It may also become
/// `expired`, `deactivated` or `revoked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Waiting for something to happen
    Pending,
    /// Order whose authorizations are all valid, to be finalized
    Ready,
    /// Being processed by the ACME server
    Processing,
    /// Done
    Valid,
    /// Failed
    Invalid,
    /// Expired before being completed
    Expired,
    /// Authorization revoked by the server
    Revoked,
    /// Authorization deactivated by the client
    Deactivated,
}

/// An order (RFC 8555, section 7.1.3).
#[derive(Debug, Deserialize)]
pub(super) struct OrderState {
    pub(super) status: Status,
    pub(super) identifiers: Vec<Identifier>,
    pub(super) authorizations: Vec<String>,
    pub(super) finalize: String,
    pub(super) certificate: Option<String>,
    pub(super) error: Option<Problem>,
}

/// The identifier of an order or authorization.
#[derive(Debug, Deserialize)]
pub struct Identifier {
    /// The domain name, case-insensitive
    pub value: Uncased<'static>,
}

/// An authorization (RFC 8555, section 7.1.4).
#[derive(Debug, Deserialize)]
pub struct Authorization {
    /// URL of the authorization, not part of the JSON object
    #[serde(skip)]
    pub(super) url: String,
    /// Identifier to be authorized
    pub identifier: Identifier,
    /// Status of the authorization
    pub status: Status,
    /// Ways to prove control of the identifier
    pub(super) challenges: Vec<Challenge>,
    /// Whether the authorization is for a wildcard domain name. The
    /// identifier is then the domain name without its `*.` prefix, e.g.
    /// `example.org` for `*.example.org`, the name at which the DNS-01
    /// challenge is validated.
    #[serde(default)]
    pub wildcard: bool,
}

impl Authorization {
    /// The DNS-01 challenge of the authorization.
    pub(super) fn dns_challenge(&self) -> anyhow::Result<&Challenge> {
        self.challenges
            .iter()
            .find(|c| c.kind == "dns-01")
            .ok_or_else(|| anyhow!("No dns-01 challenge offered"))
    }
}

/// A challenge (RFC 8555, section 7.1.5).
#[derive(Debug, Deserialize)]
pub(super) struct Challenge {
    /// Challenge type, e.g. "dns-01"
    #[serde(rename = "type")]
    pub(super) kind: String,
    /// URL to tell the server the challenge is ready to be validated
    pub(super) url: String,
    /// Token of the challenge
    #[serde(default)]
    pub(super) token: String,
    /// Why the challenge failed, if it did
    pub(super) error: Option<Problem>,
}

/// An error returned by the ACME server (RFC 8555, section 6.7).
#[derive(Debug, Default, Deserialize)]
pub(super) struct Problem {
    /// Error type, e.g. "urn:ietf:params:acme:error:badNonce"
    #[serde(rename = "type", default)]
    pub(super) kind: String,
    /// Human readable description of the error
    pub(super) detail: Option<String>,
    /// Errors for each identifier, when several of them failed
    #[serde(default)]
    pub(super) subproblems: Vec<Subproblem>,
}

impl Problem {
    pub(super) const BAD_NONCE: &'static str = "urn:ietf:params:acme:error:badNonce";
}

/// The error relative to one identifier of a [`Problem`].
#[derive(Debug, Deserialize)]
pub(super) struct Subproblem {
    /// Error type
    #[serde(rename = "type", default)]
    kind: String,
    /// Human readable description of the error
    detail: Option<String>,
    /// Identifier this error is about
    identifier: Option<Identifier>,
}

/// Write an error of type `kind` (possibly empty) described by `detail`.
fn write_error(f: &mut fmt::Formatter<'_>, kind: &str, detail: Option<&str>) -> fmt::Result {
    write!(f, "{}", detail.unwrap_or("no details"))?;
    if !kind.is_empty() {
        write!(f, " ({kind})")?;
    }
    Ok(())
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_error(f, &self.kind, self.detail.as_deref())?;
        for sub in &self.subproblems {
            write!(f, "; ")?;
            if let Some(id) = &sub.identifier {
                write!(f, "{}: ", id.value)?;
            }
            write_error(f, &sub.kind, sub.detail.as_deref())?;
        }
        Ok(())
    }
}

impl std::error::Error for Problem {}
