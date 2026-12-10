//! Certificate signing requests (RFC 2986), as sent to finalize orders.

use anyhow::bail;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509NameBuilder, X509Req};

use super::Identifier;

/// Maximum length of the common name of a certificate (RFC 5280, appendix A).
const MAX_COMMON_NAME: usize = 64;

/// Build a CSR for the domains of `identifiers`, signed with `pkey`.
///
/// The common name is the first domain short enough to be one, if any: ACME
/// servers only consider the subject alternative names.
pub(super) fn gen_csr(pkey: &PKey<Private>, identifiers: &[Identifier]) -> anyhow::Result<X509Req> {
    let domains: Vec<&str> = identifiers.iter().map(|id| id.value.as_str()).collect();
    if domains.is_empty() {
        bail!("At least one domain name needs to be supplied");
    }
    let mut builder = X509Req::builder()?;
    let mut name = X509NameBuilder::new()?;
    if let Some(cn) = domains.iter().find(|d| d.len() <= MAX_COMMON_NAME) {
        name.append_entry_by_nid(Nid::COMMONNAME, cn)?;
    }
    builder.set_subject_name(&name.build())?;
    let mut san = SubjectAlternativeName::new();
    for domain in &domains {
        san.dns(domain);
    }
    let mut extensions = Stack::new()?;
    extensions.push(san.build(&builder.x509v3_context(None))?)?;
    builder.add_extensions(&extensions)?;
    builder.set_pubkey(pkey)?;
    builder.sign(pkey, MessageDigest::sha256())?;
    Ok(builder.build())
}
