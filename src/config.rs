//! This module defines structs for serde based
//! deserialization of the configuration
//!
//! The hierarchy is:
//!
//! `Config > Account > Certificate`
use openssl::{
    ec::{EcGroup, EcKey},
    error::ErrorStack,
    nid::Nid,
    pkey::{HasPublic, Id, PKey, PKeyRef, Private},
    rsa::Rsa,
};
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf};
use uncased::Uncased;

/// Entry-point of the module
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    // Alternative spelling for retro-compatibility
    #[serde(alias = "dns_listen_adr")]
    /// One listening address per config
    pub dns_listen_addr: SocketAddr,
    /// Several accounts per config
    pub accounts: Vec<Account>,
}

/// Config item representing an ACME account
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub email: String,
    pub private_key_path: PathBuf,
    pub certificates: Vec<Certificate>,
}

/// Key type to use when generating a certificate private key
///
/// These are the key types accepted by Let's Encrypt.
#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertKeyType {
    #[default]
    EcdsaP256,
    #[serde(rename = "ecdsa_p384")]
    EcdsaP384,
    #[serde(rename = "rsa_2048")]
    Rsa2048,
    #[serde(rename = "rsa_3072")]
    Rsa3072,
    #[serde(rename = "rsa_4096")]
    Rsa4096,
}

impl CertKeyType {
    /// Generate a fresh private key of this type.
    pub fn generate(self) -> Result<PKey<Private>, ErrorStack> {
        let ec = |nid: Nid| -> Result<_, ErrorStack> {
            let group = EcGroup::from_curve_name(nid)?;
            PKey::from_ec_key(EcKey::generate(&group)?)
        };
        match self {
            CertKeyType::EcdsaP256 => ec(Nid::X9_62_PRIME256V1),
            CertKeyType::EcdsaP384 => ec(Nid::SECP384R1),
            CertKeyType::Rsa2048 => PKey::from_rsa(Rsa::generate(2048)?),
            CertKeyType::Rsa3072 => PKey::from_rsa(Rsa::generate(3072)?),
            CertKeyType::Rsa4096 => PKey::from_rsa(Rsa::generate(4096)?),
        }
    }

    /// Whether `key` (public or private) is of this type.
    pub fn matches<T: HasPublic>(self, key: &PKeyRef<T>) -> bool {
        Self::of_key(key) == Some(self)
    }

    /// The type of `key`, if it is one of the supported ones.
    pub fn of_key<T: HasPublic>(key: &PKeyRef<T>) -> Option<Self> {
        match key.id() {
            Id::RSA => match key.bits() {
                2048 => Some(CertKeyType::Rsa2048),
                3072 => Some(CertKeyType::Rsa3072),
                4096 => Some(CertKeyType::Rsa4096),
                _ => None,
            },
            Id::EC => match key.ec_key().ok()?.group().curve_name()? {
                Nid::X9_62_PRIME256V1 => Some(CertKeyType::EcdsaP256),
                Nid::SECP384R1 => Some(CertKeyType::EcdsaP384),
                _ => None,
            },
            _ => None,
        }
    }
}

impl std::fmt::Display for CertKeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CertKeyType::EcdsaP256 => "ecdsa_p256",
            CertKeyType::EcdsaP384 => "ecdsa_p384",
            CertKeyType::Rsa2048 => "rsa_2048",
            CertKeyType::Rsa3072 => "rsa_3072",
            CertKeyType::Rsa4096 => "rsa_4096",
        })
    }
}

/// Config item representing an ACME certificate
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    #[serde(default = "default_days")]
    pub renewal_days_advance: u32,
    /// Domain names are case-insensitive.
    pub domains: Vec<Uncased<'static>>,
    pub fullchain_output_file: PathBuf,
    pub key_output_file: PathBuf,
    #[serde(default)]
    pub reuse_private_key: bool,
    #[serde(default)]
    pub key_type: CertKeyType,
}

const fn default_days() -> u32 {
    30
}
