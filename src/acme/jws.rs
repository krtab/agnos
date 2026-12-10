//! JSON Web Signatures ([RFC 7515]) of ACME requests, made with the account
//! key.
//!
//! The body of an ACME request is a JSON object with three base64url encoded
//! members: a "protected" header, the payload, and the signature of both.
//! The header holds the signature algorithm, the nonce and the URL of the
//! request, so that a request cannot be replayed or sent to another URL. It
//! also identifies the account key: by the public key itself, as a JSON Web
//! Key (JWK), when creating the account, and by the account URL afterwards.
//!
//! The account key is also part of challenges: their "key authorization" is
//! the challenge token followed by the thumbprint, i.e. hash, of the JWK.
//! This binds the proof of control of a domain name to the account.
//!
//! [RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515

use anyhow::bail;
use base64::Engine;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use serde_json::{json, Value};

/// Base64url encoding without padding, as used throughout ACME.
pub(super) fn b64(data: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// The signature algorithm of an account key.
#[derive(Debug, Clone, Copy)]
enum Alg {
    /// RSASSA-PKCS1-v1_5 with SHA-256
    Rs256,
    /// ECDSA P-256 with SHA-256
    Es256,
    /// ECDSA P-384 with SHA-384
    Es384,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
        }
    }

    fn digest(self) -> MessageDigest {
        match self {
            Alg::Rs256 | Alg::Es256 => MessageDigest::sha256(),
            Alg::Es384 => MessageDigest::sha384(),
        }
    }

    /// The size in bytes of the curve of ECDSA algorithms.
    fn ecdsa_len(self) -> Option<i32> {
        match self {
            Alg::Rs256 => None,
            Alg::Es256 => Some(32),
            Alg::Es384 => Some(48),
        }
    }
}

/// An ACME account key: an RSA, ECDSA P-256 or ECDSA P-384 private key.
pub(super) struct AccountKey {
    pkey: PKey<Private>,
    alg: Alg,
    /// The public key, as a JSON Web Key
    jwk: Value,
    /// The JWK thumbprint ([RFC 7638]) of the public key, base64url encoded
    ///
    /// [RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638
    thumbprint: String,
}

impl AccountKey {
    pub(super) fn new(pkey: PKey<Private>) -> anyhow::Result<Self> {
        // The members of the JWKs are the required ones only, in
        // lexicographic order, so that their serialization is the one the
        // thumbprint is computed over (RFC 7638, section 3).
        let (alg, jwk) = match pkey.id() {
            Id::RSA => {
                let rsa = pkey.rsa()?;
                let jwk = json!({
                    "e": b64(rsa.e().to_vec()),
                    "kty": "RSA",
                    "n": b64(rsa.n().to_vec()),
                });
                (Alg::Rs256, jwk)
            }
            Id::EC => {
                let ec = pkey.ec_key()?;
                let (alg, crv) = match ec.group().curve_name() {
                    Some(Nid::X9_62_PRIME256V1) => (Alg::Es256, "P-256"),
                    Some(Nid::SECP384R1) => (Alg::Es384, "P-384"),
                    _ => bail!("Unsupported elliptic curve for an account key"),
                };
                let len = alg.ecdsa_len().expect("ECDSA algorithm");
                let mut ctx = BigNumContext::new()?;
                let mut x = BigNum::new()?;
                let mut y = BigNum::new()?;
                ec.public_key()
                    .affine_coordinates(ec.group(), &mut x, &mut y, &mut ctx)?;
                let jwk = json!({
                    "crv": crv,
                    "kty": "EC",
                    "x": b64(x.to_vec_padded(len)?),
                    "y": b64(y.to_vec_padded(len)?),
                });
                (alg, jwk)
            }
            id => bail!("Unsupported account key type {id:?}"),
        };
        let thumbprint = b64(hash(MessageDigest::sha256(), jwk.to_string().as_bytes())?);
        Ok(Self {
            pkey,
            alg,
            jwk,
            thumbprint,
        })
    }

    /// Sign `data`, in the format expected by JWS.
    fn sign(&self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut signer = Signer::new(self.alg.digest(), &self.pkey)?;
        signer.update(data)?;
        let signature = signer.sign_to_vec()?;
        let Some(len) = self.alg.ecdsa_len() else {
            return Ok(signature);
        };
        // openssl outputs a DER encoded ECDSA signature, whereas JWS expects
        // the concatenation of R and S, each padded to the size of the curve
        // (RFC 7518, section 3.4).
        let signature = EcdsaSig::from_der(&signature)?;
        let mut raw = signature.r().to_vec_padded(len)?;
        raw.extend(signature.s().to_vec_padded(len)?);
        Ok(raw)
    }

    /// The key authorization of a challenge `token` (RFC 8555, section 8.1).
    fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint)
    }

    /// The content of the TXT record of a DNS-01 challenge `token`: the
    /// base64url encoded SHA-256 digest of its key authorization (RFC 8555,
    /// section 8.4).
    pub(super) fn dns_value(&self, token: &str) -> anyhow::Result<String> {
        let digest = hash(
            MessageDigest::sha256(),
            self.key_authorization(token).as_bytes(),
        )?;
        Ok(b64(digest))
    }

    /// The JWS of an ACME request to `url`, in flattened JSON serialization
    /// (RFC 8555, section 6.2).
    ///
    /// The key is identified by its account URL `kid` when given, and by the
    /// JWK otherwise, as required for new accounts. A `None` payload makes a
    /// POST-as-GET request (RFC 8555, section 6.3).
    pub(super) fn jws(
        &self,
        kid: Option<&str>,
        nonce: &str,
        url: &str,
        payload: Option<&Value>,
    ) -> anyhow::Result<Value> {
        let mut protected = json!({
            "alg": self.alg.name(),
            "nonce": nonce,
            "url": url,
        });
        match kid {
            Some(kid) => protected["kid"] = kid.into(),
            None => protected["jwk"] = self.jwk.clone(),
        }
        let protected = b64(protected.to_string());
        let payload = payload.map(|p| b64(p.to_string())).unwrap_or_default();
        let signature = self.sign(format!("{protected}.{payload}").as_bytes())?;
        Ok(json!({
            "protected": protected,
            "payload": payload,
            "signature": b64(signature),
        }))
    }
}
