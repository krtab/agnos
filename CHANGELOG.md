# Changelog

## Unreleased

### Added

- `--quiet` (`-q`) flag, to only output warnings and errors, so that a
  successful run prints nothing.
- `--color <auto|always|never>` option. The output is now only colored when it
  is a terminal and the `NO_COLOR` environment variable is not set, unless
  `--color always` is given. `--no-color` is still accepted, as a hidden alias
  for `--color never`.
- ECDSA P-256 and P-384 account keys are supported, in addition to RSA ones.

### Changed

- The unmaintained `acme2` crate is replaced by a minimal ACME client in agnos
  itself. This drops `reqwest` 0.11 and its outdated dependencies.
- Errors of failed challenges now include the reason given by the ACME server.
- The ACME server's `Retry-After` headers are honored: polling waits as long
  as the server asks, within `--timeout`, and requests rejected because the
  server is busy are retried after a short delay.
- Requests to the ACME server time out after 60 seconds, instead of possibly
  blocking forever.
- Certificates whose domain names are all longer than 64 characters can be
  obtained: the certificate request then has no common name, instead of
  failing.

## 0.1.2 - 2026-12-04

The main addition of this release is the `key_type` certificate option, to
choose the algorithm of the certificate private key instead of always getting
an ECDSA P-256 key:

```toml
[[accounts.certificates]]
domains = ["example.org", "*.example.org"]
fullchain_output_file = "fullchain.pem"
key_output_file = "cert_key.pem"
key_type = "rsa_4096"
```

Changing `key_type` takes effect on the next run: a certificate whose key is
not of the configured type is renewed right away with a new key of that type,
without waiting for it to near expiration. This also applies with
`reuse_private_key = true`, where a key of the wrong type is replaced instead
of being reused.

### Upgrading

If you supplied your own certificate private key of another type than ECDSA
P-256 (e.g. RSA) with `reuse_private_key = true`, set `key_type` to match it
before upgrading. Otherwise, as `ecdsa_p256` is the default, the certificate is
renewed on the first run with a new ECDSA P-256 key replacing yours.

### Added

- `key_type` certificate option, to choose the algorithm of the certificate
  private key: `ecdsa_p256` (default), `ecdsa_p384`,
  `rsa_2048`, `rsa_3072` or `rsa_4096` (see above).
- `--force-renew` flag, to renew all certificates with new private keys,
  regardless of their expiration date and of `reuse_private_key`.
- `--poll-interval` and `--timeout` options, to configure how often the ACME
  server is polled and how long agnos waits for each step before giving up.

### Changed

- A certificate is renewed right away, even if it is not about to expire, when
  its key is not of the configured type, or when its private key on disk is
  missing, unparsable or does not match it.
- Authorizations that the ACME server already considers valid are no longer
  validated again.
- A `User-Agent` header is set on requests to the ACME server.
- The minimum supported Rust version is now 1.88.

### Fixed

- Output files are truncated when overwritten, so that writing a shorter key or
  chain no longer leaves trailing garbage.
- With `reuse_private_key`, a key of the wrong type is replaced instead of
  being reused.
- A certificate chain on disk that cannot be parsed (e.g. truncated) is
  renewed, instead of making every later run fail.
