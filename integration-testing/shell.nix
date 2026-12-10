# nixpkgs is pinned so that the toolchain is recent enough for the
# dependencies in Cargo.lock, regardless of the user's channel.
{ pkgs ? import (builtins.fetchTarball {
    url = "https://releases.nixos.org/nixos/unstable/nixos-26.11pre1107793.1d060086d60c/nixexprs.tar.xz";
    sha256 = "1nmk3gxcm20crm378f4afm83bg9nck4q998qnazgv2wisdng5n48";
  }) {}
}:

let 
  inherit (pkgs) lib;
  pebble_cert = ./pebble/cert.pem;
  pebble_priv_key = ./pebble/key.pem;
  pebble_config = pkgs.writeTextFile {
    name = "pebble-config.json";
    text = builtins.toJSON
            { pebble = {
                certificate = pebble_cert;
                privateKey = pebble_priv_key;
                listenAddress =  "0.0.0.0:14000";
                httpPort= 5002;
                tlsPort= 5001;
              };
            };
  };
  agnos_config = ./agnos/config_test.toml;
  test-script = pkgs.writeShellScriptBin "agnos-test-script" 
  ''
    set -xve
    PEBBLE_VA_NOSLEEP=1 ${pkgs.pebble}/bin/pebble -config ${pebble_config} -strict -dnsserver 127.0.0.1:8053 &
    PEBBLE_PID=$!
    # Stop pebble however the script ends, so that it does not keep the
    # ports busy for the next run. Signals go through exit to run the trap.
    trap 'kill $PEBBLE_PID 2>/dev/null || true' EXIT
    trap 'exit 130' INT TERM
    export CARGO_TARGET_DIR=target_nix_test
    ${pkgs.cargo}/bin/cargo build
    OLDWORKDIR=$(pwd)
    WORKDIR=$(mktemp -p target_nix_test -d)
    cd $WORKDIR
    agnos() {
      $OLDWORKDIR/$CARGO_TARGET_DIR/debug/agnos --debug --poll-interval 1 --acme-url https://127.0.0.1:14000/dir --acme-serv-ca ${pebble_cert} "$@"
    }
    fail() { echo "FAIL: $*"; exit 1; }
    # check_cert CHAIN KEY BITS: the leaf of CHAIN is for KEY, a BITS-bit key.
    check_cert() {
      [ "$(${pkgs.openssl}/bin/openssl x509 -in "$1" -noout -pubkey)" = "$(${pkgs.openssl}/bin/openssl pkey -in "$2" -pubout)" ] \
        || fail "$1 is not for key $2"
      ${pkgs.openssl}/bin/openssl pkey -in "$2" -noout -text | grep -q "Private-Key: ($3 bit" \
        || fail "$2 is not a $3-bit key"
    }
    CHAINS="a/fullchain_A.pem fullchain_B.pem fullchain2.pem fullchain_ecdsa384.pem fullchain_key_change.pem"
    REUSED_KEYS="cert_key_B.pem cert_key_change.pem"
    REGENERATED_KEYS="a/cert_key_A.pem cert_key_2.pem cert_key_ecdsa384.pem"
    # Keep a copy of all output files with suffix $1.
    save() { for f in $CHAINS $REUSED_KEYS $REGENERATED_KEYS; do cp "$f" "$f.$1"; done; }
    same() { for f in "$@"; do cmp -s "$f" "$f.$tag" || fail "$f changed"; done; }
    changed() { for f in "$@"; do if cmp -s "$f" "$f.$tag"; then fail "$f did not change"; fi; done; }

    # The second account has an ECDSA key, which the generator, only making
    # RSA keys, leaves alone, so that both kinds of account keys are tested.
    ${pkgs.openssl}/bin/openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out priv_key_2.pem
    $OLDWORKDIR/$CARGO_TARGET_DIR/debug/agnos-generate-accounts-keys --key-size 2048 --no-confirm ${agnos_config}
    # Wait for pebble to listen, for 30 seconds at most.
    timeout 30 bash -c 'until (exec 3<>/dev/tcp/127.0.0.1/14000) 2>/dev/null; do sleep 0.2; done' \
      || fail "pebble did not start"

    # Run 1: issue all certificates.
    agnos ${agnos_config}
    # A, B and 2 have no key_type: ecdsa_p256 is the default.
    check_cert a/fullchain_A.pem a/cert_key_A.pem 256
    check_cert fullchain_B.pem cert_key_B.pem 256
    check_cert fullchain2.pem cert_key_2.pem 256
    check_cert fullchain_ecdsa384.pem cert_key_ecdsa384.pem 384
    check_cert fullchain_key_change.pem cert_key_change.pem 2048

    # Run 2: same config but key-change switches to rsa_4096. Only that
    # certificate is renewed, with a new key although reuse_private_key is set.
    sed 's/^key_type = "rsa_2048"$/key_type = "rsa_4096"/' ${agnos_config} > config_key_change.toml
    if cmp -s ${agnos_config} config_key_change.toml; then fail "key_type substitution failed"; fi
    tag=run1; save $tag
    agnos config_key_change.toml
    check_cert fullchain_key_change.pem cert_key_change.pem 4096
    changed fullchain_key_change.pem
    same a/fullchain_A.pem fullchain_B.pem fullchain2.pem fullchain_ecdsa384.pem $REGENERATED_KEYS cert_key_B.pem

    # Run 3: --force-renew renews every certificate with a new key, even
    # where reuse_private_key is set.
    tag=run2; save $tag
    agnos --force-renew config_key_change.toml
    changed $CHAINS $REUSED_KEYS $REGENERATED_KEYS
    check_cert a/fullchain_A.pem a/cert_key_A.pem 256
    check_cert fullchain_B.pem cert_key_B.pem 256
    check_cert fullchain2.pem cert_key_2.pem 256
    check_cert fullchain_ecdsa384.pem cert_key_ecdsa384.pem 384
    check_cert fullchain_key_change.pem cert_key_change.pem 4096

    # Run 4: damaged files on disk trigger renewal, each on its own
    # certificate; ecdsa384 is left untouched and must not be renewed.
    tag=run3; save $tag
    # A (regenerated key): unparsable key.
    echo garbage > a/cert_key_A.pem
    # B (reused key): missing key, a new one is generated.
    rm cert_key_B.pem
    # 2: truncated chain, which must not make agnos fail.
    head -c 500 fullchain2.pem.$tag > fullchain2.pem
    # key-change (reused key): another key of the right type, which is reused.
    ${pkgs.openssl}/bin/openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out cert_key_change.pem
    cp cert_key_change.pem cert_key_change.pem.injected
    agnos config_key_change.toml
    changed a/fullchain_A.pem a/cert_key_A.pem fullchain_B.pem cert_key_B.pem fullchain2.pem cert_key_2.pem fullchain_key_change.pem
    same fullchain_ecdsa384.pem cert_key_ecdsa384.pem
    cmp -s cert_key_change.pem cert_key_change.pem.injected || fail "cert_key_change.pem was not reused"
    check_cert a/fullchain_A.pem a/cert_key_A.pem 256
    check_cert fullchain_B.pem cert_key_B.pem 256
    check_cert fullchain2.pem cert_key_2.pem 256
    check_cert fullchain_key_change.pem cert_key_change.pem 4096

    # Run 5: nothing to renew any more.
    tag=run4; save $tag
    agnos config_key_change.toml
    same $CHAINS $REUSED_KEYS $REGENERATED_KEYS

    cd $OLDWORKDIR
    rm -rf $WORKDIR
  '';
in
pkgs.mkShell {
  nativeBuildInputs = with pkgs; [ rustc cargo gcc pebble pkg-config openssl mktemp];

  # Certain Rust tools won't work without this
  # This can also be fixed by using oxalica/rust-overlay and specifying the rust-src extension
  # See https://discourse.nixos.org/t/rust-src-not-found-and-other-misadventures-of-developing-rust-on-nixos/11570/3?u=samuela. for more details.
  RUST_SRC_PATH = "${pkgs.rust.packages.stable.rustPlatform.rustLibSrc}";

   shellHook = ''
      export PATH=${test-script}/bin:$PATH
  '';

}
