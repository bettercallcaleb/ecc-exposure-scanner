# ECC Exposure Scanner

**ECC under threat. Know your cryptographic blast radius.**

Scan for elliptic-curve cryptography (ECC) exposure across X.509 certificates, PKI chains, ECDSA signatures, and TLS ECDHE key exchange. Built for authorized security teams and post-quantum cryptography (PQC) migration planning. ECC exposure is **not** a confirmed vulnerability or proof of cryptographic compromise. The project does not implement cryptanalysis or attack testing.

## Install

```sh
git clone https://github.com/bettercallcaleb/ecc-exposure-scanner.git
cd ecc-exposure-scanner
```

Requires Python 3.10+, cryptography 45–51, and OpenSSL 3.x CLI for optional TLS probes.

```sh
python -m venv .venv
. .venv/bin/activate
pip install .
eccscan --help
```

## Usage

```sh
eccscan leaf.pem chain.pem root.der > inventory.json
eccscan --tls-host localhost --port 8443 --tls-version 1.3 > tls.json
eccscan --tls-host localhost --port 8443 --tls-version 1.2 > tls12.json
```

Only connect to systems you own or are authorized to inventory. File-only mode makes no network requests. TLS mode makes one ordinary TLS connection per invocation; no discovery, brute force, private-key extraction or protocol downgrade attacks. Use separate invocations for distinct TLS versions and endpoints.

The JSON output separates subject public-key family/curve, issuer signature algorithm OID, certificate SHA-256 fingerprint, CA Basic Constraints, and observed TLS key exchange, cipher and peer signature type. An RSA leaf signed by an ECC CA is still an ECC dependency. An RSA chain with an X25519 handshake also has an ECC dependency. Hybrid X25519+ML-KEM groups still contain an ECC component; this does not imply hybrid compromise.

`ecc: true` indicates an ECC dependency, `false` indicates a recognized non-ECC family, `null` indicates unknown. It never indicates exploitability. Peer certificates are not necessarily a complete trust chain. The path_validation object separately records a path reconstructed from the same presented certificates using cryptography WebPKI server policy and the selected trust store, including hostname/IP identity verification. OpenSSL diagnostic verification is separate and does not abort collection. This is a scoped inventory assessment, not a substitute for application-specific trust enforcement. One handshake cannot enumerate all supported groups or alternate chains. Unsupported algorithms or groups may be unknown. No JKS, PKCS#12, HSM, cloud inventory or SSH support in v0.2.0. Files must be supplied explicitly as PEM or DER. Reports include certificate subjects and endpoint names; handle as internal inventory data.

Exit codes: 0 = collection succeeded (not a security pass), 2 = invalid arguments or collection errors. Partial results remain in JSON when collection errors occur.

## Trust path assessment

```sh
eccscan --tls-host localhost --port 8443 --ca-file root.pem --intermediate intermediate.pem --require-valid-path
```

An explicit PEM CA bundle replaces the default verification anchors. Intermediate bundles are untrusted inputs, never anchors. Without an explicit bundle the verifier uses certificates enumerated by Python's default SSL context; lazy CA directories and platform-specific trust restrictions may not be represented. This is not a reproduction of a browser, JVM or corporate proxy trust policy.

VALID means one path validated under the stated policy, including identity; NOT_VALIDATED means no such path was found with the available evidence; UNKNOWN means assessment could not complete. Revocation and AIA retrieval are not performed. Alternative paths are not enumerated. The trust store fingerprint identifies the anchor certificate set, not OS policy settings. The root signature is reported but is not used to verify the selected path. Exposure includes observed peer certificates and the validated path, not just the path used by a client.

The default exit code remains collection-oriented; use --require-valid-path to also return 2 when the trust path is not validated. A successful scan is not a finding of safety.

## Tests

```sh
python -m unittest discover -s tests -v
```

License: MIT.
