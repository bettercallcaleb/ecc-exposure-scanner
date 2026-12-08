# ECC Exposure Scanner

**ECC under threat. Know your cryptographic blast radius.**

Scan for elliptic-curve cryptography (ECC) exposure across X.509 certificates, PKI chains, ECDSA signatures, and TLS ECDHE key exchange. Built for authorized security teams and post-quantum cryptography (PQC) migration planning. ECC exposure is **not** a confirmed vulnerability or proof of cryptographic compromise. The project does not implement cryptanalysis or attack testing.

## Install

```sh
git clone https://github.com/bettercallcaleb/ecc-exposure-scanner.git
cd ecc-exposure-scanner
```

Requires Python 3.10+, cryptography 42+, and the OpenSSL CLI for optional TLS probes.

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

`ecc: true` indicates an ECC dependency, `false` indicates a recognized non-ECC family, `null` indicates unknown. It never indicates exploitability. Peer certificates are not a verified or complete trust chain; supply local root/intermediate certificates separately. OpenSSL certificate verification results are recorded, but verification failures do not abort collection. Do not use this CLI to establish trust. One handshake cannot enumerate all supported groups or alternate chains. Unsupported algorithms or groups may be unknown. No JKS, PKCS#12, HSM, cloud inventory or SSH support in v0.1.0. Files must be supplied explicitly as PEM or DER. Reports include certificate subjects and endpoint names; handle as internal inventory data.

Exit codes: 0 = collection succeeded (not a security pass), 2 = invalid arguments or collection errors. Partial results remain in JSON when collection errors occur.

## Tests

```sh
python -m unittest discover -s tests -v
```

License: MIT.
