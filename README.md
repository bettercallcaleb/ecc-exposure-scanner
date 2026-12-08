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

Only connect to systems you own or are authorized to inventory. File-only mode makes no network requests. TLS mode makes one ordinary TLS connection per unique explicit target per invocation; no network discovery, brute force, private-key extraction or protocol downgrade attacks. Use separate invocations for distinct TLS versions. Batch targets are processed sequentially.

The JSON output separates subject public-key family/curve, issuer signature algorithm OID, certificate SHA-256 fingerprint, CA Basic Constraints, and observed TLS key exchange, cipher and peer signature type. An RSA leaf signed by an ECC CA is still an ECC dependency. An RSA chain with an X25519 handshake also has an ECC dependency. Hybrid X25519+ML-KEM groups still contain an ECC component; this does not imply hybrid compromise.

`ecc: true` indicates an ECC dependency, `false` indicates a recognized non-ECC family, `null` indicates unknown. It never indicates exploitability. Peer certificates are not necessarily a complete trust chain. The path_validation object separately records a path reconstructed from the same presented certificates using cryptography WebPKI server policy and the selected trust store, including hostname/IP identity verification. OpenSSL diagnostic verification is separate and does not abort collection. This is a scoped inventory assessment, not a substitute for application-specific trust enforcement. One handshake cannot enumerate all supported groups or alternate chains. Unsupported algorithms or groups may be unknown. No JKS, PKCS#12, HSM, cloud inventory or SSH support in v0.3.0. Files must be supplied explicitly as PEM or DER. Reports include certificate subjects and endpoint names; handle as internal inventory data.

Exit codes: 0 = collection succeeded (not a security pass), 2 = invalid arguments or collection errors. Partial results remain in JSON when collection errors occur.

## Endpoint batches and proxies

```sh
eccscan --target https://jenkins.internal --target ldaps://directory.internal --ca-file corporate-ca.pem
eccscan --targets-file endpoints.txt --require-valid-path
eccscan --target smtp://mail.internal:587 --direct
eccscan --target https://artifactory.internal --proxy http://proxy.internal:3128
```

The UTF-8 target file contains one explicitly authorized endpoint per line, optionally with blank lines or full-line # comments. Targets accept host, host:port, bracketed IPv6, or a supported URL scheme. HTTPS paths are ignored; credentials, queries and fragments are rejected and not echoed. No HTTP requests, redirects or SSO credentials are required.

Direct TLS schemes: https, tls, ldaps, smtps, amqps, imaps, pop3s. STARTTLS adapters delegated to OpenSSL: smtp, ldap, imap, pop3, postgresql, mysql, nntp, ftps (explicit FTP TLS). SMTP STARTTLS and HTTP CONNECT are locally integration-tested; other upgrade protocols are not yet integration-tested. TLS 1.2/1.3 selection remains available. TLS 1.0/1.1 are not explicitly supported.

New batch mode honors HTTPS_PROXY, ALL_PROXY, HTTP_PROXY (in that order) and NO_PROXY using Python environment proxy matching. Only unauthenticated HTTP CONNECT is supported; authenticated, HTTPS and SOCKS proxies are rejected without direct fallback. No PAC or OS proxy auto-discovery. Explicit --proxy overrides environment bypass rules; --direct opts out of environment proxy discovery only when authorized. Legacy --tls-host retains direct mode by default; use --proxy-env or --proxy for corporate networks. Do not bypass enterprise network policy.

Results describe the chain visible from the scanner; when a proxy is used, upstream visibility remains UNKNOWN. Even a direct connection may traverse a transparent inspection appliance. No claim is made about unseen backend connections or the absence of TLS inspection.

target_results associates observations, errors and duplicate_of references with each input. Equivalent host/port/upgrade/identity/proxy/version targets are probed once per run; this is not a guarantee of coverage across all load-balanced instances. OBSERVED describes collection and one validated path; PARTIAL and ERROR are not security passes. Batch mode is sequential; no automatic retries, background jobs or resume in this version.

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
