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

`ecc: true` indicates an ECC dependency, `false` indicates a recognized non-ECC family, `null` indicates unknown. It never indicates exploitability. Peer certificates are not necessarily a complete trust chain. The path_validation object separately records a path reconstructed from the same presented certificates using cryptography WebPKI server policy and the selected trust store, including hostname/IP identity verification. OpenSSL diagnostic verification is separate and does not abort collection. This is a scoped inventory assessment, not a substitute for application-specific trust enforcement. One handshake cannot enumerate all supported groups or alternate chains. Unsupported algorithms or groups may be unknown. No JKS, PKCS#12, HSM, cloud inventory or SSH support in v0.6.0. Files must be supplied explicitly as PEM or DER. Reports include certificate subjects and endpoint names; handle as internal inventory data.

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

## OpenShift and Kubernetes self-service inventory

Requires an installed, authenticated oc CLI and authorization for the chosen scope. Discovery uses the current context; it never logs in, changes project, creates pods, reads Secrets, executes containers or port-forwards.

```sh
eccscan --openshift --discover-only
eccscan --openshift -n my-project
eccscan --openshift -n app-dev -n app-uat --ca-file corporate-ca.pem
eccscan --openshift --accessible-namespaces
eccscan --openshift --all-namespaces --discover-only
```

Native Kubernetes uses kubectl instead of oc:

```sh
eccscan --kubernetes --discover-only
eccscan --kubernetes -n my-namespace
eccscan --kubernetes --accessible-namespaces --discover-only
eccscan --kubernetes --all-namespaces --discover-only
```

Native mode uses the current kubeconfig namespace (default when unset), skips OpenShift-specific Routes, and enumerates namespaces when authorized. Kubernetes does not offer a general API to enumerate all namespaces in which a user has any permissions; if namespace listing is denied, supply explicit namespaces. The current namespace remains usable without cluster-wide listing permissions.

Review discovery-only output before probing. Only scan endpoints you are authorized to access. Project listing is best-effort, not proof that all projects with partial RBAC permissions are visible. Full-cluster mode requires the corresponding list permissions; denied APIs are recorded as gaps. The discovery report is separate from the endpoint batch schema.

Admitted edge routes are scanned individually: shared ingress certificate and policy equivalence cannot yet be proven, so no cross-host deduplication is performed. Passthrough and re-encrypt routes enumerate the frontend and matching Pod-referenced EndpointSlice or Endpoints entries, including alternate services and not-ready endpoints. Ambiguous ports, external/non-Pod backends and multiple routers are recorded as gaps. A Pod targetRef is inventory evidence, not a network identity guarantee.

Re-encrypt backend probes use a service DNS identity as an assessment hypothesis and sanitized public destination CA certificates when configured. They do not reproduce router SNI, TLS policy or trust configuration. Consequently backend observations remain PARTIAL, and a negative ECC result is UNKNOWN for that connection. Raw Route objects may contain private keys in process memory when using oc get; raw API output is never serialized, cached or logged by this tool. Environments prohibiting even transient access to these fields should not run Route discovery.

Service TLS candidates are inferred from explicit port names or appProtocol, not arbitrary port scanning. Service DNS and Pod endpoints, headless services and declared LoadBalancer addresses are supported where reachable. NodePort node enumeration, ExternalName, standalone Pods, service mesh mTLS and Gateway backend inference remain gaps or unsupported. Ingress TLS hosts and programmed Gateway HTTPS/TLS listeners with concrete hostnames are supported; wildcard hosts and backend TLS require additional evidence.

The scanner respects environment proxy configuration unless explicitly configured otherwise. Internal endpoints may be unreachable from a developer laptop; use an existing authorized runner on the appropriate network. No fallback to bypass a proxy. Results report gaps and per-connection observations; exit 2 indicates gaps or incomplete probes, not a vulnerability verdict. OpenShift discovery has fixture-based tests, not real-cluster validation.

## Enterprise offline discovery

```sh
eccscan --discover-config Jenkinsfile --discover-config settings.xml --discover-config .git/config > candidates.json
eccscan --profile github-copilot > copilot-candidates.json
eccscan --discover-config settings.xml --emit-targets > endpoints.txt
eccscan --targets-file endpoints.txt --ca-file corporate-ca.pem
```

Review candidate reports and target lists before scanning. Discovery never connects to endpoints, executes configuration, resolves variables, follows redirects or recursively traverses directories. Supply explicitly approved regular UTF-8 files (up to 2 MiB each): Jenkinsfile, Maven, Gradle, npm, pip, Git config and common configuration formats. Extraction is lexical, not a full parser; URLs in examples or comments may be candidates and nonliteral URLs may be missed. The report contains normalized scheme/host/port, source indices and line numbers, not userinfo, URL paths, queries, fragments, raw configuration or source paths. Endpoint hostnames themselves may be sensitive inventory data.

Only supported TLS URI schemes become candidates. Plaintext or unsupported schemes, malformed and dynamic URLs produce gaps. SSH/SCP syntax, variable resolution and application-specific runtime dependency discovery are not implemented. --emit-targets emits candidates only; inspect the JSON report separately for provenance and gaps. Discovery exit 2 indicates gaps or no candidates, even when a usable target list was emitted. No automatically chained scan is allowed.

The github-copilot profile is a dated, offline seed list of concrete hosts from the official [Copilot allowlist](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference), reviewed 2026-12-08. It is not a complete allowlist, traffic capture, connectivity test or statement of actual service use. Wildcards and tenant-specific endpoints are reported as unresolved, never expanded automatically. Add concrete hosts from approved IDE/proxy logs or administrator-provided inventories. TLS observations do not require SSO login but do not establish access to the application.

Java JKS/PKCS12 truststore parsing and authenticated proxies remain unsupported. Use an approved public PEM CA export for --ca-file.

## Offline reporting and comparison

```sh
eccscan report --input developer=dev.json --input runner=runner.json > aggregate.json
eccscan report --input developer=dev.json --input runner=runner.json --format html > exposure.html
eccscan report --input developer=dev.json --format csv > connections.csv
eccscan report --input developer=current.json --baseline developer=baseline.json > changes.json
```

Supply one original JSON inventory per unique observation-point label. Labels are operator-provided; use different labels for different clusters, network paths or collection contexts. Input files are read only, up to 64 MiB each. SHA-256 identifies source bytes for provenance, not authenticity. Keep original JSON files for full certificate evidence and diagnostics. The aggregate retains certificate fingerprints, selected handshake and trust metadata, per-source gap counts and reasons, and normalized observations. No network requests or telemetry.

Observation coverage means observed, established connections with a validated path and recorded fingerprints divided by listed nonduplicate connection rows. Failed, partial, invalid and planned rows remain in the denominator; validated duplicate references are counted separately. Inaccessible or undiscovered resources are reported as gaps rather than invented endpoint counts. A missing denominator is null, not 100 percent. This metric is not enterprise-wide coverage, algorithm completeness or a security verdict. Static discovery candidates are planned, not observed. Legacy and certificate-only inputs without per-target evidence are retained as provenance and a coverage gap, not treated as connection inventories.

Comparison matches observation point, platform, resource, endpoint, identity, proxy and requested TLS version. It records changes in selected evidence and fingerprints. Ambiguous or unmatchable rows remain explicit. A row missing from the current report does not establish that the endpoint was decommissioned. Different trust stores may change path results. Reports without requested TLS version cannot be matched reliably. CSV exports observation rows only; use JSON or HTML for gap summaries and comparison. HTML escapes report values and uses no JavaScript; spreadsheet-sensitive CSV cells are prefixed to reduce formula-injection risk. Exit 0 means reporting completed, not that the inputs had no gaps.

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
