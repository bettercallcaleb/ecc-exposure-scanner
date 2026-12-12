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
eccscan leaf.pem chain.pem root.der --output ~/eccscan-private/inventory.json
eccscan --tls-host localhost --port 8443 --tls-version 1.3 --output ~/eccscan-private/tls.json
eccscan --tls-host localhost --port 8443 --tls-version 1.2 --output ~/eccscan-private/tls12.json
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

Admitted edge routes are scanned individually: shared ingress certificate and policy equivalence cannot yet be proven, so no cross-host deduplication is performed. Passthrough and re-encrypt routes enumerate the frontend and matching Pod-referenced EndpointSlice or Endpoints entries, including positive-weight alternate services and not-ready endpoints. Weight-zero Route backends are excluded from Route backend probes and recorded as explicit gaps; independent Service discovery may still include the same Service. Route backend rows retain the effective weight. Ambiguous ports, external/non-Pod backends and multiple routers are recorded as gaps. A Pod targetRef is inventory evidence, not a network identity guarantee.

Re-encrypt backend probes use a service DNS identity as an assessment hypothesis and sanitized public destination CA certificates when configured. They do not reproduce router SNI, TLS policy or trust configuration. Consequently backend observations remain PARTIAL, and a negative ECC result is UNKNOWN for that connection. Raw Route objects may contain private keys in process memory when using oc get; raw API output is never serialized, cached or logged by this tool. Environments prohibiting even transient access to these fields should not run Route discovery.

Service TLS candidates are inferred from explicit port names or appProtocol, not arbitrary port scanning. Service DNS and Pod endpoints, headless services and declared LoadBalancer addresses are supported where reachable. NodePort node enumeration, ExternalName, standalone Pods, service mesh mTLS and Gateway backend inference remain gaps or unsupported. Ingress TLS hosts and programmed Gateway HTTPS/TLS listeners with concrete hostnames are supported; wildcard hosts and backend TLS require additional evidence.

The scanner respects environment proxy configuration unless explicitly configured otherwise. Internal endpoints may be unreachable from a developer laptop; use an existing authorized runner on the appropriate network. No fallback to bypass a proxy. Results report gaps and per-connection observations; exit 2 indicates gaps or incomplete probes, not a vulnerability verdict. OpenShift discovery has fixture-based tests, not real-cluster validation.

## Enterprise offline discovery

```sh
eccscan --discover-config Jenkinsfile --discover-config settings.xml --discover-config .git/config --output ~/eccscan-private/candidates.json
eccscan --profile github-copilot --output ~/eccscan-private/copilot-candidates.json
eccscan --discover-config settings.xml --emit-targets --output ~/eccscan-private/endpoints.txt
eccscan --targets-file ~/eccscan-private/endpoints.txt --ca-file corporate-ca.pem
```

Review candidate reports and target lists before scanning. Discovery never connects to endpoints, executes configuration, resolves variables, follows redirects or recursively traverses directories. Supply explicitly approved regular UTF-8 files (up to 2 MiB each): Jenkinsfile, Maven, Gradle, npm, pip, Git config and common configuration formats. Extraction is lexical, not a full parser; URLs in examples or comments may be candidates and nonliteral URLs may be missed. The report contains normalized scheme/host/port, source indices and line numbers, not userinfo, URL paths, queries, fragments, raw configuration or source paths. Endpoint hostnames themselves may be sensitive inventory data.

Only supported TLS URI schemes become candidates. Plaintext or unsupported schemes, malformed and dynamic URLs produce gaps. SSH/SCP syntax, variable resolution and application-specific runtime dependency discovery are not implemented. --emit-targets emits candidates only; inspect the JSON report separately for provenance and gaps. Discovery exit 2 indicates gaps or no candidates, even when a usable target list was emitted. No automatically chained scan is allowed.

The github-copilot profile is a dated, offline seed list of concrete hosts from the official [Copilot allowlist](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference), reviewed 2026-12-09. It is not a complete allowlist, traffic capture, connectivity test or statement of actual service use. Wildcards and tenant-specific endpoints are reported as unresolved, never expanded automatically. Add concrete hosts from approved IDE/proxy logs or administrator-provided inventories. TLS observations do not require SSO login but do not establish access to the application.

Java JKS/PKCS12 truststore parsing and authenticated proxies remain unsupported. Use an approved public PEM CA export for --ca-file.

## Local-only result storage

All reports, discovery candidates and exports are saved locally by default, under ~/.eccscan-results in unique files. The default directory must be owned by the invoking user and have mode 0700; output files are created with mode 0600, atomically published without replacing existing files, and never automatically uploaded. No report data is printed on stdout unless explicitly requested using --stdout. The CLI rejects unsafe output directories and existing destinations instead of falling back to stdout. Protected persistence currently requires a POSIX filesystem with the relevant file descriptor, hard-link and synchronization semantics. Windows support for secure default persistence is not yet implemented.

To choose a destination, first create an owner-only directory:

```sh
mkdir -m 700 ~/eccscan-private
eccscan --discover-config settings.xml --output ~/eccscan-private/candidates.json
eccscan --discover-config settings.xml --emit-targets --output ~/eccscan-private/endpoints.txt
eccscan --targets-file ~/eccscan-private/endpoints.txt --output ~/eccscan-private/scan.json
```

Select a genuinely local, non-synchronized filesystem; the scanner cannot enforce host/cloud backup or filesystem policies. Explicit --stdout is intended only for approved workflows and may expose data to CI logs or shell redirection. The scanner does not send reports, telemetry, crash reports or LLM requests. Authorized TLS probes and cluster API discovery necessarily communicate with their targets. Cluster probes refuse inherited non-bypassed proxy settings unless --proxy-env or --proxy is explicitly supplied, instead of silently falling back to a direct connection.

## Offline reporting and comparison

```sh
eccscan report --input developer=dev.json --input runner=runner.json --output ~/eccscan-private/aggregate.json
eccscan report --input developer=dev.json --input runner=runner.json --format html --output ~/eccscan-private/exposure.html
eccscan report --input developer=dev.json --format csv --output ~/eccscan-private/connections.csv
eccscan report --input developer=current.json --baseline developer=baseline.json --output ~/eccscan-private/changes.json
```

Supply one original JSON inventory per unique observation-point label. Labels are operator-provided; use different labels for different clusters, network paths or collection contexts. Input files are read only, up to 64 MiB each. SHA-256 identifies source bytes for provenance, not authenticity. Keep original JSON files for full certificate evidence and diagnostics. The aggregate retains certificate fingerprints, selected handshake and trust metadata, backend readiness and Route weight where available, per-source gap counts and reasons, and normalized observations. Declared exposure unsupported by the structured certificate or handshake evidence is downgraded to UNKNOWN with an explicit gap; input digests do not authenticate evidence. No network requests or telemetry.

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


### Network observation scope

Use `--probe-scope frontend` on a developer workstation when Pod IPs and service DNS are not reachable. Use `--probe-scope internal` from an approved existing in-cluster runner with the scanner, OpenSSL, appropriate trust bundles, and authorized CLI access. Frontend scope also includes externally exposed load balancer connections; internal scope includes service and Pod backend connections. Default remains all. Out-of-scope rows remain PLANNED/UNKNOWN with explicit coverage gaps and are not silently removed from the denominator. The scanner does not create a runner, execute in other Pods, or open tunnels automatically.

```sh
eccscan --openshift -n my-project --probe-scope frontend --direct
eccscan --openshift -n my-project --probe-scope internal --direct
```

Use distinct observation-point labels for aggregation. A successful TLS handshake does not prove hostname or CA trust. Direct backend observation does not establish the router's actual re-encrypt trust policy.

## Control-plane protection (cluster mode)

Cluster discovery executes one CLI command at a time, with a minimum one-second interval between command starts, list pagination of 100 items, a maximum of 100 commands and a five-minute discovery budget. Per-command timeout is capped by the remaining budget. API rate-limit indications, timeouts, other API failures and invalid responses stop further discovery and prevent active TLS probes in that run; there are no scanner-level automatic retries. Permission denials and absent resource types are recorded separately. List pagination, discovery requests and retries inside oc/kubectl are controlled by those clients, not by the scanner's command limiter; this is not a strict HTTP request-per-second guarantee. Current-project lookup counts as one command. Budgets are checked at command boundaries, not a hard wall-clock cap for local processing.

Cluster TLS probes are also sequential, with a minimum 0.5-second start interval, up to 500 probe commands and a ten-minute command-start budget. Three consecutive transport/handshake failures stop further probes. Certificate trust exceptions alone are not transport failures. Partial results remain available with explicit guard stop reasons and exit 2 when gaps or incomplete rows exist. No automatic restart. These limits are per scanner process, not a distributed concurrency quota. Use approved scopes, avoid overlapping runs, and coordinate large-cluster inventory with the platform owner. No direct etcd access. Explicit non-cluster endpoint batch mode retains its prior behavior.

### Strict API transport (preview)

Use explicit HTTPS API origin, CA bundle, bearer-token file, and namespace scope. No kubeconfig credential extraction, implicit proxy, redirects, or CLI fallback. The token file is re-read for every request; use an approved, short-lived, namespace-scoped read-only Service Account credential. The API CA is distinct from the TLS endpoint assessment CA.

```sh
eccscan --openshift -n my-project --discover-only --api-transport strict \
  --api-server https://api.example.com:6443 \
  --api-ca-file /approved/api-ca.pem \
  --api-token-file /approved/token
```

Strict mode sends one HTTPS GET at a time, waits at least one second after the preceding request worker finishes, and applies a 100-request / 300-second discovery budget, page size 100, 4 MiB response limit and total inventory limits of 10,000 objects / 64 MiB. The isolated request worker has a subprocess timeout, including response streaming, bounded by remaining budget. Process creation and local CPU processing are not hard real-time bounded. An HTTP 429, authentication failure, expired/inconsistent snapshot, repeated token, invalid response or transport failure stops discovery without retry and suppresses active TLS probing. Numeric Retry-After is recorded, not used to restart. Incomplete resource lists are discarded, with gaps retained. Gateway discovery uses the v1 API; unsupported versions are not auto-negotiated.

Existing default CLI compatibility mode still limits commands, not individual underlying HTTP requests. Strict mode must be selected explicitly; it supports bearer authentication, not arbitrary kubeconfig exec plugins, client-certificate credentials or API proxies. Cluster scans also use a nonblocking owner-only per-user local filesystem lock. It does not coordinate different users, hosts, containers or filesystems. Coordinate broader deployment with platform administrators; no cluster-wide capacity guarantee is implied. All scan data and credentials remain local except authorized API/TLS communications.

### Preview remediation policy

The repository includes `risk-policy.json`, a dated, editable preview policy for
offline decision support. It is not an enterprise-approved policy or a
vulnerability database.

```sh
eccscan --target https://example.com:443 --direct --output "$HOME/.eccscan-results/example.json"
eccscan report --input "public=$HOME/.eccscan-results/example.json" \
  --policy risk-policy.json --format html
```

Create the owner-only output directory first with `mkdir -m 700 -p ~/.eccscan-results`.
Use a new report filename for each scan. Reports are written locally by default.
P1 is a conditional browser-policy applicability check, not proof of a confirmed
vulnerability or outage. Review actual client trust chains and vendor guidance
before remediation. Certificate trust exceptions and discovery gaps remain separate.
The policy matches supported algorithm names and usage roles; newly introduced
algorithm identifiers may require a scanner update.

Version 0.6.0 supports the documented scan modes and conservative evidence-based
classification. It does not certify production control-plane capacity.

### Report provenance and decision semantics

JSON and HTML reports include UTC generation time, tool/runtime versions and the
OpenSSL CLI version when TLS evidence was collected (best-effort local version
query). Aggregation preserves each source's claimed metadata and SHA256 input
digest; legacy reports have no source metadata. These are not authenticated
timestamps or proof of execution. CSV remains an observation export.

Explicit CA bundles and system-enumerated CA stores are distinguished; neither
proves browser trust-program membership. P1 remains conditional. Static RSA
cipher suites are identified from a conservative pre-TLS-1.3 allowlist; this
does not imply that RSA or the cipher is secure. The Copilot GitHub.com seed
includes seven documented WSS endpoints; WSS scans TLS only, not WebSocket
application behavior. Wildcards are never expanded.

### Cryptographic migration readiness (preview)

Use existing inventory files to assess observed RSA leaf and CA key sizes separately from negotiated key establishment and certificate authentication:

```sh
eccscan report --input public=scan.json --migration-readiness --format html
eccscan report --input public=current.json --baseline public=previous.json --migration-readiness
```

The reference RSA target is 3072 bits by the end of 2030 (Canadian Cyber Centre ITSP.40.111). The Government of Canada PQC roadmap (ITSM.40.001) identifies end-2031 and end-2035 migration milestones. These are reference guidance, not automatically applicable enterprise or bank requirements. The assessment is offline, opt-in, and reports observed evidence only; a classical handshake does not prove lack of PQC support. PQC key establishment does not establish PQC authentication. Unknown and untested observations are retained; enterprise readiness is not assessed. The current scanner does not provide sufficient PQC certificate authentication evidence for a positive readiness classification. RSA strength is not quantum resistance. Original inventory files remain the evidence source.
