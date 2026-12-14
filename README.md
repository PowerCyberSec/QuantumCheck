# QuantumCheck

QuantumCheck is a local tool for an initial external assessment of a domain’s post-quantum cryptographic readiness, focused on TLS. It collects evidence from the public HTTPS endpoint and generates HTML, JSON, and PDF reports.

> **Version:** 0.1.0 (initial release)
> **Scope:** Results describe only the endpoint and TLS negotiations actually tested. They are not a certification, a full security audit, or a guarantee of post-quantum security.

[Leia em português (Brasil)](README.pt-BR.md)

## Features

- Checks HTTPS connectivity on TCP port 443.
- Collects the certificate presented by the tested endpoint.
- Evaluates TLS 1.3 key-exchange behavior when supported by the installed OpenSSL build and the remote endpoint.
- Tests the configured hybrid group `X25519MLKEM768` and classical group `X25519` in separate TLS negotiations.
- Reports the observed key-exchange group, certificate metadata, certificate-chain validation results, and evidence-based recommendations.
- Generates HTML, JSON, and PDF reports.
- Runs locally and does not send telemetry. Report packages are kept in process memory while the local application is running; they are not automatically written to disk.

## Screenshots

### Home Page
![QuantumCheck Home Page](docs/images/01-tela-inicial.png)

### PDF Report — Page 1
![QuantumCheck PDF Report - Page 1](docs/images/01-relatorio-pagina-1.png)

### PDF Report — Page 2
![QuantumCheck PDF Report - Page 2](docs/images/02-relatorio-pagina-2.png)

## Requirements

- Python 3.11 or newer.
- OpenSSL 3.5 or newer is recommended for `X25519MLKEM768` testing. The exact available groups depend on the installed OpenSSL build.
- Network access to the target endpoint.
- Authorization to assess the domain and service.

## Installation

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run

From the repository root, start the local application:

```bash
python main.py
```

Open <http://127.0.0.1:8000> in your browser. The application is configured to listen on the loopback interface only. Enter a domain you own or are authorized to assess. Version 0.1.0 evaluates HTTPS on port 443.

## Run the tests

Install development dependencies and run the test suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

## Assessment methodology

The scanner resolves the target hostname, validates the resolved addresses, selects a reachable public IP, and uses the hostname for TLS SNI. It then performs certificate collection/validation and separate TLS 1.3 negotiations for the configured key-exchange groups.

The hybrid and classical group tests are independent negotiations; they are not simultaneous groups within one TLS session. Certificate public-key and signature algorithms are reported separately from the TLS key-exchange group.

## Classification

- **PQC OBSERVED:** the configured hybrid group was confirmed as the negotiated TLS 1.3 group for the tested endpoint.
- **PQC NOT DEMONSTRATED:** the test did not confirm the requested hybrid group under the conditions tested. This does not prove that the service lacks support in other configurations or client environments.
- **INCONCLUSIVE:** the available evidence was insufficient to make either determination.

A positive result applies only to the public endpoint observed by the scanner. If a CDN, WAF, reverse proxy, or load balancer terminates TLS, the result describes that public TLS termination point and does not establish the cryptographic configuration of the origin connection.

## Limitations

QuantumCheck provides an initial external assessment of post-quantum TLS readiness. Its results are subject to the following limitations:

- **Limited assessment scope:** Version 0.1.0 focuses on external HTTPS/TLS assessment on TCP port 443. It does not assess SSH, DNSSEC, VPNs, internal PKI, packet captures, or encryption at rest.
- **Single endpoint assessment:** Only one selected endpoint is evaluated. Results do not represent the entire organization's infrastructure.
- **Single IP selection:** The scanner validates DNS responses and selects one reachable public IP address for the assessment. It does not evaluate all resolved addresses, load balancer nodes, or geographic locations.
- **Limited infrastructure visibility:** When a domain uses a CDN, WAF, reverse proxy, or load balancer that terminates TLS, the results describe the public TLS termination endpoint and do not establish the cryptographic configuration of the origin connection.
- **TLS 1.3 and OpenSSL dependency:** Hybrid-group availability depends on the remote endpoint and the capabilities of the locally installed OpenSSL build.
- **Independent negotiations:** Hybrid and classical groups are tested in separate TLS handshakes. Results do not indicate that both groups were negotiated simultaneously in one session.
- **Inconclusive results:** A failed handshake, timeout, unsupported group, or missing negotiated-group evidence does not prove that post-quantum support is absent in other configurations or client environments.
- **Certificate signatures are separate:** Certificate signatures and TLS key exchange serve different purposes and are assessed independently. Observing a hybrid key exchange does not mean the certificate uses a post-quantum signature algorithm.
- **No comprehensive cryptographic inventory:** The tool does not inspect internal systems, applications, private network paths, or the organization's complete cryptographic inventory.
- **No active exploitation or configuration changes:** QuantumCheck does not discover origin servers, bypass CDNs, exploit vulnerabilities, authenticate to targets, or modify target configurations.
- **Time-dependent results:** DNS responses, certificates, endpoint configurations, and CDN behavior may change after an assessment.
- **No certification or compliance guarantee:** The output is not a certification, compliance attestation, comprehensive security audit, or official NIST score.

QuantumCheck is an evidence-based assessment tool intended to provide visibility into the TLS behavior actually tested. It does not guarantee post-quantum security or certify the readiness of an entire organization.

## Security and authorized use

Use QuantumCheck only against domains and services you own or are explicitly authorized to assess. The scanner is designed for bounded, external TLS checks. It does not attempt authentication or exploitation.

The application binds to loopback by default. Keep it local and do not expose the development server to an untrusted network.

## Technical references

- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [OpenSSL `s_client` documentation](https://docs.openssl.org/3.5/man1/openssl-s_client/)

These references inform the technical context. They do not imply that NIST certifies, endorses, or has evaluated QuantumCheck.

## License

QuantumCheck is distributed under the MIT License. See [LICENSE](LICENSE).

## Author

**Johnny Messias**  
Cybersecurity Specialist | Creator of QuantumCheck

GitHub: [@PowerCyberSec](https://github.com/PowerCyberSec)