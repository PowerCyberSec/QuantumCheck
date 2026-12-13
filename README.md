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

### TLS Analysis Results
![TLS Analysis Results](docs/images/02-resultado-analise.png)

### Certificate Details
![Certificate Details](docs/images/03-certificado.png)

### Recommendations and Export Options
![Recommendations and Export Options](docs/images/04-recomendacoes.png)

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

- Version 0.1.0 focuses on external HTTPS/TLS assessment on port 443.
- It does not assess SSH, DNSSEC, VPNs, internal PKI, packet captures, or encryption at rest.
- Hybrid-group availability depends on the local OpenSSL build and the remote endpoint.
- A failed handshake or missing negotiated-group evidence is not proof that post-quantum support is absent.
- Certificate signatures and TLS key exchange serve different purposes and are assessed separately.
- The tool does not discover origin servers, bypass CDNs, exploit vulnerabilities, authenticate to targets, or change target configurations.
- The output is not a certification, compliance attestation, or official NIST score.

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