import ipaddress
import re
import socket
import ssl
import subprocess
import threading
from datetime import datetime, timezone

import dns.exception
import dns.resolver

from quantumcheck.config import (
    GRUPOS_TLS,
    PORTA_HTTPS_PADRAO,
    TEMPO_LIMITE_SEGUNDOS,
)


LIMITE_SAIDA_OPENSSL = 16_384
LIMITE_CERTIFICADO_BYTES = 1_048_576
LIMITE_ENTRADAS_SAN = 100
TEMPO_LIMITE_DNS_SEGUNDOS = 5
TEMPO_LIMITE_CONEXAO_TCP_SEGUNDOS = 3
TAMANHO_BLOCO_OPENSSL = 4_096


def _resolver_dns_com_limite(dominio: str) -> list:
    """Resolve A and AAAA records within one bounded DNS lifetime."""
    resolvedor = dns.resolver.Resolver(configure=True)

    try:
        nome_absoluto = f"{dominio.rstrip('.')}."
        respostas = resolvedor.resolve_name(
            nome_absoluto,
            family=socket.AF_UNSPEC,
            lifetime=TEMPO_LIMITE_DNS_SEGUNDOS,
            raise_on_no_answer=False,
        )
    except dns.exception.Timeout as erro:
        raise TimeoutError(
            "A resolução DNS excedeu o tempo limite."
        ) from erro
    except dns.resolver.NXDOMAIN as erro:
        raise ValueError(
            "Não foi possível resolver o domínio informado."
        ) from erro
    except dns.resolver.NoNameservers as erro:
        raise ValueError(
            "Os servidores DNS não conseguiram responder à consulta."
        ) from erro
    except dns.resolver.NoAnswer as erro:
        raise ValueError(
            "O domínio não retornou endereços IP."
        ) from erro
    except dns.exception.DNSException as erro:
        raise ValueError(
            "Ocorreu um erro durante a resolução DNS."
        ) from erro
    except OSError as erro:
        raise ValueError(
            "Não foi possível consultar a configuração de DNS do sistema."
        ) from erro

    return list(respostas.addresses())


def _endereco_aceita_conexao(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Checks TCP reachability without resolving the hostname again."""
    familia = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    destino = (str(ip), PORTA_HTTPS_PADRAO, 0, 0) if ip.version == 6 else (str(ip), PORTA_HTTPS_PADRAO)

    try:
        with socket.socket(familia, socket.SOCK_STREAM) as conexao:
            conexao.settimeout(TEMPO_LIMITE_CONEXAO_TCP_SEGUNDOS)
            conexao.connect(destino)
        return True
    except OSError:
        return False


def _resolver_destino(dominio: str) -> str:
    """Validates all DNS addresses and selects the first TCP-reachable public IP."""
    enderecos = list(dict.fromkeys(_resolver_dns_com_limite(dominio)))

    if not enderecos:
        raise ValueError("O domínio não retornou endereços IP.")

    ips = []
    for endereco in enderecos:
        try:
            ip = ipaddress.ip_address(endereco)
        except ValueError as erro:
            raise ValueError(
                "A resolução DNS retornou um endereço inválido."
            ) from erro

        if not ip.is_global:
            raise ValueError(
                "A análise foi bloqueada porque o domínio "
                "resolve para um endereço IP não público."
            )
        ips.append(ip)

    # Probe only after every DNS answer has passed the public-address check.
    for ip in ips:
        if _endereco_aceita_conexao(ip):
            return str(ip)

    raise ValueError(
        "Nenhum endereço IP público retornado pelo DNS aceitou conexão TCP "
        f"na porta {PORTA_HTTPS_PADRAO}. Verifique a conectividade IPv4/IPv6."
    )


def _formatar_destino_openssl(ip: str) -> str:
    """Formats IPv4 and IPv6 addresses for the OpenSSL connection argument."""
    endereco = ipaddress.ip_address(ip)
    if endereco.version == 6:
        return f"[{ip}]:{PORTA_HTTPS_PADRAO}"
    return f"{ip}:{PORTA_HTTPS_PADRAO}"


def _limitar_texto(valor, limite: int) -> str:
    """Converts external output to a string and enforces a character limit."""
    if valor is None:
        return ""
    if isinstance(valor, bytes):
        valor = valor.decode("utf-8", errors="replace")
    return str(valor)[:limite]


def _capturar_saida_limitada(processo: subprocess.Popen) -> bytes:
    """Drain the child pipe while retaining no more than the configured limit."""
    saida = bytearray()

    try:
        while True:
            bloco = processo.stdout.read(TAMANHO_BLOCO_OPENSSL)
            if not bloco:
                break

            espaco_restante = LIMITE_SAIDA_OPENSSL - len(saida)
            if espaco_restante > 0:
                saida.extend(bloco[:espaco_restante])
    finally:
        processo.stdout.close()

    return bytes(saida)


def _executar_openssl_limitado(comando: list) -> tuple[bytes, int]:
    """Runs OpenSSL with bounded output storage and a strict process timeout."""
    processo = subprocess.Popen(
        comando,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        bufsize=0,
    )

    saida = bytearray()

    def consumir_saida():
        try:
            saida.extend(_capturar_saida_limitada(processo))
        except OSError:
            pass

    leitor = threading.Thread(
        target=consumir_saida,
        name="quantumcheck-openssl-output",
        daemon=True,
    )
    leitor.start()

    try:
        codigo_saida = processo.wait(timeout=TEMPO_LIMITE_SEGUNDOS)
    except subprocess.TimeoutExpired:
        try:
            processo.kill()
        except OSError:
            pass
        processo.wait()
        leitor.join()
        raise
    except BaseException:
        try:
            processo.kill()
        except OSError:
            pass
        processo.wait()
        leitor.join()
        raise

    leitor.join()
    return bytes(saida), codigo_saida


def _resumir_erro(saida: str) -> str:
    saida = _limitar_texto(saida, LIMITE_SAIDA_OPENSSL)
    linhas = [linha.strip() for linha in saida.splitlines() if linha.strip()]
    relevantes = [
        linha
        for linha in linhas
        if any(
            palavra in linha.lower()
            for palavra in (
                "error",
                "alert",
                "no protocols",
                "unsupported",
                "handshake failure",
            )
        )
    ]
    return (
        " | ".join(relevantes[-2:])[:500]
        or "Não foi possível confirmar a negociação solicitada."
    )


def _identificar_grupo(saida: str) -> str | None:
    """Extracts the negotiated key-exchange group reported by OpenSSL."""
    padroes = (
        r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)",
        r"Peer Temp Key:\s*([A-Za-z0-9_-]+)",
        r"Server Temp Key:\s*([A-Za-z0-9_-]+)",
    )
    for padrao in padroes:
        encontrado = re.search(padrao, saida, re.IGNORECASE)
        if encontrado:
            return encontrado.group(1).strip()
    return None


def _executar_openssl(dominio: str, ip: str, grupo: str) -> dict:
    """Tests a specific TLS 1.3 group against a previously resolved IP address."""
    comando = [
        "openssl",
        "s_client",
        "-connect",
        _formatar_destino_openssl(ip),
        "-servername",
        dominio,
        "-tls1_3",
        "-groups",
        grupo,
        "-brief",
        "-no-interactive",
    ]

    try:
        saida_bytes, codigo_saida = _executar_openssl_limitado(comando)
    except FileNotFoundError:
        return {
            "estado": "indisponivel",
            "grupo_solicitado": grupo,
            "detalhe": "OpenSSL não foi encontrado no PATH.",
        }
    except subprocess.TimeoutExpired:
        return {
            "estado": "timeout",
            "grupo_solicitado": grupo,
            "detalhe": "A negociação excedeu o tempo limite.",
        }
    except OSError:
        return {
            "estado": "erro",
            "grupo_solicitado": grupo,
            "detalhe": "Não foi possível executar o OpenSSL.",
        }

    saida = _limitar_texto(saida_bytes, LIMITE_SAIDA_OPENSSL)
    conexao_estabelecida = "CONNECTION ESTABLISHED" in saida.upper()
    versao_tls13 = bool(
        re.search(
            r"(?:Protocol version|Protocol):\s*TLSv1\.3",
            saida,
            re.IGNORECASE,
        )
    )
    grupo_observado = _identificar_grupo(saida)

    resultado = {
        "grupo_solicitado": grupo,
        "grupo_observado": grupo_observado,
        "codigo_saida": codigo_saida,
    }

    if not conexao_estabelecida or not versao_tls13:
        resultado.update({
            "estado": "inconclusivo",
            "detalhe": (
                "Não foi possível confirmar o estabelecimento de uma "
                "conexão TLS 1.3. A ausência de handshake não permite "
                "concluir se o grupo solicitado é suportado. "
                + _resumir_erro(saida)
            ),
        })
    elif grupo_observado is None:
        resultado.update({
            "estado": "inconclusivo",
            "detalhe": (
                "A conexão TLS 1.3 foi estabelecida, mas o grupo "
                "negociado não pôde ser identificado."
            ),
        })
    elif grupo_observado.upper() != grupo.upper():
        resultado.update({
            "estado": "grupo_diferente",
            "detalhe": "O grupo observado não corresponde ao solicitado.",
        })
    else:
        resultado.update({
            "estado": "negociado",
            "detalhe": (
                "O grupo solicitado foi identificado na negociação TLS 1.3."
            ),
        })

    return resultado


def _criar_contexto_confianca() -> tuple[ssl.SSLContext, str]:
    """
    Create a context using the Windows trusted root store when available.
    On other systems, fall back to the operating system default trust store.
    """
    enum_certificados = getattr(ssl, "enum_certificates", None)
    if enum_certificados is None:
        return ssl.create_default_context(), "repositório padrão do sistema"

    try:
        certificados = enum_certificados("ROOT")
        certificados_pem = []
        usos_permitidos = {
            "1.3.6.1.5.5.7.3.1",
            "2.5.29.37.0",
        }

        for certificado_der, encoding, confianca in certificados:
            if encoding != "x509_asn":
                continue

            if confianca is not True and not usos_permitidos.intersection(confianca):
                continue

            certificados_pem.append(
                ssl.DER_cert_to_PEM_cert(certificado_der)
            )

        if not certificados_pem:
            return (
                ssl.create_default_context(),
                "repositório padrão do sistema (fallback)",
            )

        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexto.verify_mode = ssl.CERT_REQUIRED
        contexto.check_hostname = True
        contexto.load_verify_locations(cadata="".join(certificados_pem))
        return contexto, "armazenamento de certificados raiz do Windows"

    except (OSError, ssl.SSLError, ValueError):
        return (
            ssl.create_default_context(),
            "repositório padrão do sistema (fallback)",
        )


def _coletar_certificado(dominio: str, ip: str) -> bytes:
    """Retrieves the server certificate without validating its trust chain."""
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (ip, PORTA_HTTPS_PADRAO),
        timeout=TEMPO_LIMITE_SEGUNDOS,
    ) as conexao:
        with contexto.wrap_socket(conexao, server_hostname=dominio) as tls:
            certificado_der = tls.getpeercert(binary_form=True)

    if not certificado_der:
        raise ValueError("O servidor não apresentou um certificado.")
    if len(certificado_der) > LIMITE_CERTIFICADO_BYTES:
        raise ValueError("O certificado apresentado excede o limite permitido.")
    return certificado_der


def _validar_certificado(dominio: str, ip: str) -> dict:
    """Validates the certificate chain and hostname using the trust store."""
    contexto, fonte = _criar_contexto_confianca()

    try:
        with socket.create_connection(
            (ip, PORTA_HTTPS_PADRAO),
            timeout=TEMPO_LIMITE_SEGUNDOS,
        ) as conexao:
            with contexto.wrap_socket(conexao, server_hostname=dominio) as tls:
                return {
                    "estado": "valida",
                    "detalhe": "Cadeia de certificação e hostname validados.",
                    "hostname_validado": True,
                    "fonte_confianca": fonte,
                    "versao_tls": tls.version(),
                }

    except ssl.SSLCertVerificationError as erro:
        return {
            "estado": "invalida",
            "detalhe": "A cadeia de certificação ou o hostname não foi validado.",
            "codigo_verificacao": erro.verify_code,
            "mensagem_verificacao": _limitar_texto(erro.verify_message, 300),
            "hostname_validado": (
                False if erro.verify_code == 62 else None
            ),
            "fonte_confianca": fonte,
        }
    except (socket.timeout, TimeoutError):
        return {
            "estado": "inconclusiva",
            "detalhe": "Tempo limite durante a validação do certificado.",
            "fonte_confianca": fonte,
        }
    except (OSError, ssl.SSLError):
        return {
            "estado": "erro",
            "detalhe": "Não foi possível concluir a validação do certificado.",
            "fonte_confianca": fonte,
        }


def _extrair_dados_certificado(certificado_der: bytes) -> dict:
    """Extracts cryptographic and identity data from the presented certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import UnsupportedAlgorithm

    if not isinstance(certificado_der, bytes):
        raise ValueError("O certificado recebido possui formato inválido.")
    if not certificado_der or len(certificado_der) > LIMITE_CERTIFICADO_BYTES:
        raise ValueError("O certificado recebido está vazio ou excede o limite.")

    cert = x509.load_der_x509_certificate(certificado_der)
    chave_objeto = cert.public_key()
    chave_publica = type(chave_objeto).__name__

    if hasattr(chave_objeto, "key_size"):
        chave_publica += f" ({chave_objeto.key_size} bits)"

    # Map standardized signature OIDs to stable, human-readable algorithm names.
    algoritmos_assinatura = {
        "1.2.840.113549.1.1.5": "SHA1withRSA",
        "1.2.840.113549.1.1.11": "SHA256withRSA",
        "1.2.840.113549.1.1.12": "SHA384withRSA",
        "1.2.840.113549.1.1.13": "SHA512withRSA",
        "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.10045.4.3.2": "ECDSAwithSHA256",
        "1.2.840.10045.4.3.3": "ECDSAwithSHA384",
        "1.2.840.10045.4.3.4": "ECDSAwithSHA512",
        "1.2.840.10040.4.3": "DSAwithSHA1",
        "2.16.840.1.101.3.4.3.2": "DSAwithSHA256",
        "1.3.101.112": "Ed25519",
        "1.3.101.113": "Ed448",
    }

    oid_assinatura = cert.signature_algorithm_oid.dotted_string
    algoritmo_assinatura_completo = algoritmos_assinatura.get(
        oid_assinatura,
        "Algoritmo não identificado",
    )

    try:
        algoritmo_hash_assinatura = (
            cert.signature_hash_algorithm.name.upper().replace("-", "")
            if cert.signature_hash_algorithm is not None
            else "Não aplicável"
        )
    except (UnsupportedAlgorithm, ValueError):
        algoritmo_hash_assinatura = "Não identificado"

    if algoritmo_assinatura_completo == "Algoritmo não identificado":
        algoritmo_assinatura_completo = (
            f"OID não mapeado ({oid_assinatura})"
        )

    if algoritmo_assinatura_completo.startswith("ECDSA"):
        familia_assinatura = "ECDSA"
    elif algoritmo_assinatura_completo.startswith("SHA") and "RSA" in algoritmo_assinatura_completo:
        familia_assinatura = "RSA"
    elif algoritmo_assinatura_completo == "RSASSA-PSS":
        familia_assinatura = "RSA-PSS"
    elif algoritmo_assinatura_completo.startswith("DSA"):
        familia_assinatura = "DSA"
    elif algoritmo_assinatura_completo in {"Ed25519", "Ed448"}:
        familia_assinatura = "EdDSA"
    else:
        familia_assinatura = "Não identificada"

    # Preserve the legacy field while exposing unambiguous signature metadata.
    algoritmo_assinatura = (
        algoritmo_hash_assinatura.lower()
        if algoritmo_hash_assinatura not in {"Não aplicável", "Não identificado"}
        else algoritmo_hash_assinatura
    )

    inicio = getattr(cert, "not_valid_before_utc", None)
    fim = getattr(cert, "not_valid_after_utc", None)

    if inicio is None:
        inicio = cert.not_valid_before.replace(tzinfo=timezone.utc)
    if fim is None:
        fim = cert.not_valid_after.replace(tzinfo=timezone.utc)

    agora = datetime.now(timezone.utc)

    sujeito = cert.subject.rfc4514_string()
    nomes_comuns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    nome_comum = nomes_comuns[0].value if nomes_comuns else None

    try:
        extensao_san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        san_presente = True
        nomes_dns = extensao_san.value.get_values_for_type(x509.DNSName)
        enderecos_ip = [
            str(endereco)
            for endereco in extensao_san.value.get_values_for_type(x509.IPAddress)
        ]
        outros_nomes = [
            str(nome)
            for nome in extensao_san.value
            if not isinstance(nome, (x509.DNSName, x509.IPAddress))
        ]
        nomes_dns = nomes_dns[:LIMITE_ENTRADAS_SAN]
        enderecos_ip = enderecos_ip[:LIMITE_ENTRADAS_SAN]
        outros_nomes = outros_nomes[:LIMITE_ENTRADAS_SAN]
    except x509.ExtensionNotFound:
        san_presente = False
        nomes_dns = []
        enderecos_ip = []
        outros_nomes = []

    return {
        "sujeito": _limitar_texto(sujeito, 1000),
        "identidade_certificado": _limitar_texto(sujeito, 1000),
        "nome_comum": _limitar_texto(nome_comum, 500) if nome_comum else None,
        "san": {
            "presente": san_presente,
            "dns": nomes_dns,
            "ips": enderecos_ip,
            "outros": outros_nomes,
        },
        "emissor": _limitar_texto(cert.issuer.rfc4514_string(), 1000),
        "validade_inicio": inicio.isoformat(),
        "validade_fim": fim.isoformat(),
        "validade_temporal": (
            "valido" if inicio <= agora <= fim else "fora_da_validade"
        ),
        "chave_publica": chave_publica,
        "algoritmo_assinatura": algoritmo_assinatura,
        "algoritmo_assinatura_completo": algoritmo_assinatura_completo,
        "familia_assinatura": familia_assinatura,
        "algoritmo_hash_assinatura": algoritmo_hash_assinatura,
        "oid_algoritmo_assinatura": oid_assinatura,
        "numero_serie": format(cert.serial_number, "X"),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def _obter_certificado(dominio: str, ip: str) -> dict:
    """Retrieves certificate data and validates its chain in separate operations."""
    certificado_der = _coletar_certificado(dominio, ip)
    dados = _extrair_dados_certificado(certificado_der)
    dados["verificacao_cadeia"] = _validar_certificado(dominio, ip)
    return dados


def analisar_tls(dominio: str) -> dict:
    """Collects DNS, TLS 1.3, and certificate evidence for the hostname."""
    resultado = {
        "alvo": dominio,
        "porta": PORTA_HTTPS_PADRAO,
        "momento_utc": datetime.now(timezone.utc).isoformat(),
        "ip_analisado": None,
        "certificado": None,
        "testes_grupos": {},
        "openssl_disponivel": True,
    }

    try:
        ip = _resolver_destino(dominio)
        resultado["ip_analisado"] = ip
    except (ValueError, TimeoutError) as erro:
        resultado["erro_resolucao"] = _limitar_texto(str(erro), 300)
        return resultado

    try:
        resultado["certificado"] = _obter_certificado(dominio, ip)
    except Exception:
        resultado["erro_certificado"] = (
            "Não foi possível obter ou analisar o certificado apresentado."
        )

    for categoria, grupo in GRUPOS_TLS.items():
        teste = _executar_openssl(dominio, ip, grupo)
        resultado["testes_grupos"][categoria] = teste

        if teste["estado"] == "indisponivel":
            resultado["openssl_disponivel"] = False
            break

    return resultado
