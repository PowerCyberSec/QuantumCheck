"""Automated tests for the QuantumCheck TLS scanner.

The tests do not make real Internet connections. Network and OpenSSL
dependencies are replaced with mocks to keep execution predictable.
"""

import ipaddress
import socket
import subprocess

import pytest

from quantumcheck import scanner_tls


class _EnderecoIPSimulado:
    """Expose the properties used by the scanner for a controlled IP fixture."""

    def __init__(self, endereco, is_global):
        self._endereco = endereco
        self.version = endereco.version
        self.is_global = is_global

    def __str__(self):
        return str(self._endereco)


def _simular_classificacao_ips(monkeypatch, classificacoes):
    """Override global-address classification for documentation-only fixtures."""
    ip_address_original = scanner_tls.ipaddress.ip_address
    classificacoes_normalizadas = {
        str(ip_address_original(endereco)): is_global
        for endereco, is_global in classificacoes.items()
    }

    def ip_address_simulado(endereco):
        endereco_normalizado = str(ip_address_original(endereco))
        if endereco_normalizado in classificacoes_normalizadas:
            return _EnderecoIPSimulado(
                ip_address_original(endereco_normalizado),
                classificacoes_normalizadas[endereco_normalizado],
            )
        return ip_address_original(endereco)

    monkeypatch.setattr(
        scanner_tls.ipaddress,
        "ip_address",
        ip_address_simulado,
    )


def _resultado_openssl(grupo, estado="negociado"):
    return {
        "grupo_solicitado": grupo,
        "grupo_observado": grupo if estado == "negociado" else None,
        "codigo_saida": 0 if estado == "negociado" else 1,
        "estado": estado,
        "detalhe": "Resultado simulado para teste.",
    }


def test_resolver_destino_rejeita_endereco_reservado(monkeypatch):
    """The scanner must reject addresses reserved for documentation."""

    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["198.51.100.10"],
    )

    with pytest.raises(ValueError):
        scanner_tls._resolver_destino("exemplo.com")


def test_resolver_destino_rejeita_endereco_privado(monkeypatch):
    """The scanner must reject private RFC 1918 addresses."""

    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["10.0.0.8"],
    )

    with pytest.raises(ValueError):
        scanner_tls._resolver_destino("exemplo.com")


def test_resolver_destino_aceita_endereco_publico(monkeypatch):
    _simular_classificacao_ips(monkeypatch, {"192.0.2.10": True})
    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["192.0.2.10"],
    )
    monkeypatch.setattr(
        scanner_tls, "_endereco_aceita_conexao", lambda ip: True
    )

    assert scanner_tls._resolver_destino("exemplo.com") == "192.0.2.10"


def test_resolver_destino_trata_falha_dns(monkeypatch):
    def falhar_dns(dominio):
        raise ValueError("Falha simulada de DNS")

    monkeypatch.setattr(scanner_tls, "_resolver_dns_com_limite", falhar_dns)

    with pytest.raises(ValueError):
        scanner_tls._resolver_destino("exemplo.com")


def test_analisar_tls_registra_negociacao_hibrida(monkeypatch):
    """A hybrid negotiation is recorded only when the group is observed."""

    monkeypatch.setattr(
        scanner_tls,
        "_resolver_destino",
        lambda dominio: "192.0.2.10",
    )
    monkeypatch.setattr(
        scanner_tls,
        "_obter_certificado",
        lambda dominio, ip: {"verificacao_cadeia": {"estado": "valida"}},
    )
    monkeypatch.setattr(
        scanner_tls,
        "_executar_openssl",
        lambda dominio, ip, grupo: _resultado_openssl(grupo),
    )

    resultado = scanner_tls.analisar_tls("exemplo.com")

    assert resultado["ip_analisado"] == "192.0.2.10"
    assert resultado["testes_grupos"]["hibrido"]["estado"] == "negociado"
    assert (
        resultado["testes_grupos"]["hibrido"]["grupo_observado"]
        == "X25519MLKEM768"
    )
    assert resultado["testes_grupos"]["classico"]["estado"] == "negociado"
    assert resultado["testes_grupos"]["classico"]["grupo_observado"] == "X25519"


def test_analisar_tls_nao_confunde_grupo_classico_com_hibrido(monkeypatch):
    """A classical group must not be reported as hybrid evidence."""

    monkeypatch.setattr(
        scanner_tls,
        "_resolver_destino",
        lambda dominio: "192.0.2.10",
    )
    monkeypatch.setattr(
        scanner_tls,
        "_obter_certificado",
        lambda dominio, ip: {"verificacao_cadeia": {"estado": "valida"}},
    )

    def simular_negociacao(dominio, ip, grupo):
        if grupo == "X25519MLKEM768":
            return {
                "grupo_solicitado": grupo,
                "grupo_observado": "X25519",
                "codigo_saida": 0,
                "estado": "grupo_diferente",
                "detalhe": "Grupo observado diferente do solicitado.",
            }
        return _resultado_openssl(grupo)

    monkeypatch.setattr(scanner_tls, "_executar_openssl", simular_negociacao)

    resultado = scanner_tls.analisar_tls("exemplo.com")

    assert resultado["testes_grupos"]["hibrido"]["estado"] == "grupo_diferente"
    assert resultado["testes_grupos"]["hibrido"]["grupo_observado"] == "X25519"
    assert resultado["testes_grupos"]["classico"]["estado"] == "negociado"


def test_executar_openssl_trata_timeout(monkeypatch):
    def simular_timeout(comando):
        raise subprocess.TimeoutExpired(cmd=comando, timeout=1)

    monkeypatch.setattr(scanner_tls, "_executar_openssl_limitado", simular_timeout)

    resultado = scanner_tls._executar_openssl(
        "exemplo.com",
        "192.0.2.10",
        "X25519MLKEM768",
    )

    assert resultado["estado"] == "timeout"
    assert resultado.get("grupo_observado") is None


def test_executar_openssl_trata_openssl_indisponivel(monkeypatch):
    def simular_ausencia(comando):
        raise FileNotFoundError("openssl não encontrado")

    monkeypatch.setattr(scanner_tls, "_executar_openssl_limitado", simular_ausencia)

    resultado = scanner_tls._executar_openssl(
        "exemplo.com",
        "192.0.2.10",
        "X25519",
    )

    assert resultado["estado"] == "indisponivel"
    assert resultado.get("grupo_observado") is None


# ---------------------------------------------------------------------------
# Second round: certificates and unexpected OpenSSL responses
# ---------------------------------------------------------------------------

from datetime import datetime, timedelta, timezone

import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


def _criar_certificado_temporal(inicio, fim):
    """Generate an in-memory test certificate without external key or files."""
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "exemplo.com")]
    )

    certificado = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio.replace(tzinfo=None))
        .not_valid_after(fim.replace(tzinfo=None))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .sign(chave, hashes.SHA256())
    )
    return certificado.public_bytes(encoding=Encoding.DER)


def test_certificado_expirado_e_identificado():
    agora = datetime.now(timezone.utc)
    certificado_der = _criar_certificado_temporal(
        agora - timedelta(days=30),
        agora - timedelta(days=1),
    )

    resultado = scanner_tls._extrair_dados_certificado(certificado_der)

    assert resultado["validade_temporal"] == "fora_da_validade"


def test_certificado_ainda_nao_valido_e_identificado():
    agora = datetime.now(timezone.utc)
    certificado_der = _criar_certificado_temporal(
        agora + timedelta(days=1),
        agora + timedelta(days=30),
    )

    resultado = scanner_tls._extrair_dados_certificado(certificado_der)

    assert resultado["validade_temporal"] == "fora_da_validade"


class _ConexaoSimulada:
    def __enter__(self):
        return self

    def __exit__(self, tipo, valor, traceback):
        return False


class _ContextoTLSComErro:
    def __init__(self, erro):
        self.erro = erro

    def wrap_socket(self, conexao, server_hostname):
        raise self.erro


def _erro_validacao(codigo, mensagem):
    erro = ssl.SSLCertVerificationError(mensagem)
    erro.verify_code = codigo
    erro.verify_message = mensagem
    return erro


@pytest.mark.parametrize(
    ("codigo", "mensagem", "hostname_esperado"),
    [
        (20, "unable to get local issuer certificate", None),
        (62, "hostname mismatch", False),
    ],
)
def test_validacao_certificado_classifica_falhas(
    monkeypatch, codigo, mensagem, hostname_esperado
):
    erro = _erro_validacao(codigo, mensagem)
    contexto = _ContextoTLSComErro(erro)

    monkeypatch.setattr(
        scanner_tls,
        "_criar_contexto_confianca",
        lambda: (contexto, "repositório simulado"),
    )
    monkeypatch.setattr(
        scanner_tls.socket,
        "create_connection",
        lambda *args, **kwargs: _ConexaoSimulada(),
    )

    resultado = scanner_tls._validar_certificado("exemplo.com", "192.0.2.10")

    assert resultado["estado"] == "invalida"
    assert resultado["codigo_verificacao"] == codigo
    assert resultado["hostname_validado"] is hostname_esperado


def test_openssl_conexao_tls13_sem_grupo_fica_inconclusiva(monkeypatch):
    saida = (
        "CONNECTION ESTABLISHED\n"
        "Protocol version: TLSv1.3\n"
        "Ciphersuite: TLS_AES_128_GCM_SHA256\n"
    )
    monkeypatch.setattr(
        scanner_tls,
        "_executar_openssl_limitado",
        lambda comando: (saida.encode("utf-8"), 0),
    )

    resultado = scanner_tls._executar_openssl(
        "exemplo.com",
        "192.0.2.10",
        "X25519MLKEM768",
    )

    assert resultado["estado"] == "inconclusivo"
    assert resultado["grupo_observado"] is None


def test_openssl_resposta_sem_handshake_e_nao_negociado(monkeypatch):
    monkeypatch.setattr(
        scanner_tls,
        "_executar_openssl_limitado",
        lambda comando: (b"connect:errno=10060", 1),
    )

    resultado = scanner_tls._executar_openssl(
        "exemplo.com",
        "192.0.2.10",
        "X25519",
    )

    assert resultado["estado"] == "inconclusivo"
    assert resultado["grupo_observado"] is None


def test_resolver_destino_rejeita_resposta_com_ip_publico_e_nao_publico(monkeypatch):
    _simular_classificacao_ips(
        monkeypatch,
        {"192.0.2.10": True, "203.0.113.20": False},
    )
    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["192.0.2.10", "203.0.113.20"],
    )

    with pytest.raises(ValueError, match="não público"):
        scanner_tls._resolver_destino("exemplo.com")


def test_resolver_dns_usa_prazo_total_configurado(monkeypatch):
    chamadas = {}

    class RespostasSimuladas:
        def addresses(self):
            return iter(["192.0.2.10", "2001:db8::10"])

    class ResolvedorSimulado:
        def __init__(self, configure=True):
            chamadas["configure"] = configure

        def resolve_name(self, dominio, **kwargs):
            chamadas["dominio"] = dominio
            chamadas.update(kwargs)
            return RespostasSimuladas()

    monkeypatch.setattr(scanner_tls.dns.resolver, "Resolver", ResolvedorSimulado)

    resultado = scanner_tls._resolver_dns_com_limite("exemplo.com")

    assert resultado == ["192.0.2.10", "2001:db8::10"]
    assert chamadas["lifetime"] == scanner_tls.TEMPO_LIMITE_DNS_SEGUNDOS
    assert chamadas["family"] == socket.AF_UNSPEC
    assert chamadas["raise_on_no_answer"] is False


def test_captura_openssl_descarta_saida_apos_limite():
    import io

    class ProcessoSimulado:
        stdout = io.BytesIO(b"A" * (scanner_tls.LIMITE_SAIDA_OPENSSL * 4))

    resultado = scanner_tls._capturar_saida_limitada(ProcessoSimulado())

    assert len(resultado) == scanner_tls.LIMITE_SAIDA_OPENSSL
    assert resultado == b"A" * scanner_tls.LIMITE_SAIDA_OPENSSL


def test_executar_openssl_usa_pipe_unico_e_limita_armazenamento(monkeypatch):
    import io

    chamadas = {}

    class ProcessoSimulado:
        def __init__(self, comando, **kwargs):
            chamadas.update(kwargs)
            self.stdout = io.BytesIO(b"B" * (scanner_tls.LIMITE_SAIDA_OPENSSL * 3))

        def wait(self, timeout=None):
            chamadas["timeout"] = timeout
            return 0

        def kill(self):
            chamadas["killed"] = True

    monkeypatch.setattr(scanner_tls.subprocess, "Popen", ProcessoSimulado)

    saida, codigo = scanner_tls._executar_openssl_limitado(["openssl", "s_client"])

    assert len(saida) == scanner_tls.LIMITE_SAIDA_OPENSSL
    assert codigo == 0
    assert chamadas["stdout"] == scanner_tls.subprocess.PIPE
    assert chamadas["stderr"] == scanner_tls.subprocess.STDOUT
    assert chamadas["shell"] is False
    assert chamadas["timeout"] == scanner_tls.TEMPO_LIMITE_SEGUNDOS


def test_resolver_dns_converte_timeout_em_timeout_error(monkeypatch):
    def resolver_timeout(dominio, **kwargs):
        raise scanner_tls.dns.exception.Timeout

    class ResolvedorSimulado:
        def __init__(self, configure=True):
            pass

        resolve_name = staticmethod(resolver_timeout)

    monkeypatch.setattr(scanner_tls.dns.resolver, "Resolver", ResolvedorSimulado)

    with pytest.raises(TimeoutError, match="tempo limite"):
        scanner_tls._resolver_dns_com_limite("exemplo.com")


def test_executar_openssl_encerra_processo_apos_timeout(monkeypatch):
    import io

    chamadas = {"waits": 0, "killed": False}

    class ProcessoSimulado:
        def __init__(self, comando, **kwargs):
            self.stdout = io.BytesIO(b"saida parcial")

        def wait(self, timeout=None):
            chamadas["waits"] += 1
            if chamadas["waits"] == 1:
                raise subprocess.TimeoutExpired(cmd="openssl", timeout=timeout)
            return -9

        def kill(self):
            chamadas["killed"] = True

    monkeypatch.setattr(scanner_tls.subprocess, "Popen", ProcessoSimulado)

    with pytest.raises(subprocess.TimeoutExpired):
        scanner_tls._executar_openssl_limitado(["openssl", "s_client"])

    assert chamadas["killed"] is True
    assert chamadas["waits"] == 2


def test_resolver_destino_pula_ipv6_sem_rota_e_seleciona_ipv4(monkeypatch):
    """The scanner should fall back to a reachable public address."""
    _simular_classificacao_ips(
        monkeypatch,
        {"2001:db8::20": True, "198.51.100.20": True},
    )
    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["2001:db8::20", "198.51.100.20"],
    )
    tentativas = []

    def simular_conectividade(ip):
        tentativas.append(str(ip))
        return ip.version == 4

    monkeypatch.setattr(
        scanner_tls, "_endereco_aceita_conexao", simular_conectividade
    )

    assert scanner_tls._resolver_destino("exemplo.com") == "198.51.100.20"
    assert tentativas == ["2001:db8::20", "198.51.100.20"]


def test_resolver_destino_falha_quando_nenhum_ip_e_acessivel(monkeypatch):
    _simular_classificacao_ips(
        monkeypatch,
        {"192.0.2.10": True, "2001:db8::10": True},
    )
    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["192.0.2.10", "2001:db8::10"],
    )
    monkeypatch.setattr(
        scanner_tls, "_endereco_aceita_conexao", lambda ip: False
    )

    with pytest.raises(ValueError, match="Nenhum endereço IP público"):
        scanner_tls._resolver_destino("exemplo.com")


def test_resolver_destino_valida_todos_os_ips_antes_de_testar_conectividade(monkeypatch):
    _simular_classificacao_ips(monkeypatch, {"192.0.2.10": True})
    monkeypatch.setattr(
        scanner_tls,
        "_resolver_dns_com_limite",
        lambda dominio: ["192.0.2.10", "198.51.100.10"],
    )
    chamadas = []
    monkeypatch.setattr(
        scanner_tls,
        "_endereco_aceita_conexao",
        lambda ip: chamadas.append(str(ip)) or True,
    )

    with pytest.raises(ValueError, match="endereço IP não público"):
        scanner_tls._resolver_destino("exemplo.com")

    assert chamadas == []
