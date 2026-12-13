"""Tests for QuantumCheck report generation and validation."""

import json
import re

import pytest

from quantumcheck import relatorio


def pacote_teste():
    """Build a minimal report package for renderer tests."""
    return {
        "produto": "QuantumCheck",
        "versao": "0.1.0",
        "gerado_em_utc": "2026-12-12T12:00:00+00:00",
        "classificacao": "PQC OBSERVADO",
        "explicacao": "Foi observada negociação híbrida no endpoint avaliado.",
        "aviso": "Avaliação externa limitada aos testes executados.",
        "resultado": {
            "alvo": "exemplo.com",
            "ip_analisado": "203.0.113.10",
            "porta": 443,
            "testes_grupos": {
                "hibrido": {
                    "estado": "negociado",
                    "grupo_solicitado": "X25519MLKEM768",
                    "grupo_observado": "X25519MLKEM768",
                    "detalhe": "Negociação híbrida confirmada.",
                },
                "classico": {
                    "estado": "negociado",
                    "grupo_solicitado": "X25519",
                    "grupo_observado": "X25519",
                },
            },
            "certificado": {
                "identidade_certificado": "CN=exemplo.com",
                "nome_comum": "exemplo.com",
                "emissor": "CA de testes",
                "chave_publica": "ECPublicKey (256 bits)",
                "algoritmo_assinatura": "sha384",
                "algoritmo_assinatura_completo": "ECDSAwithSHA384",
                "familia_assinatura": "ECDSA",
                "algoritmo_hash_assinatura": "SHA384",
                "oid_algoritmo_assinatura": "1.2.840.10045.4.3.3",
                "san": {
                    "presente": True,
                    "dns": ["exemplo.com"],
                    "ips": [],
                    "outros": [],
                },
                "verificacao_cadeia": {
                    "estado": "valida",
                    "hostname_validado": True,
                    "fonte_confianca": "Repositório de confiança do sistema",
                    "versao_tls": "TLS 1.3",
                },
            },
        },
        "recomendacoes": [
            {
                "titulo": "Manter a monitorização",
                "prioridade": "Baixa",
                "descricao": "Reavaliar periodicamente a negociação TLS.",
                "referencias": ["NIST FIPS 203"],
            }
        ],
    }


def contar_paginas_pdf(conteudo):
    """Count ReportLab page objects without requiring an extra PDF library."""
    return len(re.findall(rb"/Type\s*/Page\b", conteudo))


def test_validar_pacote_aceita_pacote_valido():
    relatorio._validar_pacote(pacote_teste())


def test_validar_pacote_rejeita_valor_que_nao_e_dicionario():
    with pytest.raises(ValueError):
        relatorio._validar_pacote([])


def test_validar_pacote_rejeita_resultado_ausente():
    with pytest.raises(ValueError):
        relatorio._validar_pacote({"resultado": None})


def test_validar_pacote_rejeita_referencia_circular():
    resultado = {"alvo": "exemplo.com"}
    resultado["circular"] = resultado
    with pytest.raises(ValueError, match="circular"):
        relatorio._validar_pacote({"resultado": resultado})


def test_validar_pacote_rejeita_tipo_nao_suportado():
    with pytest.raises(ValueError, match="tipo de dado"):
        relatorio._validar_pacote(
            {"resultado": {"alvo": "exemplo.com", "objeto": object()}}
        )


def test_validar_pacote_rejeita_nan():
    with pytest.raises(ValueError):
        relatorio._validar_pacote(
            {"resultado": {"alvo": "exemplo.com", "valor": float("nan")}}
        )


def test_gerar_conteudo_json_produz_json_utf8_valido():
    documento = json.loads(
        relatorio.gerar_conteudo_json(pacote_teste()).decode("utf-8")
    )

    assert documento["produto"] == "QuantumCheck"
    assert documento["resultado"]["alvo"] == "exemplo.com"
    assert documento["resultado"]["certificado"]["algoritmo_assinatura_completo"] == (
        "ECDSAwithSHA384"
    )


def test_gerar_conteudo_html_renderiza_dominio_e_evidencia():
    conteudo = relatorio.gerar_conteudo_html(pacote_teste()).decode("utf-8")

    assert "exemplo.com" in conteudo
    assert "X25519MLKEM768" in conteudo
    assert "ECDSAwithSHA384" in conteudo
    assert "Algoritmo clássico identificado" in conteudo
    assert "autenticar a identidade do servidor" in conteudo
    assert "não invalida a evidência de troca de chaves híbrida" in conteudo
    assert "Assinatura pós-quântica: Não observada" not in conteudo


def test_gerar_conteudo_html_escapa_conteudo_fornecido():
    pacote = pacote_teste()
    pacote["resultado"]["alvo"] = '<script>alert("x")</script>'

    conteudo = relatorio.gerar_conteudo_html(pacote).decode("utf-8")

    assert "<script>alert" not in conteudo
    assert "&lt;script&gt;" in conteudo


def test_gerar_conteudo_pdf_produz_documento_pdf():
    conteudo = relatorio.gerar_conteudo_pdf(pacote_teste())

    assert conteudo.startswith(b"%PDF-")
    assert contar_paginas_pdf(conteudo) >= 1


def test_gerar_conteudo_pdf_mantem_duas_paginas_no_cenario_padrao():
    conteudo = relatorio.gerar_conteudo_pdf(pacote_teste())

    assert contar_paginas_pdf(conteudo) == 2


def test_gerar_conteudo_pdf_trata_marcacao_externa_sem_falhar():
    pacote = pacote_teste()
    pacote["resultado"]["alvo"] = "<b>dominio-injetado</b>"

    conteudo = relatorio.gerar_conteudo_pdf(pacote)

    assert conteudo.startswith(b"%PDF-")
    assert contar_paginas_pdf(conteudo) >= 1


def test_gerar_conteudo_rejeita_pacote_invalido():
    with pytest.raises(ValueError):
        relatorio.gerar_conteudo_json({"resultado": None})
    with pytest.raises(ValueError):
        relatorio.gerar_conteudo_html({"resultado": None})
    with pytest.raises(ValueError):
        relatorio.gerar_conteudo_pdf({"resultado": None})


def test_nome_arquivo_relatorio_sanitiza_alvo():
    pacote = pacote_teste()
    pacote["resultado"]["alvo"] = "../../dominio com espacos.com"

    nome = relatorio.nome_arquivo_relatorio(pacote, "pdf")

    assert nome.startswith("quantumcheck_dominio_com_espacos_com_")
    assert nome.endswith(".pdf")
    assert "/" not in nome
    assert "\\\\" not in nome


def test_nome_arquivo_relatorio_rejeita_formato_nao_suportado():
    with pytest.raises(ValueError, match="não suportado"):
        relatorio.nome_arquivo_relatorio(pacote_teste(), "exe")


def test_gerar_relatorios_preserva_resultado_original():
    resultado = {
        "alvo": "exemplo.com",
        "testes_grupos": {
            "hibrido": {
                "estado": "negociado",
                "grupo_solicitado": "X25519MLKEM768",
                "grupo_observado": "X25519MLKEM768",
            },
            "classico": {
                "estado": "negociado",
                "grupo_solicitado": "X25519",
                "grupo_observado": "X25519",
            },
        },
        "certificado": {},
    }
    original = json.loads(json.dumps(resultado))

    relatorio.gerar_relatorios(resultado)

    assert resultado == original


def test_gerar_relatorios_rejeita_alvo_ausente():
    with pytest.raises(ValueError, match="domínio válido"):
        relatorio.gerar_relatorios({"alvo": " ", "testes_grupos": {}})


def test_gerar_conteudo_html_explica_papel_da_assinatura_do_certificado():
    conteudo = relatorio.gerar_conteudo_html(pacote_teste()).decode("utf-8")

    assert "Algoritmo clássico identificado" in conteudo
    assert "autenticar a identidade do servidor" in conteudo
    assert "não invalida a evidência de troca de chaves híbrida" in conteudo
    assert "Assinatura pós-quântica: Não observada" not in conteudo


def test_gerar_conteudo_html_nao_afirma_ausencia_quando_algoritmo_e_desconhecido():
    pacote = pacote_teste()
    pacote["resultado"]["certificado"]["familia_assinatura"] = "Desconhecida"
    pacote["resultado"]["certificado"]["algoritmo_assinatura_completo"] = None

    conteudo = relatorio.gerar_conteudo_html(pacote).decode("utf-8")

    assert "Algoritmo de assinatura não classificado" in conteudo
    assert "Não interprete este resultado como confirmação de ausência" in conteudo


def test_resultado_html_explica_assinatura_sem_confundir_com_troca_de_chaves():
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from quantumcheck.config import PASTA_MODELOS

    ambiente = Environment(
        loader=FileSystemLoader(str(PASTA_MODELOS)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    modelo = ambiente.get_template("resultado.html")
    pacote = pacote_teste()
    contexto = {
        "resultado": {
            "resultado": pacote["resultado"],
            "classificacao": pacote["classificacao"],
            "explicacao": pacote["explicacao"],
            "aviso": pacote["aviso"],
            "recomendacoes": pacote["recomendacoes"],
            "versao": pacote["versao"],
            "gerado_em_utc": pacote["gerado_em_utc"],
        },
        "relatorio_id": "a" * 32,
    }

    conteudo = modelo.render(**contexto)

    assert "Algoritmo clássico identificado" in conteudo
    assert "não invalida uma eventual negociação híbrida" in conteudo
