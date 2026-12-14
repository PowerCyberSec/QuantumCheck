import copy
import io
import json
import re
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from quantumcheck.config import PASTA_MODELOS
from quantumcheck.recomendacoes import classificar_avaliacao, gerar_recomendacoes


VERSAO_PRODUTO = "0.1.0"
_TTL_RELATORIO_SEGUNDOS = 1800
_LIMITE_RELATORIOS_MEMORIA = 20
_LIMITE_PACOTE_BYTES = 2 * 1024 * 1024
_LIMITE_PROFUNDIDADE = 12
_LIMITE_NOS = 10_000
_LIMITE_TEXTO_PDF = 16_384
_RELATORIOS_MEMORIA = OrderedDict()
_TRAVA_RELATORIOS = threading.Lock()


def _criar_identificador() -> str:
    """Create an unpredictable identifier for an in-memory report."""
    return uuid.uuid4().hex


def _limpar_relatorios_expirados() -> None:
    """Remove expired report packages and enforce the in-memory size limit."""
    agora = time.monotonic()

    expirados = [
        identificador
        for identificador, item in _RELATORIOS_MEMORIA.items()
        if agora - item["criado_em"] > _TTL_RELATORIO_SEGUNDOS
    ]

    for identificador in expirados:
        _RELATORIOS_MEMORIA.pop(identificador, None)

    while len(_RELATORIOS_MEMORIA) > _LIMITE_RELATORIOS_MEMORIA:
        _RELATORIOS_MEMORIA.popitem(last=False)



def _validar_estrutura_json(valor, profundidade=0, contador=None, visitados=None):
    """Validate report data as bounded, acyclic JSON-compatible content."""
    if contador is None:
        contador = [0]
    if visitados is None:
        visitados = set()

    contador[0] += 1
    if contador[0] > _LIMITE_NOS:
        raise ValueError("O relatório contém elementos em excesso.")
    if profundidade > _LIMITE_PROFUNDIDADE:
        raise ValueError("A estrutura do relatório é demasiado profunda.")

    if valor is None or isinstance(valor, (bool, int)):
        return

    if isinstance(valor, float):
        if not (float("-inf") < valor < float("inf")):
            raise ValueError("O relatório contém um valor numérico inválido.")
        return

    if isinstance(valor, str):
        if len(valor) > _LIMITE_TEXTO_PDF:
            raise ValueError("O relatório contém um campo de texto demasiado extenso.")
        return

    if isinstance(valor, (dict, list, tuple)):
        identidade = id(valor)
        if identidade in visitados:
            raise ValueError("O relatório contém uma referência circular.")
        visitados.add(identidade)
        try:
            if isinstance(valor, dict):
                for chave, item in valor.items():
                    if not isinstance(chave, str):
                        raise ValueError("O relatório contém uma chave inválida.")
                    _validar_estrutura_json(
                        chave, profundidade + 1, contador, visitados
                    )
                    _validar_estrutura_json(
                        item, profundidade + 1, contador, visitados
                    )
            else:
                for item in valor:
                    _validar_estrutura_json(
                        item, profundidade + 1, contador, visitados
                    )
        finally:
            visitados.remove(identidade)
        return

    raise ValueError("O relatório contém um tipo de dado não suportado.")


def _validar_pacote(pacote: dict) -> None:
    """Enforce the report schema boundaries and maximum serialized size."""
    if not isinstance(pacote, dict):
        raise ValueError("Os dados do relatório são inválidos.")

    resultado = pacote.get("resultado")
    if not isinstance(resultado, dict):
        raise ValueError("O relatório não contém um resultado válido.")

    _validar_estrutura_json(pacote)
    try:
        tamanho = len(
            json.dumps(
                pacote,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        )
    except (TypeError, ValueError, UnicodeEncodeError) as erro:
        raise ValueError("Não foi possível validar os dados do relatório.") from erro

    if tamanho > _LIMITE_PACOTE_BYTES:
        raise ValueError("O relatório excede o tamanho máximo permitido.")


def _itens_limitados(valor, limite=200):
    """Return a bounded list for report rendering."""
    if not isinstance(valor, (list, tuple)):
        return []
    return list(valor[:limite])


def _mapa_seguro(valor):
    """Return a dictionary when a report field has the expected shape."""
    return valor if isinstance(valor, dict) else {}


def _dados_endpoint(resultado):
    """Return the endpoint address and port using the scanner result fields."""
    resultado = _mapa_seguro(resultado)
    endereco = resultado.get("ip_analisado") or resultado.get("ip")
    porta = resultado.get("porta") or 443
    return endereco, porta

def gerar_relatorios(resultado: dict) -> dict:
    """Prepare report data in memory without creating files on disk."""
    if not isinstance(resultado, dict):
        raise ValueError("Os dados da análise são inválidos.")

    _validar_estrutura_json(resultado)
    resultado = copy.deepcopy(resultado)

    alvo = resultado.get("alvo")
    if not isinstance(alvo, str) or not alvo.strip():
        raise ValueError("A análise não contém um domínio válido.")

    instante = datetime.now(timezone.utc)
    classificacao, explicacao = classificar_avaliacao(resultado)
    recomendacoes = gerar_recomendacoes(resultado)
    for recomendacao in recomendacoes:
        if isinstance(recomendacao, dict):
            descricao = recomendacao.get("descricao")
            if isinstance(descricao, str):
                recomendacao["descricao"] = descricao.replace(
                    "O endpoint estabeleceu uma conexão TLS 1.3 oferecendo X25519MLKEM768.",
                    "O endpoint estabeleceu uma conexão TLS 1.3 com negociação confirmada "
                    "do grupo híbrido X25519MLKEM768.",
                )

    pacote = {
        "produto": "QuantumCheck",
        "versao": VERSAO_PRODUTO,
        "gerado_em_utc": instante.isoformat(),
        "classificacao": classificacao,
        "explicacao": explicacao,
        "resultado": resultado,
        "recomendacoes": recomendacoes,
        "aviso": (
            "Avaliação externa limitada aos testes executados. "
            "Não constitui certificação nem auditoria completa."
        ),
    }

    _validar_pacote(pacote)
    pacote = copy.deepcopy(pacote)
    identificador = _criar_identificador()

    with _TRAVA_RELATORIOS:
        _RELATORIOS_MEMORIA[identificador] = {
            "criado_em": time.monotonic(),
            "dados": pacote,
        }
        _limpar_relatorios_expirados()

    return {
        "id": identificador,
        "dados": pacote,
    }


def obter_dados_relatorio(identificador: str) -> dict | None:
    """Retrieve a report package from memory while it remains available."""
    with _TRAVA_RELATORIOS:
        _limpar_relatorios_expirados()
        item = _RELATORIOS_MEMORIA.get(identificador)

        if item is None:
            return None

        _RELATORIOS_MEMORIA.move_to_end(identificador)
        return copy.deepcopy(item["dados"])


def gerar_conteudo_json(pacote: dict) -> bytes:
    """Serialize validated report evidence as a UTF-8 JSON document."""
    _validar_pacote(pacote)
    conteudo = json.dumps(pacote, ensure_ascii=False, indent=2, allow_nan=False)
    return conteudo.encode("utf-8")


def gerar_conteudo_html(pacote: dict) -> bytes:
    """Render the existing HTML report template in memory."""
    _validar_pacote(pacote)
    ambiente = Environment(
        loader=FileSystemLoader(str(PASTA_MODELOS)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    modelo = ambiente.get_template("relatorio.html")
    conteudo = modelo.render(relatorio=pacote)
    return conteudo.encode("utf-8")


def _texto_seguro(valor) -> str:
    """Escape external values before inserting them into ReportLab markup."""
    if valor is None:
        return "Não informado"
    if isinstance(valor, (dict, list, tuple)):
        texto = json.dumps(valor, ensure_ascii=False, allow_nan=False)
    else:
        texto = str(valor)

    # Remove XML-illegal control characters before ReportLab parses paragraph markup.
    texto = "".join(
        caractere for caractere in texto
        if caractere in "\\t\\n\\r"
        or ord(caractere) >= 32
    )
    if len(texto) > _LIMITE_TEXTO_PDF:
        texto = texto[:_LIMITE_TEXTO_PDF] + "…"
    return escape(texto)


def _estado_certificado_exibicao(chave: str, valor) -> str:
    """Translate certificate validation states for Portuguese report display."""
    if not isinstance(valor, str):
        return str(valor)

    traducoes = {
        "validade_temporal": {
            "valido": "válido",
            "fora_da_validade": "fora da validade",
        },
        "verificacao_cadeia": {
            "valida": "válida",
            "invalida": "inválida",
        },
    }
    return traducoes.get(chave, {}).get(valor, valor)


def _adicionar_paragrafo(elementos, texto, estilo, permitir_marcacao=False):
    """Add a paragraph while keeping external text escaped by default."""
    conteudo = str(texto) if permitir_marcacao else _texto_seguro(texto)
    elementos.append(Paragraph(conteudo, estilo))
    elementos.append(Spacer(1, 3 * mm))


def gerar_conteudo_pdf(pacote: dict) -> bytes:
    """Build a bounded PDF report using the QuantumCheck dark visual identity."""
    _validar_pacote(pacote)
    buffer = io.BytesIO()
    resultado = _mapa_seguro(pacote.get("resultado"))
    alvo = resultado.get("alvo", "")

    documento = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=17 * mm,
        bottomMargin=21 * mm,
        title=f"QuantumCheck — {alvo}",
        author="QuantumCheck",
    )

    fundo = colors.HexColor("#0f1b2a")
    cartao = colors.HexColor("#111f30")
    cartao_sutil = colors.HexColor("#132235")
    borda = colors.HexColor("#34465b")
    branco = colors.HexColor("#e8eef7")
    secundario = colors.HexColor("#a8b8ce")
    verde = colors.HexColor("#45d6a3")
    amarelo = colors.HexColor("#f1c66d")
    vermelho = colors.HexColor("#f28b82")

    estilos = getSampleStyleSheet()
    marca = ParagraphStyle(
        "QCBrand", parent=estilos["Title"], fontName="Helvetica-Bold",
        fontSize=21, leading=25, textColor=branco, alignment=TA_LEFT,
        spaceAfter=1,
    )
    rotulo_topo = ParagraphStyle(
        "QCLabel", parent=estilos["Normal"], fontName="Helvetica-Bold",
        fontSize=7.5, leading=10, textColor=verde, tracking=0.8,
    )
    dominio = ParagraphStyle(
        "QCDomain", parent=estilos["Title"], fontName="Helvetica-Bold",
        fontSize=18, leading=23, textColor=branco, alignment=TA_LEFT,
        wordWrap="CJK",
    )
    subtitulo = ParagraphStyle(
        "QCSubtitle", parent=estilos["Normal"], fontName="Helvetica",
        fontSize=9, leading=13, textColor=secundario,
    )
    secao = ParagraphStyle(
        "QCSection", parent=estilos["Heading2"], fontName="Helvetica-Bold",
        fontSize=12, leading=15, textColor=branco, spaceAfter=0,
    )
    corpo = ParagraphStyle(
        "QCBody", parent=estilos["BodyText"], fontName="Helvetica",
        fontSize=9, leading=14, textColor=branco, spaceAfter=1.5 * mm,
    )
    detalhe = ParagraphStyle(
        "QCDetail", parent=corpo, fontName="Courier",
        fontSize=8, leading=12, textColor=secundario,
    )
    mini = ParagraphStyle(
        "QCMini", parent=corpo, fontSize=7.5, leading=10,
        textColor=secundario,
    )
    destaque = ParagraphStyle(
        "QCHighlight", parent=corpo, fontName="Helvetica-Bold",
        textColor=verde,
    )
    aviso = ParagraphStyle(
        "QCWarning", parent=corpo, fontSize=8, leading=12,
        textColor=amarelo,
    )
    estado_estilo = ParagraphStyle(
        "QCStatus", parent=corpo, fontName="Helvetica-Bold",
        fontSize=7.5, leading=10, textColor=verde, alignment=TA_RIGHT,
    )

    def paragrafo(valor, estilo=corpo):
        return Paragraph(_texto_seguro(valor), estilo)

    def cartao_tabela(conteudo, padding=10, cor=cartao):
        tabela = Table([[conteudo]], colWidths=[documento.width], hAlign="LEFT")
        tabela.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cor),
            ("BOX", (0, 0), (-1, -1), 0.6, borda),
            ("LEFTPADDING", (0, 0), (-1, -1), padding),
            ("RIGHTPADDING", (0, 0), (-1, -1), padding),
            ("TOPPADDING", (0, 0), (-1, -1), padding),
            ("BOTTOMPADDING", (0, 0), (-1, -1), padding),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return tabela

    def titulo_secao(texto):
        return [
            Spacer(1, 4 * mm),
            Paragraph(escape(texto), secao),
            Spacer(1, 2.5 * mm),
        ]

    elementos = []

    # Branded report header.
    cabecalho = Table(
        [[
            Paragraph("QuantumCheck", marca),
            Paragraph("RELATÓRIO TÉCNICO<br/>AVALIAÇÃO EXTERNA · TLS", rotulo_topo),
        ]],
        colWidths=[documento.width * 0.58, documento.width * 0.42],
    )
    cabecalho.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
    ]))
    elementos.extend([cabecalho, Spacer(1, 7 * mm)])

    # Target and assessment status.
    classificacao = str(pacote.get("classificacao") or "INCONCLUSIVO")
    cor_estado = verde if "OBSERVADO" in classificacao.upper() else (
        vermelho if "NÃO" in classificacao.upper() else amarelo
    )
    estilo_estado = ParagraphStyle(
        "QCStatusDynamic", parent=estado_estilo, textColor=cor_estado
    )
    resumo_alvo = Table(
        [[
            [
                Paragraph("ALVO AVALIADO", rotulo_topo),
                Spacer(1, 1.5 * mm),
                Paragraph(_texto_seguro(alvo), dominio),
                Paragraph("Avaliação externa de preparação pós-quântica", subtitulo),
                Paragraph(
                    _texto_seguro(
                        f"Endpoint: {_dados_endpoint(resultado)[0] or 'Não identificado'}"
                        f" · Porta: {_dados_endpoint(resultado)[1]}"
                    ),
                    mini,
                ),
            ],
            Paragraph(_texto_seguro(classificacao), estilo_estado),
        ]],
        colWidths=[documento.width * 0.72, documento.width * 0.28],
    )
    resumo_alvo.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), fundo),
        ("BOX", (0, 0), (-1, -1), 0, fundo),
        ("LEFTPADDING", (0, 0), (0, 0), 1),
        ("RIGHTPADDING", (0, 0), (0, 0), 8),
        ("LEFTPADDING", (1, 0), (1, 0), 9),
        ("RIGHTPADDING", (1, 0), (1, 0), 2),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
    ]))
    elementos.extend([resumo_alvo, Spacer(1, 5 * mm)])

    # Executive summary and scope disclaimer.
    elementos.extend(titulo_secao("Conclusão executiva"))
    resumo = [
        paragrafo(pacote.get("explicacao")),
        Spacer(1, 2 * mm),
        Paragraph(_texto_seguro(pacote.get("aviso")), aviso),
    ]
    elementos.append(cartao_tabela(resumo, padding=12))

    # TLS evidence cards.
    elementos.extend(titulo_secao("Evidências TLS"))
    testes = _mapa_seguro(resultado.get("testes_grupos"))
    for nome, teste in list(testes.items())[:20]:
        teste = _mapa_seguro(teste)
        titulo_teste = "Mecanismo híbrido" if nome == "hibrido" else "Mecanismo clássico"
        estado = str(teste.get("estado") or "não informado")
        cor_estado_teste = verde if estado.lower() == "negociado" else amarelo
        estilo_estado_teste = ParagraphStyle(
            f"QCState_{nome}", parent=estado_estilo, textColor=cor_estado_teste
        )
        linhas = [
            [
                Paragraph(escape(titulo_teste), destaque),
                Paragraph(_texto_seguro(estado.upper()), estilo_estado_teste),
            ],
            [Paragraph("Grupo solicitado", mini),
             Paragraph(_texto_seguro(teste.get("grupo_solicitado")), detalhe)],
        ]
        if teste.get("grupo_observado"):
            linhas.append([
                Paragraph("Grupo observado", mini),
                Paragraph(_texto_seguro(teste.get("grupo_observado")), detalhe),
            ])
        if estado.lower() == "negociado" and teste.get("grupo_observado"):
            detalhe_evidencia = "O grupo observado foi confirmado na negociação TLS 1.3."
        else:
            detalhe_evidencia = teste.get("detalhe")
        if detalhe_evidencia:
            linhas.append([
                Paragraph(" ", mini),
                Paragraph(_texto_seguro(detalhe_evidencia), mini),
            ])
        tabela_evidencia = Table(
            linhas,
            colWidths=[documento.width * 0.30, documento.width * 0.70],
            hAlign="LEFT",
        )
        tabela_evidencia.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cartao),
            ("BOX", (0, 0), (-1, -1), 0.6, borda),
            ("SPAN", (0, 0), (0, 0)),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW", (0, 0), (-1, 0), 0.4, borda),
        ]))
        elementos.extend([tabela_evidencia, Spacer(1, 3 * mm)])

    # Recommendations are separated into readable, consistent cards.
    recomendacoes = _itens_limitados(pacote.get("recomendacoes"))
    if recomendacoes:
        cartoes_recomendacao = []
        for recomendacao in recomendacoes:
            recomendacao = _mapa_seguro(recomendacao)
            prioridade = str(recomendacao.get("prioridade") or "Não informada")
            conteudo_recomendacao = [
                Paragraph(_texto_seguro(recomendacao.get("titulo")), destaque),
                Spacer(1, 1.5 * mm),
                Paragraph(
                    f"<b>Prioridade:</b> {_texto_seguro(prioridade)}",
                    corpo,
                ),
                paragrafo(recomendacao.get("descricao")),
            ]
            referencias = recomendacao.get("referencias") or []
            if referencias:
                conteudo_recomendacao.append(
                    Paragraph(
                        "<b>Referências:</b> " + _texto_seguro(" · ".join(str(r) for r in referencias)),
                        mini,
                    )
                )
            cartoes_recomendacao.append(
                cartao_tabela(conteudo_recomendacao, padding=10, cor=cartao)
            )

        # Keep the section heading with its first recommendation card.
        elementos.append(KeepTogether([
            Paragraph("Recomendações", secao),
            Spacer(1, 2.5 * mm),
            cartoes_recomendacao[0],
        ]))
        for cartao_recomendacao in cartoes_recomendacao[1:]:
            elementos.extend([Spacer(1, 3 * mm), cartao_recomendacao])


    # Certificate identity and SAN details.
    certificado = _mapa_seguro(resultado.get("certificado"))
    if certificado:
        bloco_certificado = titulo_secao("Certificado apresentado")
        campos_certificado = [
            ("Identidade do certificado (Subject)",
             certificado.get("identidade_certificado") or certificado.get("sujeito")),
            ("Nome comum (CN)", certificado.get("nome_comum")),
        ]
        linhas_cert = []
        for rotulo, valor in campos_certificado:
            if valor:
                linhas_cert.append([
                    Paragraph(escape(rotulo), mini),
                    Paragraph(_texto_seguro(valor), detalhe),
                ])
        san = _mapa_seguro(certificado.get("san"))
        linhas_cert.append([
            Paragraph("Nomes alternativos (SAN)", mini),
            Paragraph("Presente" if san.get("presente") else "Ausente", corpo),
        ])
        for chave, rotulo in (
            ("dns", "Nomes DNS"), ("ips", "Endereços IP"),
            ("outros", "Outras entradas SAN"),
        ):
            valores = _itens_limitados(san.get(chave), limite=100)
            if valores:
                linhas_cert.append([
                    Paragraph(escape(rotulo), mini),
                    Paragraph(_texto_seguro(", ".join(str(v) for v in valores)), detalhe),
                ])
        campos_rotulados = {
            "emissor": "Emissor",
            "validade_inicio": "Validade — início",
            "validade_fim": "Validade — fim",
            "validade_temporal": "Validade temporal",
            "chave_publica": "Chave pública",
            "algoritmo_assinatura": "Hash da assinatura",
            "algoritmo_assinatura_completo": "Algoritmo de assinatura",
            "familia_assinatura": "Família da assinatura",
            "algoritmo_hash_assinatura": "Algoritmo hash da assinatura",
            "oid_algoritmo_assinatura": "OID do algoritmo de assinatura",
            "numero_serie": "Número de série",
            "fingerprint_sha256": "Fingerprint SHA-256",
        }
        for chave, rotulo in campos_rotulados.items():
            valor = certificado.get(chave)
            if valor is not None:
                valor_exibicao = _estado_certificado_exibicao(chave, valor)
                linhas_cert.append([
                    Paragraph(escape(rotulo), mini),
                    Paragraph(_texto_seguro(valor_exibicao), detalhe),
                ])

        cadeia = _mapa_seguro(certificado.get("verificacao_cadeia"))
        if cadeia:
            estado_cadeia = _estado_certificado_exibicao(
                "verificacao_cadeia", cadeia.get("estado")
            )
            linhas_cert.extend([
                [Paragraph("Verificação da cadeia", mini),
                 Paragraph(_texto_seguro(estado_cadeia), detalhe)],
                [Paragraph("Hostname", mini),
                 Paragraph("Validado" if cadeia.get("hostname_validado") else
                           "Não validado ou não informado", detalhe)],
                [Paragraph("Fonte de confiança", mini),
                 Paragraph(_texto_seguro(cadeia.get("fonte_confianca")), detalhe)],
            ])
            if cadeia.get("versao_tls"):
                linhas_cert.append([
                    Paragraph("Versão TLS", mini),
                    Paragraph(_texto_seguro(cadeia.get("versao_tls")), detalhe),
                ])
            if cadeia.get("detalhe"):
                linhas_cert.append([
                    Paragraph("Detalhe da validação", mini),
                    Paragraph(_texto_seguro(cadeia.get("detalhe")), detalhe),
                ])

        tabela_cert = Table(
            linhas_cert,
            colWidths=[documento.width * 0.34, documento.width * 0.66],
            hAlign="LEFT",
        )
        tabela_cert.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cartao),
            ("BOX", (0, 0), (-1, -1), 0.6, borda),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, borda),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        bloco_certificado.append(tabela_cert)
        familia_assinatura = certificado.get("familia_assinatura")
        if familia_assinatura in {"ECDSA", "RSA", "DSA", "EdDSA"}:
            bloco_certificado.extend([
                Spacer(1, 2 * mm),
                cartao_tabela(
                    [
                        Paragraph("Assinatura do certificado", destaque),
                        Paragraph("Algoritmo clássico identificado", mini),
                        Paragraph(
                            _texto_seguro(
                                "O certificado apresentado utiliza "
                                f"{certificado.get('algoritmo_assinatura_completo') or familia_assinatura}. "
                                "Esse algoritmo é utilizado para autenticar a identidade do servidor "
                                "no âmbito da cadeia de certificação."
                            ),
                            mini,
                        ),
                        Paragraph(
                            "Uma assinatura pós-quântica não foi identificada neste certificado. "
                            "Isso não invalida a evidência de troca de chaves híbrida apresentada "
                            "na seção de evidências TLS.",
                            mini,
                        ),
                    ],
                    padding=7,
                    cor=cartao_sutil,
                ),
            ])
        else:
            bloco_certificado.extend([
                Spacer(1, 2 * mm),
                cartao_tabela(
                    Paragraph(
                        "A assinatura do certificado não pôde ser classificada nesta versão.",
                        mini,
                    ),
                    padding=7,
                    cor=cartao_sutil,
                ),
            ])
        bloco_certificado.extend([
            Spacer(1, 2 * mm),
            Paragraph(
                "Como interpretar: a troca de chaves TLS ajuda a proteger a confidencialidade "
                "da sessão; a assinatura do certificado ajuda a autenticar a identidade do servidor. "
                "São mecanismos diferentes e podem estar em estágios distintos de migração pós-quântica. "
                "Esta avaliação descreve apenas o certificado apresentado e as negociações realizadas.",
                mini,
            ),
        ])
        elementos.append(KeepTogether(bloco_certificado))
    elif resultado.get("erro_certificado"):
        elementos.extend(titulo_secao("Certificado apresentado"))
        elementos.append(cartao_tabela(paragrafo(resultado["erro_certificado"]), padding=10))

    elementos.extend([
        Spacer(1, 4 * mm),
        Paragraph(
            _texto_seguro(
                f"Gerado em {pacote.get('gerado_em_utc')} · QuantumCheck {pacote.get('versao')}"
            ),
            mini,
        ),
    ])

    def desenhar_fundo(canvas, doc):
        """Draw the full-page dark background and consistent footer."""
        canvas.saveState()
        canvas.setFillColor(fundo)
        canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
        canvas.setStrokeColor(borda)
        canvas.setLineWidth(0.5)
        canvas.line(17 * mm, 14 * mm, A4[0] - 17 * mm, 14 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(secundario)
        canvas.drawString(17 * mm, 8 * mm, "QUANTUMCHECK  ·  AVALIAÇÃO EXTERNA TLS")
        canvas.drawRightString(A4[0] - 17 * mm, 8 * mm, f"Página {doc.page}")
        canvas.restoreState()

    documento.build(
        elementos,
        onFirstPage=desenhar_fundo,
        onLaterPages=desenhar_fundo,
    )
    return buffer.getvalue()


def nome_arquivo_relatorio(pacote: dict, formato: str) -> str:
    """Create a safe download filename without persisting it."""
    if formato not in {"html", "json", "pdf"}:
        raise ValueError("Formato de relatório não suportado.")

    resultado = _mapa_seguro(pacote.get("resultado")) if isinstance(pacote, dict) else {}
    alvo = resultado.get("alvo", "alvo")
    if not isinstance(alvo, str):
        alvo = "alvo"
    identificador = re.sub(r"[^a-zA-Z0-9-]+", "_", alvo)[:80].strip("_") or "alvo"
    instante = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"quantumcheck_{identificador}_{instante}.{formato}"