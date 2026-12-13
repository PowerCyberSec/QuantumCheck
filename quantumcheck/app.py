import ipaddress
import logging
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from quantumcheck.config import PASTA_MODELOS
from quantumcheck.relatorio import (
    gerar_conteudo_html,
    gerar_conteudo_json,
    gerar_conteudo_pdf,
    gerar_relatorios,
    nome_arquivo_relatorio,
    obter_dados_relatorio,
)
from quantumcheck.scanner_tls import analisar_tls
from quantumcheck.validacao import normalizar_dominio


logger = logging.getLogger("quantumcheck")

app = FastAPI(
    title="QuantumCheck",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
modelos = Jinja2Templates(directory=str(PASTA_MODELOS))

# Keep the accepted Host values aligned with the loopback addresses used by Uvicorn.
_HOSTS_PERMITIDOS = {
    "127.0.0.1:8000",
    "localhost:8000",
    "[::1]:8000",
}


def _origem_local_valida(origem: str, host: str) -> bool:
    """Validate that a POST request comes from the exact local HTTP origin.

    The application is intentionally served over plain HTTP on loopback.
    Requiring an exact origin prevents a foreign website from submitting
    browser-based requests to the local analysis endpoint.
    """
    try:
        origem_analisada = urlsplit(origem)
    except ValueError:
        return False

    return (
        origem_analisada.scheme.lower() == "http"
        and origem_analisada.netloc.lower() == host
        and not origem_analisada.username
        and not origem_analisada.password
        and origem_analisada.path == ""
        and not origem_analisada.query
        and not origem_analisada.fragment
    )


def _adicionar_cabecalhos_seguranca(resposta: Response, caminho: str) -> Response:
    """Apply consistent security and cache headers to every HTTP response."""
    # These headers reduce information leakage and prevent MIME-type sniffing.
    resposta.headers.setdefault("X-Content-Type-Options", "nosniff")
    resposta.headers.setdefault("Referrer-Policy", "no-referrer")
    resposta.headers.setdefault("X-Frame-Options", "DENY")
    resposta.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; "
        "style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "connect-src 'self'; "
        "script-src 'none'",
    )
    resposta.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    )
    resposta.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    # Analysis results and generated reports should not be stored by browser caches.
    if caminho == "/analisar" or caminho.startswith("/relatorios/"):
        resposta.headers["Cache-Control"] = "no-store"

    return resposta


@app.middleware("http")
async def proteger_acesso_local(request: Request, call_next):
    """Restrict access to loopback hosts and protect POST requests against CSRF."""
    host = request.headers.get("host", "").lower()

    if host not in _HOSTS_PERMITIDOS:
        resposta = HTMLResponse(content="Pedido rejeitado.", status_code=400)
        return _adicionar_cabecalhos_seguranca(resposta, request.url.path)

    # Validate the TCP peer as loopback; the Host header alone is not proof
    # that the request originated on the local machine.
    endereco_cliente = request.client.host if request.client else None
    try:
        cliente_loopback = (
            endereco_cliente is not None
            and ipaddress.ip_address(endereco_cliente).is_loopback
        )
    except ValueError:
        cliente_loopback = False

    if not cliente_loopback:
        resposta = HTMLResponse(content="Pedido rejeitado.", status_code=403)
        return _adicionar_cabecalhos_seguranca(resposta, request.url.path)

    if request.method == "POST":
        origem = request.headers.get("origin", "")
        site_busca = request.headers.get("sec-fetch-site", "").lower()

        # Reject cross-site requests even when other browser metadata is present.
        if site_busca == "cross-site":
            resposta = HTMLResponse(content="Pedido rejeitado.", status_code=403)
            return _adicionar_cabecalhos_seguranca(resposta, request.url.path)

        # Accept an opaque Origin only when Fetch Metadata confirms a same-origin request.
        # This handles browsers that serialize the local form origin as the literal "null".
        origem_opaca_same_origin = (
            origem.lower() == "null" and site_busca == "same-origin"
        )
        origem_http_valida = bool(origem) and _origem_local_valida(origem, host)

        if not (origem_http_valida or origem_opaca_same_origin):
            logger.warning(
                "Rejected POST request: invalid Origin or insufficient same-origin metadata."
            )
            resposta = HTMLResponse(content="Pedido rejeitado.", status_code=403)
            return _adicionar_cabecalhos_seguranca(resposta, request.url.path)

    resposta = await call_next(request)
    return _adicionar_cabecalhos_seguranca(resposta, request.url.path)


@app.get("/", response_class=HTMLResponse)
def inicio(request: Request):
    """Render the initial local application page."""
    return modelos.TemplateResponse(
        request=request,
        name="index.html",
        context={"resultado": None, "erro": None},
    )


@app.post("/analisar", response_class=HTMLResponse)
def analisar(request: Request, dominio: str = Form(...)):
    """Run the TLS assessment and retain its report package in memory."""
    try:
        alvo = normalizar_dominio(dominio)
        resultado = analisar_tls(alvo)
        relatorio = gerar_relatorios(resultado)

        return modelos.TemplateResponse(
            request=request,
            name="resultado.html",
            context={
                "resultado": relatorio["dados"],
                "relatorio_id": relatorio["id"],
                "erro": None,
            },
        )

    except ValueError as erro:
        # Validation and expected assessment errors are safe to show to the user.
        mensagem = str(erro)

    except Exception:
        # Keep internal exception details in the local terminal, not in the response.
        logger.exception("Unexpected error while analyzing the target.")
        mensagem = (
            "Não foi possível concluir a análise. "
            "Consulte o terminal para obter detalhes técnicos."
        )

    return modelos.TemplateResponse(
        request=request,
        name="index.html",
        context={"resultado": None, "erro": mensagem},
        status_code=400,
    )


@app.get("/relatorios/{identificador}.{formato}")
def descarregar_relatorio(identificador: str, formato: str):
    """Generate the requested report format only when the user downloads it."""
    if (
        len(identificador) != 32
        or any(caractere not in "0123456789abcdef" for caractere in identificador)
        or formato not in {"html", "json", "pdf"}
    ):
        raise HTTPException(status_code=404, detail="Relatório não encontrado.")

    pacote = obter_dados_relatorio(identificador)
    if pacote is None:
        raise HTTPException(
            status_code=404,
            detail="Este relatório expirou ou já não está disponível. Execute uma nova análise.",
        )

    try:
        if formato == "html":
            conteudo = gerar_conteudo_html(pacote)
            media_type = "text/html; charset=utf-8"
        elif formato == "json":
            conteudo = gerar_conteudo_json(pacote)
            media_type = "application/json"
        else:
            conteudo = gerar_conteudo_pdf(pacote)
            media_type = "application/pdf"

        nome = nome_arquivo_relatorio(pacote, formato)

    except Exception:
        # Report-generation failures must not disclose internal exception details.
        logger.exception("Unexpected error while generating a report.")
        raise HTTPException(
            status_code=500,
            detail="Não foi possível gerar o relatório solicitado.",
        ) from None

    return Response(
        content=conteudo,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{nome}"'},
    )


def executar():
    """Start the application on the loopback interface only."""
    print("\nQuantumCheck — avaliação local de preparação pós-quântica")
    print("Abra http://127.0.0.1:8000 no navegador.")
    print("Utilize apenas domínios que tem autorização para testar.\n")
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8000,
        access_log=False,
    )