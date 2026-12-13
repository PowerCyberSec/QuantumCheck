import ipaddress
import re
from urllib.parse import urlsplit


# Validate individual DNS labels without allowing leading or trailing hyphens.
_PADRAO_LABEL = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def normalizar_dominio(entrada: str) -> str:
    """
    Validate and normalize a DNS hostname.

    Accepted inputs:
    - example.com
    - http://example.com
    - https://example.com
    - URLs containing paths or query parameters

    Return only the normalized hostname.
    """

    # Reject non-string values and empty input before parsing.
    if not isinstance(entrada, str):
        raise ValueError("Informe um domínio válido.")

    valor = entrada.strip()

    if not valor:
        raise ValueError("Informe um domínio.")

    # Reject control characters and backslashes to avoid ambiguous URL parsing.
    if any(ord(caractere) < 32 or ord(caractere) == 127 for caractere in valor):
        raise ValueError("O domínio contém caracteres de controle inválidos.")

    if "\\" in valor:
        raise ValueError("O endereço informado é inválido.")

    # Parse complete URLs and enforce the supported schemes and HTTPS port.
    if "://" in valor:
        try:
            analisado = urlsplit(valor)

            if analisado.scheme.lower() not in {"http", "https"}:
                raise ValueError("Utilize um endereço HTTP ou HTTPS.")

            if not analisado.netloc:
                raise ValueError("O endereço informado é inválido.")

            if analisado.username is not None or analisado.password is not None:
                raise ValueError("Não informe credenciais no endereço.")

            host = analisado.hostname

            if not host:
                raise ValueError("Não foi possível identificar o domínio.")

            try:
                porta = analisado.port
            except ValueError as erro:
                raise ValueError("O endereço informado é inválido.") from erro

            if porta not in (None, 443):
                raise ValueError("A primeira versão avalia apenas a porta 443.")

        except ValueError as erro:
            if str(erro) in {
                "Utilize um endereço HTTP ou HTTPS.",
                "Não informe credenciais no endereço.",
                "Não foi possível identificar o domínio.",
                "A primeira versão avalia apenas a porta 443.",
            }:
                raise
            raise ValueError("O endereço informado é inválido.") from erro

    else:
        # Accept a bare hostname, optionally followed by the supported port.
        if any(caractere in valor for caractere in "/?#@"):
            raise ValueError("Informe somente o nome do domínio.")

        if valor.count(":") > 1:
            raise ValueError("Endereços IP não são aceites.")

        if ":" in valor:
            host, porta_texto = valor.rsplit(":", 1)

            if not porta_texto.isdigit():
                raise ValueError("A primeira versão avalia apenas a porta 443.")

            if int(porta_texto) != 443:
                raise ValueError("A primeira versão avalia apenas a porta 443.")
        else:
            host = valor

    # Permit one trailing dot for an absolute DNS name, but reject repeated dots.
    if host.endswith(".."):
        raise ValueError("O domínio contém caracteres ou segmentos inválidos.")

    if host.endswith("."):
        host = host[:-1]

    if not host:
        raise ValueError("Informe um domínio válido.")

    # Convert internationalized domain names to their ASCII representation.
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as erro:
        raise ValueError("O domínio contém caracteres inválidos.") from erro

    if len(host) > 253:
        raise ValueError("O nome do domínio é demasiado longo.")

    # Reject IPv4 and IPv6 literals; this tool accepts DNS names only.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Informe um nome de domínio, não um endereço IP.")

    partes = host.split(".")

    if len(partes) < 2:
        raise ValueError(
            "Informe um domínio completo, como exemplo.com."
        )

    # Enforce DNS label length and syntax constraints.
    if any(
        not parte or len(parte) > 63 or not _PADRAO_LABEL.fullmatch(parte)
        for parte in partes
    ):
        raise ValueError(
            "O domínio contém caracteres ou segmentos inválidos."
        )

    return host
