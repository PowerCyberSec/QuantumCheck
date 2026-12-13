from pathlib import Path

RAIZ_PROJETO = Path(__file__).resolve().parent.parent

PASTA_SAIDA = RAIZ_PROJETO / "output"
PASTA_MODELOS = RAIZ_PROJETO / "templates"

TEMPO_LIMITE_SEGUNDOS = 12
PORTA_HTTPS_PADRAO = 443

GRUPOS_TLS = {
    "hibrido": "X25519MLKEM768",
    "classico": "X25519",
}