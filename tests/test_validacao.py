import pytest

from quantumcheck.validacao import normalizar_dominio


def test_normaliza_dominio():
    assert normalizar_dominio("HTTPS://Exemplo.COM/") == "exemplo.com"


@pytest.mark.parametrize("entrada", ["", "localhost", "127.0.0.1", "https://usuario:senha@exemplo.com"])
def test_rejeita_entradas_invalidas(entrada):
    with pytest.raises(ValueError):
        normalizar_dominio(entrada)


def test_rejeita_porta_nao_suportada():
    with pytest.raises(ValueError):
        normalizar_dominio("https://exemplo.com:8443")
