from quantumcheck.recomendacoes import classificar_avaliacao, gerar_recomendacoes


def test_classifica_negociacao_hibrida_observada():
    resultado = {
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
        }
    }
    classificacao, _ = classificar_avaliacao(resultado)
    assert classificacao == "PQC OBSERVADO"


def test_grupo_hibrido_diferente_com_classico_negociado_nao_demonstrado():
    resultado = {
        "testes_grupos": {
            "hibrido": {
                "estado": "grupo_diferente",
                "grupo_solicitado": "X25519MLKEM768",
                "grupo_observado": "X25519",
            },
            "classico": {
                "estado": "negociado",
                "grupo_solicitado": "X25519",
                "grupo_observado": "X25519",
            },
        }
    }
    classificacao, _ = classificar_avaliacao(resultado)
    assert classificacao == "PQC NÃO DEMONSTRADO"


def test_falha_de_handshake_nao_classifica_ausencia_de_pqc():
    resultado = {
        "testes_grupos": {
            "hibrido": {
                "estado": "inconclusivo",
                "grupo_solicitado": "X25519MLKEM768",
                "grupo_observado": None,
            },
            "classico": {
                "estado": "negociado",
                "grupo_solicitado": "X25519",
                "grupo_observado": "X25519",
            },
        }
    }
    classificacao, _ = classificar_avaliacao(resultado)
    assert classificacao == "INCONCLUSIVO"


def test_grupo_hibrido_inconsistente_nao_e_pqc_observado():
    resultado = {
        "testes_grupos": {
            "hibrido": {
                "estado": "negociado",
                "grupo_solicitado": "X25519MLKEM768",
                "grupo_observado": "X25519",
            },
            "classico": {
                "estado": "negociado",
                "grupo_solicitado": "X25519",
                "grupo_observado": "X25519",
            },
        }
    }
    classificacao, _ = classificar_avaliacao(resultado)
    assert classificacao == "INCONCLUSIVO"


def test_classificacao_rejeita_estrutura_invalida():
    assert classificar_avaliacao(None)[0] == "INCONCLUSIVO"
    assert classificar_avaliacao({"testes_grupos": []})[0] == "INCONCLUSIVO"


def test_recomendacao_para_resultado_inconclusivo():
    resultado = {"testes_grupos": {"hibrido": {"estado": "timeout"}}}
    assert gerar_recomendacoes(resultado)[0]["prioridade"] == "inconclusiva"
