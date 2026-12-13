def gerar_recomendacoes(resultado: dict) -> list[dict]:
    """Map observed evidence to documented technical guidance."""
    recomendacoes = []
    if not isinstance(resultado, dict):
        return recomendacoes

    testes = resultado.get("testes_grupos", {})
    if not isinstance(testes, dict):
        testes = {}
    hibrido = testes.get("hibrido", {})
    classico = testes.get("classico", {})
    if not isinstance(hibrido, dict):
        hibrido = {}
    if not isinstance(classico, dict):
        classico = {}

    grupo_hibrido_confirmado = (
        hibrido.get("estado") == "negociado"
        and isinstance(hibrido.get("grupo_solicitado"), str)
        and isinstance(hibrido.get("grupo_observado"), str)
        and hibrido["grupo_observado"].casefold()
        == hibrido["grupo_solicitado"].casefold()
    )

    if grupo_hibrido_confirmado:
        recomendacoes.append({
            "prioridade": "informativa",
            "titulo": "Negociação híbrida observada",
            "descricao": (
                "O endpoint estabeleceu uma conexão TLS 1.3 oferecendo "
                "X25519MLKEM768. Preserve a compatibilidade, acompanhe as "
                "atualizações dos componentes e valide também os caminhos "
                "entre proxies, CDN e servidor de origem."
            ),
            "referencias": [
                "NIST FIPS 203 — ML-KEM",
                "Especificação TLS aplicável ao grupo negociado",
            ],
        })
    elif hibrido.get("estado") == "grupo_diferente":
        recomendacoes.append({
            "prioridade": "avaliar",
            "titulo": "Negociação híbrida não demonstrada",
            "descricao": (
                "O teste não conseguiu estabelecer TLS 1.3 oferecendo "
                "X25519MLKEM768. Verifique a versão do servidor, biblioteca "
                "TLS, proxy ou CDN e a compatibilidade do cliente. Este "
                "resultado isolado não prova que o serviço não suporte PQC."
            ),
            "referencias": [
                "NIST FIPS 203 — ML-KEM",
                "NIST Post-Quantum Cryptography",
            ],
        })
    else:
        recomendacoes.append({
            "prioridade": "inconclusiva",
            "titulo": "Suporte híbrido não pôde ser confirmado",
            "descricao": (
                "Não foi possível obter evidência suficiente sobre a "
                "negociação híbrida. Verifique a disponibilidade do OpenSSL, "
                "a conectividade e os detalhes do erro antes de concluir."
            ),
            "referencias": ["NIST Post-Quantum Cryptography"],
        })

    if resultado.get("certificado"):
        chave = resultado["certificado"].get("chave_publica", "")
        if "RSA" in chave or "EllipticCurve" in chave:
            recomendacoes.append({
                "prioridade": "planejamento",
                "titulo": "Certificado com chave pública clássica",
                "descricao": (
                    "Foi identificada uma chave de certificado clássica. "
                    "Planeje o inventário e a transição das assinaturas "
                    "digitais e da PKI. A chave do certificado é uma função "
                    "diferente da troca de chaves TLS observada no handshake."
                ),
                "referencias": [
                    "NIST FIPS 204 — ML-DSA",
                    "NIST FIPS 205 — SLH-DSA",
                ],
            })

    return recomendacoes


def classificar_avaliacao(resultado: dict) -> tuple[str, str]:
    """Classify the assessment only when sufficient evidence is available."""
    if not isinstance(resultado, dict):
        return "INCONCLUSIVO", "Os dados da avaliação são inválidos."

    testes = resultado.get("testes_grupos")
    if not isinstance(testes, dict):
        return "INCONCLUSIVO", "Não foi possível obter evidências suficientes."

    hibrido = testes.get("hibrido")
    classico = testes.get("classico")
    if not isinstance(hibrido, dict) or not isinstance(classico, dict):
        return "INCONCLUSIVO", "Os testes não forneceram dados suficientes."

    estado_hibrido = hibrido.get("estado")
    estado_classico = classico.get("estado")

    grupo_solicitado = hibrido.get("grupo_solicitado")
    grupo_observado = hibrido.get("grupo_observado")

    if estado_hibrido == "negociado":
        if (
            not isinstance(grupo_solicitado, str)
            or not isinstance(grupo_observado, str)
            or grupo_observado.casefold() != grupo_solicitado.casefold()
        ):
            return (
                "INCONCLUSIVO",
                "A evidência do grupo híbrido não corresponde ao grupo solicitado.",
            )

        return (
            "PQC OBSERVADO",
            "Foi observada uma negociação híbrida no endpoint testado. "
            "Isto não certifica a preparação de toda a organização.",
        )

    grupo_classico_ok = (
        estado_classico == "negociado"
        and isinstance(classico.get("grupo_solicitado"), str)
        and isinstance(classico.get("grupo_observado"), str)
        and classico["grupo_observado"].casefold()
        == classico["grupo_solicitado"].casefold()
    )
    grupo_hibrido_diferente = (
        estado_hibrido == "grupo_diferente"
        and isinstance(grupo_solicitado, str)
        and isinstance(grupo_observado, str)
        and grupo_observado.casefold() != grupo_solicitado.casefold()
    )

    if (
        estado_hibrido == "grupo_diferente"
        and grupo_classico_ok
        and grupo_hibrido_diferente
    ):
        return (
            "PQC NÃO DEMONSTRADO",
            "A conexão TLS 1.3 clássica foi estabelecida, mas o grupo híbrido "
            "solicitado não foi demonstrado nesta avaliação.",
        )

    return (
        "INCONCLUSIVO",
        "O resultado não contém evidências suficientes para uma conclusão segura.",
    )
