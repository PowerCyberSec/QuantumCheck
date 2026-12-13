# QuantumCheck

O QuantumCheck é uma ferramenta local para avaliação externa inicial da preparação criptográfica pós-quântica de um domínio, com foco em TLS. Ele coleta evidências do endpoint HTTPS público e gera relatórios nos formatos HTML, JSON e PDF.

> **Versão:** 0.1.0 (versão inicial)
> **Escopo:** os resultados descrevem apenas o endpoint e as negociações TLS efetivamente testados. Não representam certificação, auditoria completa de segurança ou garantia de segurança pós-quântica.

[Read in English](README.md)

## Funcionalidades

- Verifica a conectividade HTTPS na porta TCP 443.
- Coleta o certificado apresentado pelo endpoint avaliado.
- Avalia o comportamento de troca de chaves TLS 1.3 quando há suporte na versão local do OpenSSL e no endpoint remoto.
- Testa o grupo híbrido `X25519MLKEM768` e o grupo clássico `X25519` em negociações TLS separadas.
- Apresenta o grupo de troca de chaves observado, metadados do certificado, resultado da validação da cadeia e recomendações baseadas nas evidências.
- Gera relatórios HTML, JSON e PDF.
- É executado localmente e não envia telemetria. Os pacotes de relatório permanecem na memória do processo enquanto a aplicação local está em execução; eles não são gravados automaticamente em disco.

## Capturas de tela

### Página inicial
![Página inicial do QuantumCheck](docs/images/01-tela-inicial.png)

### Resultados da análise TLS
![Resultados da análise TLS](docs/images/02-resultado-analise.png)

### Detalhes do certificado
![Detalhes do certificado](docs/images/03-certificado.png)

### Recomendações e opções de exportação
![Recomendações e opções de exportação](docs/images/04-recomendacoes.png)

## Requisitos

- Python 3.11 ou superior.
- OpenSSL 3.5 ou superior é recomendado para os testes com `X25519MLKEM768`. Os grupos disponíveis dependem da compilação instalada do OpenSSL.
- Acesso à rede para alcançar o endpoint avaliado.
- Autorização para avaliar o domínio e o serviço informado.

## Instalação

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Executar

Na pasta raiz do repositório, inicie a aplicação local:

```bash
python main.py
```

Abra <http://127.0.0.1:8000> no navegador. A aplicação está configurada para escutar somente na interface de loopback. Informe um domínio que você administra ou tem autorização para avaliar. A versão 0.1.0 verifica HTTPS na porta 443.

## Executar os testes

Instale as dependências de desenvolvimento e execute a suíte de testes:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

## Metodologia de avaliação

O scanner resolve o hostname do alvo, valida os endereços retornados, seleciona um IP público acessível e utiliza o hostname para SNI no TLS. Em seguida, coleta e valida o certificado e realiza negociações TLS 1.3 separadas para os grupos de troca de chaves configurados.

Os testes dos grupos híbrido e clássico são negociações independentes; eles não são grupos negociados simultaneamente em uma única sessão TLS. Os algoritmos de chave pública e de assinatura do certificado são apresentados separadamente do grupo de troca de chaves TLS.

## Classificação

- **PQC OBSERVADO:** o grupo híbrido configurado foi confirmado como grupo negociado em TLS 1.3 no endpoint testado.
- **PQC NÃO DEMONSTRADO:** o teste não confirmou o grupo híbrido solicitado nas condições avaliadas. Isso não prova que o serviço não ofereça suporte em outras configurações ou ambientes de cliente.
- **INCONCLUSIVO:** as evidências disponíveis não foram suficientes para uma dessas conclusões.

Um resultado positivo se aplica somente ao endpoint público observado pelo scanner. Se uma CDN, WAF, proxy reverso ou balanceador terminar a conexão TLS, o resultado descreve esse ponto público de terminação TLS e não comprova a configuração criptográfica da conexão entre a infraestrutura intermediária e o servidor de origem.

## Limitações

- A versão 0.1.0 concentra-se na avaliação externa de HTTPS/TLS na porta 443.
- Não avalia SSH, DNSSEC, VPNs, PKI interna, capturas de pacotes ou criptografia em repouso.
- A disponibilidade do grupo híbrido depende da compilação local do OpenSSL e do endpoint remoto.
- Uma falha de handshake ou a ausência de evidência do grupo negociado não prova que o suporte pós-quântico esteja ausente.
- Assinaturas de certificados e troca de chaves TLS têm funções diferentes e são avaliadas separadamente.
- A ferramenta não descobre servidores de origem, não contorna CDNs, não explora vulnerabilidades, não tenta autenticar nos alvos e não altera configurações dos serviços avaliados.
- Os resultados não são certificação, atestado de conformidade ou pontuação oficial do NIST.

## Segurança e uso autorizado

Use o QuantumCheck somente em domínios e serviços que você administra ou para os quais tenha autorização explícita. O scanner foi desenvolvido para verificações TLS externas e limitadas. Ele não tenta autenticação nem exploração de vulnerabilidades.

Por padrão, a aplicação é vinculada à interface de loopback. Mantenha-a local e não exponha o servidor de desenvolvimento a redes não confiáveis.

## Referências técnicas

- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [Documentação do OpenSSL `s_client`](https://docs.openssl.org/3.5/man1/openssl-s_client/)

Essas referências fornecem contexto técnico. Elas não significam que o NIST certificou, endossou ou avaliou o QuantumCheck.

## Licença

O QuantumCheck é distribuído sob a licença MIT. Consulte [LICENSE](LICENSE).