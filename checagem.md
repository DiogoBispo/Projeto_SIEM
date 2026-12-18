# Prompt — Revisão e correção do Projeto_SIEM

Você vai atuar como engenheiro de detecção sênior e revisor de código neste repositório (Projeto_SIEM: CLI Python que carrega, identifica, faz parsing, normaliza e exporta logs). O objetivo é transformar a fase 1 numa base confiável e verificável e, em seguida, entregar uma primeira regra de correlação de ponta a ponta. Isso vale mais que ampliar a arquitetura.

## Regras de trabalho

1. **Verifique antes de corrigir.** Os problemas abaixo foram encontrados no commit `2769c10`. Para cada item, confirme primeiro se ele ainda existe no código atual. Se já foi resolvido, registre isso e siga em frente. Não invente arquivos, funções ou comportamentos que você não leu.
2. **Trabalhe em etapas, com pausa para aprovação.** No fim de cada etapa, pare e me mostre: o que mudou, por quê, como testar e o que ficou pendente. Só avance quando eu aprovar.
3. **Faça mudanças pequenas e rastreáveis.** Sugira um commit por assunto, com mensagem em português no formato `tipo: descrição` (fix, feat, test, docs, refactor, chore).
4. **Testes vêm primeiro.** Antes de alterar o parser ou o normalizador, crie testes que capturem o comportamento atual. Depois da mudança, rode `pytest` e mostre o resultado. Não diga que algo funciona sem ter executado.
5. **Não aumente o escopo.** Não adicione FastAPI, OpenSearch, Grafana, dashboards nem novas dependências pesadas. Se achar que algo fora do escopo é necessário, me pergunte antes.
6. **Seja crítico.** Se discordar de alguma instrução deste prompt depois de ler o código, diga isso e explique o motivo em vez de seguir no automático.

---

## Etapa 0 — Inventário (somente leitura, sem alterar nada)

- Liste todos os arquivos do repositório e o que cada um faz.
- Verifique se existem arquivos de uma fase posterior que talvez ainda não estejam no GitHub: `docs/runbook_conta_servico.md`, algum detector de processos, leitura de JSONL estruturado separada do `cli.py`. Informe o que existe localmente e o que está no remoto (`git status`, `git log origin/main..HEAD`).
- Rode `python3 cli.py -h` e a CLI sobre um arquivo misto com uma linha de cada formato (Apache, firewall, syslog, JSON de aplicação, CloudTrail, JSON inválido). Mostre uma tabela com `source | timestamp | host | ip | user | severity | risk_score` para cada linha.
- Entregue um relatório curto: problemas confirmados, problemas já resolvidos e problemas novos que você encontrou.

**Pare aqui e aguarde aprovação.**

---

## Etapa 1 — Rede de segurança: testes e CI

- Crie `tests/` com `pytest`:
  - `tests/fixtures/`: uma linha de exemplo por formato suportado (apache, firewall, syslog sshd/sudo, json app, cloudtrail), além de casos inválidos (linha vazia, JSON quebrado, linha desconhecida).
  - Testes por camada: `identifier` (tipo detectado), `parser` (campos extraídos), `normalizer` (esquema de saída) e CLI (código de saída e formato da saída).
- Adicione `.github/workflows/tests.yml` rodando `pytest` em Python 3.9 e 3.12.
- Converta os cenários úteis de `test/cli/test_cli.md` em testes automatizados. Depois mova ou remova o documento manual, explicando a escolha.

**Critério de aceite:** `pytest` passa localmente; os testes que documentam bugs conhecidos podem ser marcados com `xfail` e uma razão clara até a etapa 2.

---

## Etapa 2 — Correções de base

### 2.1 Dependências e arquivos
- Reduza `requirements.txt` ao que o código realmente importa (provavelmente só `chardet`). Separe as ferramentas de desenvolvimento em `requirements-dev.txt` (pytest).
- `apache_events.jsonl` na raiz é saída gerada pela CLI. Mova para `examples/output/` ou remova, e revise o `.gitignore` para manter coerência.

### 2.2 Dados de exemplo
- Crie em `data/` os arquivos citados no README e nos testes que não existem: `apache_example.log`, `json_example2.log`, `syslog_example.log`, `firewall_example.log`. Use dados sintéticos e IPs de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Cada arquivo de exemplo precisa ter um arquivo de saída esperada correspondente, usado nos testes.

### 2.3 Esquema normalizado alinhado ao ECS
Adote nomes inspirados no Elastic Common Schema para os campos essenciais, mantendo compatibilidade (ou documentando a quebra):

| Campo atual | Campo ECS |
|---|---|
| timestamp | `@timestamp` (ISO 8601 **sempre com fuso**) |
| host | `host.name` |
| source (processo/serviço) | `process.name` / `service.name` |
| ip | `source.ip` |
| user | `user.name` |
| severity | `log.level` |
| tipo do log | `event.dataset` (ex.: `apache.access`, `system.auth`) |
| categoria | `event.category` / `event.outcome` |

Antes de implementar, mostre uma proposta: estrutura aninhada ou plana com pontos (`"source.ip"`), e explique a escolha.

### 2.4 Bugs conhecidos (confirme cada um e corrija com teste)
1. **Fuso horário inconsistente:** o firewall e o syslog geram timestamp sem fuso. Defina um fuso padrão configurável (`--tz`, padrão UTC) e aplique a todos os formatos.
2. **Ano errado no syslog:** o parser usa o ano atual. Um evento de dezembro processado em janeiro fica com o ano errado, e um evento de 2025 processado em 2026 fica em 2026. Aceite `--year` e, sem ele, use uma heurística (se a data ficar no futuro, use o ano anterior). Documente a limitação.
3. **PID dentro do `source` no syslog:** `sshd[1024]` precisa virar `process.name = "sshd"` e `process.pid = 1024`.
4. **Host fixo no Apache:** o parser grava `host = "web-server"` direto no código. Permita informar via `--host` ou deixe nulo.
5. **`risk_score` sem teto:** o README diz 0–100, mas as regras somam além disso. Aplique `min(100, ...)` e teste.
6. **CloudTrail não mapeado:** `eventTime`, `sourceIPAddress`, `eventName`, `userIdentity`/`requester` e `awsRegion` saem `None`. Crie um parser `cloudtrail` ou retire o arquivo de exemplo e a menção ao formato. Me pergunte qual caminho prefiro.
7. **`--severity` diferencia maiúsculas:** `--severity ERROR` não retorna nada. Normalize para minúsculas e use `choices`.
8. **Nomes de tipo divergentes:** o README diz `json_app` e o código diz `json`. Unifique.

### 2.5 Robustez da CLI
- Arquivo inexistente, diretório no lugar de arquivo, sem permissão e arquivo vazio: mensagem clara no stderr e código de saída diferente de zero, sem traceback.
- Linhas que não puderam ser interpretadas: conte quantas foram e mostre um resumo no stderr no fim (`processadas / desconhecidas / inválidas`).
- Opção `--strict` para falhar ao encontrar linha inválida.

**Pare aqui e aguarde aprovação.**

---

## Etapa 3 — README honesto e reproduzível

- Troque o posicionamento "SIEM profissional" e "igual a um SIEM profissional" por algo exato, como "motor de ingestão e detecção para estudo e portfólio de SOC".
- Separe claramente três seções: **Implementado**, **Protótipo com dados sintéticos** e **Planejado**.
- Inclua o syslog (auth/sshd/sudo) na tabela de formatos suportados, porque já é implementado.
- Para cada formato: uma linha de entrada de exemplo e a saída normalizada correspondente, gerada de verdade pela CLI (não escreva à mão).
- Todo comando do README precisa rodar sem erro em um clone limpo. Teste cada um e me mostre a saída.
- Adicione uma seção "Como rodar os testes".

---

## Etapa 4 — Primeira regra de correlação: força bruta SSH

Escolhi esta antes do caso de conta de serviço porque o caminho de dados já existe (o parser de syslog extrai usuário e IP de "Failed password").

- Crie `detections/` com um motor simples de regras com janela temporal em memória, separado do `cli.py`. O `cli.py` só chama o motor.
- Regra: **N falhas de autenticação SSH do mesmo `source.ip` em X minutos**, com N e X configuráveis. Variante: mesmo IP tentando muitos usuários diferentes (password spraying).
- Defina a regra em **formato Sigma** (`detections/rules/ssh_bruteforce.yml`) com título, descrição, fonte de dados, lógica, falsos positivos conhecidos, nível e mapeamento ATT&CK justificado (T1110.001 / T1110.003). Se implementar um tradutor completo de Sigma for exagero, mantenha o YAML como documentação oficial da regra e implemente a lógica em Python, deixando isso explícito.
- O alerta precisa conter: regra, janela, contagem, IPs e usuários envolvidos, primeiro e último evento, e ids das linhas de origem (para a triagem).
- Testes: um cenário que dispara, um que fica abaixo do limite, um com falhas espalhadas fora da janela, e um de sucesso logo após várias falhas (destacar como mais grave).
- Nova opção na CLI: `--detect` gera os alertas em JSONL separados dos eventos.

**Pare aqui e aguarde aprovação.**

---

## Fora do escopo desta rodada (não implementar, apenas registrar em `docs/roadmap.md`)

- Caso da conta de serviço com telemetria de processos (perfis por host, correlação por id de execução em vez de PID, registro de telemetria ausente).
- Laboratório no VirtualBox (sugestão: auditd + rsyslog encaminhando para a máquina de análise).
- API de ingestão, OpenSearch/Grafana, dashboards e playbooks.

---

## Entrega final

Ao terminar, me entregue:
1. Lista dos commits sugeridos, na ordem.
2. Tabela de bugs: item | confirmado? | corrigido? | teste que cobre.
3. Resultado do `pytest`.
4. O que você recomenda como próximo passo e por quê, incluindo riscos e o que deixaria de fora.
