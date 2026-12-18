# SIEM Lite

Motor de ingestão e detecção de logs para estudo e portfólio de SOC, escrito em Python.

Lê arquivos de log em formatos variados, identifica o formato de cada linha, extrai os
campos, normaliza tudo para um esquema inspirado no
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html) e
exporta eventos em texto, JSON ou JSONL. É um projeto de aprendizado, não um SIEM de
produção: não há armazenamento, busca indexada nem interface web.

---

## Status

### Implementado
- Leitura de arquivo com detecção de encoding (`chardet`). Linhas em branco são
  ignoradas, mas a numeração original é preservada.
- Identificação automática do formato, linha a linha (um arquivo pode misturar formatos).
- Parsers para Apache access log (combined), syslog RFC 3164 (sshd, sudo, kernel e
  outros), firewall e JSON de aplicação. Texto livre e linhas desconhecidas passam
  adiante sem quebrar o processamento.
- Normalização para ECS aninhado, com `@timestamp` sempre em UTC.
- Fuso (`--tz`), ano do syslog (`--year`) e host padrão (`--host`) configuráveis.
- Filtros por nível, IP de origem e caminho HTTP.
- Contagem de linhas processadas, desconhecidas e inválidas, mais o modo `--strict`.
- Erros de entrada com mensagem clara e código de saída, sem traceback.
- Detecção de força bruta e password spraying em SSH (`--detect`), com motor de janela
  temporal em memória e regra documentada em formato Sigma.
- Testes automatizados (pytest) e CI no GitHub Actions (Python 3.10 e 3.14).

### Protótipo com dados sintéticos
- **Todos os logs de `data/` e `tests/fixtures/` são sintéticos** e usam IPs reservados
  para documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- **O formato de firewall foi inventado** para o projeto e não corresponde a nenhum
  fabricante.
- **O `event.risk_score` (0–100) vem de heurísticas com pesos arbitrários**, não
  calibrados com dados reais. Serve para ordenar eventos, não para decidir sozinho.
- O parser de JSON de aplicação procura nomes de chave comuns (`level`, `service`,
  `message`/`msg`, `ip`, `user`, `duration_ms`) e não um esquema específico.

### Planejado
- Outros itens (CloudTrail, telemetria de processos, laboratório, API, dashboards):
  veja [docs/roadmap.md](docs/roadmap.md).

---

## Instalação

Requisitos: Python 3.10 ou mais recente.

```bash
git clone https://github.com/DiogoBispo/Projeto_SIEM.git
cd Projeto_SIEM
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> No Debian/Ubuntu, se `python3 -m venv` reclamar de `ensurepip`, instale o pacote
> `python3-venv` ou use o [uv](https://docs.astral.sh/uv/):
> `uv venv .venv && source .venv/bin/activate && uv pip install -r requirements.txt`.

Todos os comandos abaixo devem ser executados na raiz do repositório, com o ambiente
virtual ativado.

---

## Uso

```bash
python3 cli.py --file data/apache_example.log
```

A saída padrão é texto, uma linha por evento. Ao final, um resumo vai para o **stderr**,
então não se mistura com a saída redirecionada:

```text
2024-12-10T13:20:30+00:00 [info] apache.access host=- src=192.0.2.10 user=- risk=0 | GET /index.html 200
2024-12-10T13:20:31+00:00 [info] apache.access host=- src=192.0.2.11 user=- risk=30 | POST /login 302
2024-12-10T13:20:32+00:00 [warning] apache.access host=- src=192.0.2.12 user=- risk=40 | GET /admin 403
...
[resumo] processadas: 7 | desconhecidas: 0 | inválidas: 0
```

### Formatos de saída

```bash
# JSON (um array com todos os eventos)
python3 cli.py --file data/apache_example.log --format json

# JSONL (um evento por linha, formato de ingestão do Elasticsearch/OpenSearch)
python3 cli.py --file data/apache_example.log --format jsonl

# Salvar em arquivo
python3 cli.py --file data/apache_example.log --format jsonl > apache_events.jsonl
```

### Filtros

Os filtros são aplicados antes da exportação e podem ser combinados.

```bash
# Por nível (log.level): debug, info, warning, error, critical (aceita maiúsculas)
python3 cli.py --file data/apache_example.log --severity warning

# Por trecho do caminho HTTP (url.path)
python3 cli.py --file data/apache_example.log --path-contains /admin

# Por IP de origem exato (source.ip)
python3 cli.py --file data/apache_example.log --ip 198.51.100.23

# Combinados
python3 cli.py --file data/apache_example.log --severity warning --ip 198.51.100.23 --format jsonl
```

### Contexto da coleta: fuso, ano e host

Alguns formatos não registram tudo o que é necessário para montar um `@timestamp`
completo ou identificar o host.

```bash
# Firewall e syslog gravam horário sem fuso. --tz informa o fuso da origem (padrão: UTC)
python3 cli.py --file data/firewall_example.log --tz America/Sao_Paulo

# Syslog RFC 3164 não grava o ano. --year fixa o ano
python3 cli.py --file data/syslog_example.log --year 2025

# Apache não grava o nome do servidor. --host preenche host.name quando ele não vem na linha
python3 cli.py --file data/apache_example.log --host web01
```

Sem `--year`, a CLI usa o ano corrente e, se a data resultante cair mais de um dia no
futuro, volta para o ano anterior. Assim, um evento de dezembro processado em janeiro
fica no ano certo. **Limitação:** um arquivo com mais de 12 meses de syslog vai ter
eventos atribuídos ao ano errado. Nesse caso, use `--year` e processe um ano por vez.

### Linhas inválidas e `--strict`

Uma linha é **desconhecida** quando nenhum parser estruturado a reconhece (texto livre ou
lixo). Ela é **inválida** quando parece de um formato conhecido, mas não pode ser
interpretada, como um JSON quebrado ou uma data impossível. Linhas inválidas recebem
`error.message` e a tag `_parse_failure`.

```bash
# Falha (código 3) na primeira linha inválida, em vez de seguir adiante
python3 cli.py --file data/json_example2.log --strict
```

### Detecção: força bruta e password spraying SSH

`--detect` roda as regras sobre **todos** os eventos do arquivo (os filtros de saída não
afetam a detecção) e gera os alertas em JSONL, separados dos eventos.

```bash
# Só os alertas, no stdout
python3 cli.py --file data/ssh_bruteforce_example.log --year 2025 --detect

# Eventos no stdout e alertas em arquivo
python3 cli.py --file data/ssh_bruteforce_example.log --year 2025 --format jsonl --detect alertas.jsonl > eventos.jsonl

# Limiares próprios
python3 cli.py --file data/ssh_bruteforce_example.log --year 2025 --detect --bf-threshold 10 --bf-window 2
```

| Regra | Dispara quando | Padrão | ATT&CK | Nível |
|---|---|---|---|---|
| `ssh_bruteforce` | N falhas SSH do mesmo `source.ip` em X minutos | 5 em 5 min (`--bf-threshold`, `--bf-window`) | T1110.001 | medium |
| `ssh_password_spraying` | N usuários distintos com falha, do mesmo `source.ip`, em X minutos | 5 em 15 min (`--spray-users`, `--spray-window`) | T1110.003 | medium |
| `ssh_bruteforce_success` | login aceito do mesmo IP durante o incidente ou até a janela depois | eleva o alerta acima | T1110 / T1078 | **high** |

Uma rajada contínua gera **um** alerta, com contagem, janela, IPs, usuários, hosts,
primeiro e último evento e os ids das linhas de origem (`siem.alert.source_event_ids`,
no formato `arquivo:linha`) para a triagem. Abaixo, o resumo do stderr e a regra, o
nível e o `message` de cada alerta, extraídos da saída real do primeiro comando. No
arquivo de exemplo, as duas falhas da alice seguidas de login não geram alerta:

```text
[resumo] processadas: 18 | desconhecidas: 0 | inválidas: 0 | alertas: 2
ssh_bruteforce high | 6 falhas de autenticação SSH de 203.0.113.15 em 40s (2 usuário(s): admin, root) seguidas de login bem-sucedido como root
ssh_password_spraying medium | 6 falhas de autenticação SSH de 198.51.100.77 em 10min00s (6 usuário(s): deploy, guest, oracle, postgres, test, ubuntu)
```

A regra oficial está em [detections/rules/ssh_bruteforce.yml](detections/rules/ssh_bruteforce.yml),
em formato Sigma (com regras de correlação). **O projeto não traduz Sigma:** o YAML
documenta a regra (lógica, falsos positivos, justificativa ATT&CK), e a lógica roda em
[detections/ssh_bruteforce.py](detections/ssh_bruteforce.py). Um teste verifica se os
limiares, as janelas e os níveis dos dois batem.

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Sucesso |
| 1 | Erro de entrada: arquivo inexistente, diretório, sem permissão ou vazio; ou falha ao gravar os alertas |
| 2 | Uso incorreto (opção inválida ou ausente) |
| 3 | `--strict` e linha inválida encontrada |

### Exemplo: eventos de aplicação com latência alta

```bash
python3 cli.py --file data/json_example2.log --format jsonl | python3 -c "
import json, sys
for line in sys.stdin:
    ev = json.loads(line)
    if (ev['event'].get('duration') or 0) > 1_000_000_000:  # ECS: nanossegundos
        print(ev['@timestamp'], ev['service']['name'], ev['message'])
"
```

Com o [jq](https://jqlang.github.io/jq/) instalado, o equivalente é
`jq 'select(.event.duration > 1000000000)'`.

---

## Esquema normalizado (ECS)

A saída é **aninhada**, como no ECS: o IP de origem fica em `{"source": {"ip": ...}}`.
Para quem lê, o campo é chamado de `source.ip`.

| Campo | Conteúdo | Sempre presente? |
|---|---|---|
| `@timestamp` | ISO 8601 em UTC (`+00:00`) | sim (pode ser `null`) |
| `message` | Mensagem do evento | sim |
| `event.dataset` | Formato de origem (tabela abaixo) | sim |
| `event.kind` | Sempre `event` | sim |
| `event.category` / `event.type` / `event.outcome` / `event.action` | Classificação ECS (ex.: `authentication` / `failure`) | quando aplicável |
| `event.risk_score` | Heurística de 0 a 100 | sim |
| `event.original` | Linha bruta | sim |
| `log.level` | `debug`, `info`, `warning`, `error`, `critical` | sim (pode ser `null`) |
| `log.file.path` | Arquivo de origem | sim |
| `host.name` | Host que gerou o log | sim (pode ser `null`) |
| `source.ip` / `source.port` | Origem da conexão | `source.ip` sim (pode ser `null`) |
| `user.name` / `user.effective.name` | Usuário (e usuário alvo, no sudo) | `user.name` sim (pode ser `null`) |
| `process.name` / `process.pid` / `process.command_line` | Processo (syslog) | quando aplicável |
| `service.name` | Serviço (JSON de aplicação) | quando aplicável |
| `http.*`, `url.path`, `user_agent.original` | Campos HTTP (Apache) | quando aplicável |
| `observer.name`, `destination.*`, `network.*`, `rule.id` | Campos de rede (firewall) | quando aplicável |
| `error.message` | Motivo de a linha ser inválida | só em linhas inválidas |
| `tags` | Etiquetas (`ssh`, `auth-failure`, `scan`...) | sim |
| `siem.risk_reason` | Justificativa do `risk_score` | sim (pode ser `null`) |
| `siem.line` | Número da linha no arquivo, para triagem | sim |
| `siem.is_suspicious`, `siem.is_bot`... | Sinais sem equivalente no ECS | só quando verdadeiros |

> Esta versão **quebrou o esquema antigo** (`timestamp`, `host`, `ip`, `severity`...).
> O mapeamento está na tabela acima.

---

## Formatos suportados

| `event.dataset` | Tipo interno | Detecção | Principais campos extraídos |
|---|---|---|---|
| `apache.access` | `apache` | IPv4 + `[data]` + método HTTP | método, caminho, status, bytes, referrer, user-agent |
| `system.auth` | `syslog` | `Mmm dd hh:mm:ss host processo:` com processo de autenticação (sshd, sudo, su...) | processo, PID, usuário, IP/porta (sshd), usuário alvo e comando (sudo) |
| `system.syslog` | `syslog` | idem, demais processos (kernel, CRON...) | processo, PID, mensagem |
| `firewall.log` | `firewall` | `AAAA-MM-DD hh:mm:ss FW-<nome> ACCEPT/DENY/ALERT` | ação, protocolo, origem/destino, porta, Rule-ID, bytes, pacotes |
| `app.json` | `json_app` | linha entre `{` e `}` | nível, serviço, mensagem, IP, usuário, duração |
| `app.text` | `app_text` | texto livre começando com letra | nível estimado por palavras-chave |
| `unknown` | `unknown` | qualquer outra coisa | só a linha bruta |

Os comandos abaixo foram executados de verdade para gerar as saídas mostradas.
`2>/dev/null` esconde o resumo do stderr, e `sed -n Np` escolhe a linha N.

#### Apache access log (`apache.access`)

Entrada (`data/apache_example.log`, linha 3):

```text
192.0.2.12 - - [10/Dec/2024:10:20:32 -0300] "GET /admin HTTP/1.1" 403 214 "-" "Mozilla/5.0"
```

<details><summary>Saída normalizada</summary>

```bash
python3 cli.py --file data/apache_example.log --format jsonl 2>/dev/null | sed -n 3p | python3 -m json.tool
```

```json
{
    "@timestamp": "2024-12-10T13:20:32+00:00",
    "message": "GET /admin 403",
    "event": {
        "kind": "event",
        "dataset": "apache.access",
        "category": [
            "web"
        ],
        "outcome": "failure",
        "risk_score": 40,
        "original": "192.0.2.12 - - [10/Dec/2024:10:20:32 -0300] \"GET /admin HTTP/1.1\" 403 214 \"-\" \"Mozilla/5.0\""
    },
    "log": {
        "level": "warning",
        "file": {
            "path": "data/apache_example.log"
        }
    },
    "host": {
        "name": null
    },
    "source": {
        "ip": "192.0.2.12"
    },
    "user": {
        "name": null
    },
    "http": {
        "version": "1.1",
        "request": {
            "method": "GET"
        },
        "response": {
            "status_code": 403,
            "body": {
                "bytes": 214
            }
        }
    },
    "url": {
        "path": "/admin"
    },
    "user_agent": {
        "original": "Mozilla/5.0"
    },
    "tags": [
        "web"
    ],
    "siem": {
        "risk_reason": "Sensitive path: /admin; Suspicious status: 403",
        "is_suspicious": true,
        "http_status_class": "4xx",
        "line": 3
    }
}
```

</details>

#### Syslog — sshd (`system.auth`)

Entrada (`data/syslog_example.log`, linha 1):

```text
Dec 10 12:45:01 host01 sshd[1254]: Failed password for invalid user admin from 203.0.113.15 port 55789 ssh2
```

<details><summary>Saída normalizada</summary>

```bash
python3 cli.py --file data/syslog_example.log --year 2025 --format jsonl 2>/dev/null | sed -n 1p | python3 -m json.tool
```

```json
{
    "@timestamp": "2025-12-10T12:45:01+00:00",
    "message": "Failed password for invalid user admin from 203.0.113.15 port 55789 ssh2",
    "event": {
        "kind": "event",
        "dataset": "system.auth",
        "category": [
            "authentication"
        ],
        "action": "ssh_login",
        "outcome": "failure",
        "risk_score": 30,
        "original": "Dec 10 12:45:01 host01 sshd[1254]: Failed password for invalid user admin from 203.0.113.15 port 55789 ssh2"
    },
    "log": {
        "level": "warning",
        "file": {
            "path": "data/syslog_example.log"
        }
    },
    "host": {
        "name": "host01"
    },
    "process": {
        "name": "sshd",
        "pid": 1254
    },
    "source": {
        "ip": "203.0.113.15",
        "port": 55789
    },
    "user": {
        "name": "admin"
    },
    "tags": [
        "auth-failure",
        "invalid-user",
        "ssh",
        "syslog"
    ],
    "siem": {
        "risk_reason": "SSH failed password",
        "line": 1
    }
}
```

</details>

#### Syslog — sudo (`system.auth`)

Entrada (`data/syslog_example.log`, linha 5):

```text
Dec 10 12:47:00 host01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx
```

<details><summary>Saída normalizada</summary>

```bash
python3 cli.py --file data/syslog_example.log --year 2025 --format jsonl 2>/dev/null | sed -n 5p | python3 -m json.tool
```

```json
{
    "@timestamp": "2025-12-10T12:47:00+00:00",
    "message": "deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
    "event": {
        "kind": "event",
        "dataset": "system.auth",
        "category": [
            "process"
        ],
        "action": "sudo",
        "outcome": "success",
        "risk_score": 10,
        "original": "Dec 10 12:47:00 host01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
    },
    "log": {
        "level": "info",
        "file": {
            "path": "data/syslog_example.log"
        }
    },
    "host": {
        "name": "host01"
    },
    "process": {
        "name": "sudo",
        "command_line": "/usr/bin/systemctl restart nginx"
    },
    "source": {
        "ip": null
    },
    "user": {
        "name": "deploy",
        "effective": {
            "name": "root"
        }
    },
    "tags": [
        "sudo",
        "syslog"
    ],
    "siem": {
        "risk_reason": "sudo usage",
        "line": 5
    }
}
```

</details>

#### Firewall (`firewall.log`)

Entrada (`data/firewall_example.log`, linha 3):

```text
2025-12-10 16:00:03 FW-Prod ALERT TCP 198.51.100.7:40212 -> 10.0.0.10:3389 RDP Inbound (Port scan detected) (Rule-ID: R900) Bytes: 60 Pkts: 1
```

<details><summary>Saída normalizada</summary>

```bash
python3 cli.py --file data/firewall_example.log --format jsonl 2>/dev/null | sed -n 3p | python3 -m json.tool
```

```json
{
    "@timestamp": "2025-12-10T16:00:03+00:00",
    "message": "2025-12-10 16:00:03 FW-Prod ALERT TCP 198.51.100.7:40212 -> 10.0.0.10:3389 RDP Inbound (Port scan detected) (Rule-ID: R900) Bytes: 60 Pkts: 1",
    "event": {
        "kind": "event",
        "dataset": "firewall.log",
        "category": [
            "network"
        ],
        "action": "alert",
        "reason": "Port scan detected",
        "risk_score": 100,
        "original": "2025-12-10 16:00:03 FW-Prod ALERT TCP 198.51.100.7:40212 -> 10.0.0.10:3389 RDP Inbound (Port scan detected) (Rule-ID: R900) Bytes: 60 Pkts: 1"
    },
    "log": {
        "level": "critical",
        "file": {
            "path": "data/firewall_example.log"
        }
    },
    "host": {
        "name": null
    },
    "observer": {
        "name": "FW-Prod"
    },
    "source": {
        "ip": "198.51.100.7",
        "port": 40212
    },
    "destination": {
        "ip": "10.0.0.10",
        "port": 3389
    },
    "network": {
        "transport": "tcp",
        "protocol": "rdp",
        "direction": "inbound",
        "bytes": 60,
        "packets": 1
    },
    "rule": {
        "id": "R900"
    },
    "user": {
        "name": null
    },
    "tags": [
        "firewall",
        "scan",
        "sensitive-service"
    ],
    "siem": {
        "risk_reason": "Firewall ALERT action; Sensitive service: rdp on port 3389; Port scan attempt",
        "line": 3
    }
}
```

</details>

#### JSON de aplicação (`app.json`)

Entrada (`data/json_example2.log`, linha 3):

```text
{"timestamp": "2025-12-10T14:02:30Z", "level": "error", "service": "orders-api", "message": "connection pool exhausted", "ip": "192.0.2.20", "host": "app01"}
```

<details><summary>Saída normalizada</summary>

```bash
python3 cli.py --file data/json_example2.log --format jsonl 2>/dev/null | sed -n 3p | python3 -m json.tool
```

```json
{
    "@timestamp": "2025-12-10T14:02:30+00:00",
    "message": "connection pool exhausted",
    "event": {
        "kind": "event",
        "dataset": "app.json",
        "risk_score": 70,
        "original": "{\"timestamp\": \"2025-12-10T14:02:30Z\", \"level\": \"error\", \"service\": \"orders-api\", \"message\": \"connection pool exhausted\", \"ip\": \"192.0.2.20\", \"host\": \"app01\"}"
    },
    "log": {
        "level": "error",
        "file": {
            "path": "data/json_example2.log"
        }
    },
    "host": {
        "name": "app01"
    },
    "service": {
        "name": "orders-api"
    },
    "source": {
        "ip": "192.0.2.20"
    },
    "user": {
        "name": null
    },
    "tags": [
        "app",
        "db",
        "error"
    ],
    "siem": {
        "risk_reason": "Application error level; DB pool exhausted",
        "line": 3
    }
}
```

</details>

---

## Fluxo interno

```
arquivo → Loader → Identifier → Parser → Normalizer → filtros → saída
           │          │            │          │
           │          │            │          └ esquema ECS, UTC, teto do risk_score
           │          │            └ extração de campos por formato (contrato plano)
           │          └ tipo da linha (json_app, syslog, apache, firewall, app_text, unknown)
           └ encoding, linhas não vazias com o número original
```

| Arquivo | Função |
|---|---|
| [cli.py](cli.py) | Interface de linha de comando: opções, filtros, saída, resumo e códigos de saída |
| [core/loader.py](core/loader.py) | Leitura do arquivo e detecção de encoding |
| [core/identifier.py](core/identifier.py) | Identificação do formato de cada linha |
| [core/parser.py](core/parser.py) | Parsers por formato e heurísticas de risco |
| [core/normalizer.py](core/normalizer.py) | Montagem do evento ECS; `get_field(ev, "source.ip")` |
| [core/pipeline.py](core/pipeline.py) | Junta identifier, parser e normalizer, e classifica a linha |
| [data/](data/) | Logs de exemplo sintéticos e saídas esperadas em `data/expected/` |
| [tests/](tests/) | Testes pytest e fixtures |
| [detections/](detections/) | Motor de janela temporal (`engine.py`), regra SSH e regra Sigma em `rules/` |
| [docs/roadmap.md](docs/roadmap.md) | O que está fora do escopo atual |

---

## Como rodar os testes

```bash
pip install -r requirements-dev.txt
pytest
```

Se você criou o ambiente com o uv, troque a primeira linha por
`uv pip install -r requirements-dev.txt`.

`pytest -rxX` também lista testes marcados como falha esperada, se houver.

Os arquivos de `data/` têm a saída esperada em `data/expected/`, verificada por
`tests/test_examples.py`. Se você mudar a saída de propósito, regenere e revise o diff:

```bash
python3 tests/update_expected.py
git diff data/expected/
```
