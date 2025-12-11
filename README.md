# README.md — **SIEM Lite Engine – Parte 1 (Ingestão, Parsing, Normalização e Exportação)**

Este projeto representa a **Primeira Parte de um SIEM profissional**, implementado em Python, capaz de:

- Ler múltiplos formatos de log (Apache, Firewall, JSON de aplicações).
- Detectar automaticamente o tipo de log.
- Fazer parsing detalhado e estruturado.
- Normalizar campos para um formato padrão (timestamp, IP, paths, severidade etc.).
- Enriquecer eventos (risco, tags, flags úteis).
- Exportar eventos em formato texto, JSON ou JSONL.
- Aplicar filtros (IP, caminho, severidade) ao estilo de consultas de SIEM.

Essa é a base de um motor de ingestão profissional, permitindo construir em seguida módulos como:

- Correlação de eventos.
- Dashboards.
- Regras de detecção.
- Alarmes e playbooks automatizados.
- Engine RAG para investigação automática.

---

# Estrutura dos Arquivos

A seguir, os módulos principais desta primeira fase:

| Arquivo                | Função                                                                                    |
| ---------------------- | ----------------------------------------------------------------------------------------- |
| **core/loader.py**     | Carrega logs brutos detectando encoding, remove linhas vazias.                            |
| **core/identifier.py** | Detecta automaticamente o tipo do log (apache, firewall, json_app, syslog genérico etc.). |
| **core/parser.py**     | Extrai campos estruturados de acordo com o tipo do log.                                   |
| **core/normalizer.py** | Converte diferentes formatos para um modelo único e padronizado. Inclui enriquecimento.   |
| **cli.py**             | Interface de linha de comando: carrega, identifica, parseia, normaliza e exporta logs.    |
| **data/**              | Logs varias usados para teste, os mesmos foram criados por IA apenas para testes.         |

---

# 1. Instalação

### Requisitos

- Python **3.9+**
- pip

### Instalando dependências

```bash
pip install -r requirements.txt
```

Se você não possui o arquivo, instale manualmente:

```bash
pip install chardet
```

---

# 2. Como Executar a Ferramenta

Execute o CLI apontando para um arquivo de log:

```bash
python3 cli.py --file data/apache_example.log
```

Saída padrão: **formato texto** com eventos normalizados.

---

# 3. Formatos de Saída

### Formato **texto** (default)

```bash
python3 cli.py --file data/apache_example.log
```

### Formato **JSON bonito**

```bash
python3 cli.py --file data/apache_example.log --format json
```

### Formato **JSONL** (compatível com SIEMs e Elasticsearch)

```bash
python3 cli.py --file data/apache_example.log --format jsonl
```

Salvar em arquivo:

```bash
python3 cli.py --file data/apache_example.log --format jsonl > apache_events.jsonl
```

---

# 4. Filtros Disponíveis (como um mini-SIEM)

A CLI permite filtrar eventos **antes da exportação**, igual a um SIEM profissional.

## Filtrar por severidade:

```bash
python3 cli.py --file data/apache_example.log --severity error
```

## Filtrar por trecho do caminho HTTP:

```bash
python3 cli.py --file data/apache_example.log --path-contains /admin
```

## Filtrar por IP:

```bash
python3 cli.py --file data/apache_example.log --ip 10.0.0.5
```

Todos os filtros funcionam juntos.

Exemplo:

```bash
python3 cli.py --file data/apache_example.log \
  --severity error \
  --ip 10.0.0.5 \
  --format jsonl
```

---

# 5. O Que a Normalização Faz?

A fase de normalização transforma logs brutos em **eventos unificados**.

Exemplo de saída real:

```json
{
  "timestamp": "2024-12-10T10:20:32-03:00",
  "host": "web-server",
  "source": "web-server",
  "severity": "warning",
  "message": "GET /admin 403",
  "ip": "192.168.0.12",
  "http_method": "GET",
  "http_path": "/admin",
  "http_status": 403,
  "http_status_class": "4xx",
  "is_suspicious": true,
  "risk_score": 40,
  "risk_reason": "Sensitive path: /admin; Suspicious status: 403",
  "tags": ["apache", "web"]
}
```

### Campos enriquecidos incluem:

- **risk_score**: pontuação de risco (0–100).
- **risk_reason**: justificativa para o risco.
- **tags**: ex: ["apache", "db", "error"].
- **is_suspicious**: caminhos sensíveis, status 403/404 repetido etc.
- **is_bot**: verificado pelo User-Agent.
- **http_status_class**: 2xx, 3xx, 4xx, 5xx.

---

# 6. Tipos de Log Suportados (Primeira Fase)

| Tipo                      | Detecção                   | Parsing                                       |
| ------------------------- | -------------------------- | --------------------------------------------- |
| **Apache Access Log**     | Regex dedicada             | Método, path, status, bytes, user-agent       |
| **Firewall Simplificado** | Prefixos, padrões e tokens | Ação, protocolo, portas, rule-id              |
| **JSON App Logs**         | Detecta `{"key": "value"}` | Nível, service, message, IP, user_id, duração |

Na próxima fase, adicionaremos:

- Linux Syslog
- Windows Event Logs (via EVTX)
- NGINX
- CloudTrail
- Kubernetes Audit Logs

---

# 7. Fluxo Interno da Pipeline

```
Arquivo → Loader → Identifier → Parser → Normalizer → (Filtros) → Saída
```

### Etapas em detalhe:

1. **Loader**
   Detecta encoding, limpa e entrega linhas válidas.

2. **Identifier**
   classifica cada linha automaticamente:

   - apache
   - firewall
   - json_app
   - unknown

3. **Parser**
   Extrai campos do log para um dicionário padrão.

4. **Normalizer**
   Converte tudo para:

   - timestamp ISO8601
   - IP
   - path
   - severidade
   - score de risco
   - enriquecimento contextual

5. **CLI**
   Permite exportar / filtrar como um SIEM real.

---

# 8. Exemplos Reais de Uso

### Exportar logs de aplicação com risco alto (>1000ms):

```bash
python3 cli.py --file data/json_example2.log --format jsonl | jq 'select(.duration_ms > 1000)'
```

### Exportar apenas acessos proibidos (/admin):

```bash
python3 cli.py --file data/apache_example.log --path-contains /admin --format json
```

### Ver apenas falhas críticas:

```bash
python3 cli.py --file data/json_example2.log --severity critical
```

---

# 9. Próximas Etapas (Parte 2 e 3 do SIEM)

Esta é apenas a base — e o projeto está pronto para escalar.

### Parte 2 (Próxima):

- Correlação de eventos em memória (multi-stage attacks).
- Engine de regras (YARA-like).
- Detector de brute-force / scans.

### Parte 3:

- API REST para ingestão (FastAPI).
- Dashboard em tempo real.
- Integração com OpenSearch / Grafana Loki.
- Playbooks automáticos.

---
