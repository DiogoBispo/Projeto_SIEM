# Testes de CLI — SIEM (Qualidade da Interface)

Este documento descreve os testes de linha de comando (CLI) para validar o comportamento da interface do SIEM

**Fase 1 (ingestão, identificação, parsing e normalização de logs)**.

Ferramenta principal: `cli.py`  
Uso base:

```bash
python3 cli.py --file <CAMINHO_DO_ARQUIVO_DE_LOG>
```

---

## 1. Convenções

- `CMD`: comando a ser executado no terminal.
- `EXIT CODE`: código de saída esperado do processo.
- `OUTPUT ESPERADO`: comportamento/trecho de saída esperado (não precisa ser idêntico byte a byte, mas semanticamente equivalente).

---

## 2. Testes Básicos de Uso

### T001 — Ajuda da CLI

**Objetivo:** Verificar se o script exibe ajuda padrão do `argparse`.

- **CMD:**

  ```bash
  python3 cli.py -h
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Contém `usage: cli.py` ou similar.
  - Contém descrição: `SIEM CLI - Log Processor`.
  - Lista o argumento `--file`.

---

### T002 — Execução com arquivo válido (syslog)

**Objetivo:** Validar o fluxo básico de leitura + identificação + parsing + normalização com um arquivo syslog válido.

- **Pré-requisito:** arquivo `syslog_example.log` acessível.
- **CMD:**

  ```bash
  python3 cli.py --file syslog_example.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Saída em formato `dict`/`repr` Python por linha, exemplo:

    ```python
    {'timestamp': datetime.datetime(1900, 12, 10, 12, 45, 1), 'host': 'host01', 'source': None, 'severity': None, 'message': 'sshd[1254]: Failed password for invalid user admin from 192.168.0.15 port 55789 ssh2', 'raw': 'Dec 10 12:45:01 host01 sshd[1254]: Failed password for invalid user admin from 192.168.0.15 port 55789 ssh2', 'ip': None, 'user': None}
    ```

  - Nenhuma exceção ou stack trace no terminal.

---

### T003 — Execução sem parâmetro `--file`

**Objetivo:** Verificar se o CLI exige obrigatoriamente o parâmetro `--file`.

- **CMD:**

  ```bash
  python3 cli.py
  ```

- **EXIT CODE:** diferente de `0` (erro de uso).
- **OUTPUT ESPERADO (parcial):**

  - Mensagem do `argparse` semelhante a:

    ```text
    error: the following arguments are required: --file
    ```

---

### T004 — Arquivo inexistente

**Objetivo:** Verificar o comportamento quando o caminho do arquivo é inválido.

- **CMD:**

  ```bash
  python3 cli.py --file nao_existe.log
  ```

- **EXIT CODE:** diferente de `0` (idealmente `1`).
- **OUTPUT ESPERADO (parcial):**

  - Mensagem amigável, por exemplo:

    ```text
    [ERRO] Não foi possível abrir o arquivo: nao_existe.log
    ```

  - Nenhuma stack trace crua do Python exposta para o usuário final (idealmente tratada).

> Observação: se ainda não há tratamento de erro no `cli.py`, este teste serve como lembrete para implementar um `try/except` em torno do loader.

---

## 3. Testes de Integração com o Shell (Pipes e Filtros)

### T005 — Uso com `less` (scroll interativo)

**Objetivo:** Garantir que a saída do programa é compatível com comandos padrão de terminal.

- **CMD:**

  ```bash
  python3 cli.py --file syslog_example.log | less
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO:**

  - O conteúdo normalizado dos logs é exibido página a página pelo `less`.
  - Navegação normal (`j`, `k`, `q`, etc.).

---

### T006 — Filtro de conteúdo com `grep`

**Objetivo:** Validar que a saída é facilmente filtrável com `grep` para buscas rápidas.

- **CMD:**

  ```bash
  python3 cli.py --file syslog_example.log | grep "Failed password"
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Apenas linhas que contenham `"Failed password"` aparecem.
  - Exemplo:

    ```python
    {'timestamp': datetime.datetime(...), 'host': 'host01', ..., 'message': 'sshd[1254]: Failed password for invalid user admin from 192.168.0.15 port 55789 ssh2', ...}
    ```

---

### T007 — Redirecionamento de saída para arquivo (JSONL bruto)

**Objetivo:** Permitir geração de um arquivo com todos os registros normalizados para uso posterior (ETL, ML, etc.).

- **CMD:**

  ```bash
  python3 cli.py --file mixed_example.log > saida_normalizada.txt
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO:**

  - Arquivo `saida_normalizada.txt` criado.
  - Cada linha do arquivo contém um dicionário Python representando um log normalizado.
  - Quantidade de linhas ≈ quantidade de linhas de `mixed_example.log`.

---

## 4. Testes com Arquivos Variados

### T008 — Apache Access Log

**Objetivo:** Verificar identificação e parsing de logs do Apache.

- **Pré-requisito:** `apache_example.log`.
- **CMD:**

  ```bash
  python3 cli.py --file apache_example.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Cada linha de saída contém pelo menos:

    - Campo `"ip"` preenchido com o IP da requisição.
    - Campo `"message"` com a linha completa ou partes relevantes.
    - Campo `"raw"` com a linha original.

  - Exemplo:

    ```python
    {'timestamp': None, 'host': None, 'source': None, 'severity': None, 'message': '192.168.0.10 - - [10/Dec/2024:10:20:30 -0300] "GET /index.html HTTP/1.1" 200 532 "-" "Mozilla/5.0"', 'raw': '192.168.0.10 - - [10/Dec/2024:10:20:30 -0300] "GET /index.html HTTP/1.1" 200 532 "-" "Mozilla/5.0"', 'ip': '192.168.0.10', 'user': None}
    ```

---

### T009 — JSON Log

**Objetivo:** Verificar parsing direto de JSON e normalização de timestamp ISO.

- **Pré-requisito:** `json_example.log`.
- **CMD:**

  ```bash
  python3 cli.py --file json_example.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Campo `"timestamp"` convertido para `datetime` no objeto normalizado.
  - Campo `"message"` preenchido com `msg` do JSON.
  - Outros campos (`service`, `level`, etc.) podem ser mantidos em `raw` ou mapeados futuramente (nesta fase, foco em não quebrar).
  - Exemplo:

    ```python
    {'timestamp': datetime.datetime(2025, 1, 1, 10, 0), 'host': None, 'source': None, 'severity': None, 'message': 'service started', 'raw': '{"timestamp": "2025-01-01T10:00:00", "level": "info", "service": "auth-api", "msg": "service started"}', 'ip': None, 'user': None}
    ```

---

### T010 — Log Desconhecido (fallback)

**Objetivo:** Garantir que logs sem padrão conhecido não quebram o pipeline.

- **Pré-requisito:** `unknown_example.log`.
- **CMD:**

  ```bash
  python3 cli.py --file unknown_example.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO (parcial):**

  - Cada linha produz um dicionário com:

    - `"raw"` = linha original.
    - `"message"` preenchida ou vazia.
    - `"timestamp"` = `None` (se não for possível inferir).

  - Exemplo:

    ```python
    {'timestamp': None, 'host': None, 'source': None, 'severity': None, 'message': 'User JohnDoe performed login at 2025-01-01 10:20:00', 'raw': 'User JohnDoe performed login at 2025-01-01 10:20:00', 'ip': None, 'user': None}
    ```

---

### T011 — Log Misturado (mixed)

**Objetivo:** Validar identificação linha a linha com múltiplos formatos no mesmo arquivo.

- **Pré-requisito:** `mixed_example.log`.
- **CMD:**

  ```bash
  python3 cli.py --file mixed_example.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO:**

  - Linhas syslog tratadas como syslog.
  - Linhas Apache tratadas como apache.
  - Linhas JSON tratadas como json.
  - Linhas aleatórias tratadas como `unknown` com fallback.
  - Nenhum erro ou crash durante o processamento.

---

### T012 — Log com encoding problemático

**Objetivo:** Validar robustez da detecção de encoding e do fallback.

- **Pré-requisito:** `broken_encoding.log`.
- **CMD:**

  ```bash
  python3 cli.py --file broken_encoding.log
  ```

- **EXIT CODE:** `0`
- **OUTPUT ESPERADO:**

  - Nenhuma exceção de encoding.
  - Linhas problemáticas aparecem com caracteres substituídos ou corrigidos, mas o programa segue executando.
  - Exemplo de linha resultante:

    ```python
    {'timestamp': None, 'host': None, 'source': None, 'severity': None, 'message': 'Ã©rro estranho no sistema Dec 10 12:00:00 hostA systemd[1]: something malformed', 'raw': 'Ã©rro estranho no sistema Dec 10 12:00:00 hostA systemd[1]: something malformed', 'ip': None, 'user': None}
    ```

---

## 5. Sugestões Futuras de Testes de CLI

(Rascunhos para próximas fases do projeto)

- Testes com flags adicionais:

  - `--format json` (output em JSON puro)
  - `--limit N` (limitar número de linhas)
  - `--filter "campo=valor"` (futuramente)

- Teste de integração com `watch`:

  ```bash
  watch -n 5 "python3 cli.py --file /var/log/auth.log | tail -20"
  ```

---
