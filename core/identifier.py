import re

# Tipos devolvidos pelo identifier. O nome público de cada formato na saída
# normalizada é o `event.dataset` (ver core/parser.py), não este tipo interno.
LOG_TYPES = ("json_app", "syslog", "apache", "firewall", "app_text", "unknown")

_SYSLOG_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+")
_APACHE_RE = re.compile(
    r'^\d{1,3}(?:\.\d{1,3}){3}\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(GET|POST|PUT|DELETE|HEAD|OPTIONS)'
)
_FIREWALL_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+FW-[A-Za-z0-9_-]+\s+(ACCEPT|DENY|ALERT)"
)
_APP_TEXT_RE = re.compile(r"^[A-Za-z].+")


class LogIdentifier:
    """
    Identifica o tipo de log de uma linha com heurísticas de regex.
    Retorna um dos valores de LOG_TYPES.

    A identificação é só pelo "formato aparente": uma linha que começa e
    termina com chaves é `json_app` mesmo que o JSON esteja quebrado. Quem
    valida é o parser, que marca a linha como inválida.
    """

    def identify(self, line: str) -> str:
        line_stripped = line.strip()
        if not line_stripped:
            return "unknown"

        if line_stripped.startswith("{") and line_stripped.endswith("}"):
            return "json_app"

        # "Dec 10 10:30:22 host process[pid]: message"
        if _SYSLOG_RE.match(line_stripped):
            return "syslog"

        # 192.0.2.10 - - [10/Dec/2024:10:20:30 -0300] "GET /index.html HTTP/1.1" 200 532 ...
        if _APACHE_RE.match(line_stripped):
            return "apache"

        # 2025-12-10 16:00:01 FW-Prod ACCEPT TCP 192.0.2.5:54321 -> 10.0.0.10:80 HTTP Inbound ...
        if _FIREWALL_RE.match(line_stripped):
            return "firewall"

        # Texto livre (fallback sem estrutura)
        if _APP_TEXT_RE.match(line_stripped):
            return "app_text"

        return "unknown"
