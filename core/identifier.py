import re


class LogIdentifier:
    """
    Responsável por identificar o tipo de log com base em padrões heurísticos.
    Retorna um dos tipos:
      - "json"
      - "apache"
      - "firewall"
      - "syslog"
      - "app_text"
      - "unknown"
    """

    def identify(self, line: str) -> str:
        line_stripped = line.strip()
        if not line_stripped:
            return "unknown"

        # JSON estruturado (logs de aplicação em formato JSON)
        if line_stripped.startswith("{") and line_stripped.endswith("}"):
            return "json"

        # Syslog clássico: "Dec 10 10:30:22 host process[pid]: message"
        if re.match(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+", line_stripped):
            return "syslog"

        # Apache / Nginx access log (combined/common)
        # Ex: 192.168.0.10 - - [10/Dec/2024:10:20:30 -0300] "GET /index.html HTTP/1.1" 200 532 "-"
        if re.match(
            r'^\d{1,3}(?:\.\d{1,3}){3}\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(GET|POST|PUT|DELETE|HEAD|OPTIONS)',
            line_stripped,
        ):
            return "apache"

        # Firewall exemplo:
        # 2025-12-10 16:00:01 FW-Prod ACCEPT TCP 192.168.1.5:54321 -> 10.0.0.10:80 HTTP Inbound ...
        if re.match(
            r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+FW-[A-Za-z0-9_-]+\s+(ACCEPT|DENY|ALERT)',
            line_stripped,
        ):
            return "firewall"

        # Logs de aplicação em texto simples (fallback)
        # Ex: "ERROR 2024-12-10 Something bad happened"
        if re.match(r"^[A-Za-z].+", line_stripped):
            return "app_text"

        return "unknown"
