"""
Parsers por formato.

Contrato: cada parser devolve um dict PLANO intermediário (ver `_base`). O
esquema público (ECS aninhado) é montado só em core/normalizer.py.

Garantias deste módulo:
  - `timestamp` é sempre um datetime COM fuso, ou None. Horários sem fuso na
    origem (firewall, syslog, JSON sem offset) recebem o fuso `tz` informado.
  - `parse_error` preenchido = a linha parecia do formato, mas não pôde ser
    interpretada (contada como "inválida" pela CLI).
"""
import json
import re
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, Dict, Optional

UTC = timezone.utc

# Nome público (event.dataset) de cada tipo do identifier.
DATASETS = {
    "apache": "apache.access",
    "firewall": "firewall.log",
    "json_app": "app.json",
    "app_text": "app.text",
    "unknown": "unknown",
    # syslog: "system.auth" ou "system.syslog", conforme o processo
}

# Processos cujas mensagens vão para /var/log/auth.log (dataset system.auth).
AUTH_PROCESSES = {"sshd", "sudo", "su", "login", "passwd", "systemd-logind",
                  "useradd", "userdel", "usermod", "groupadd", "chpasswd"}

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_SYSLOG_PROC_RE = re.compile(r"^(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
_SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
# "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow"
_SUDO_RE = re.compile(r"^\s*(?P<user>[\w.@-]+)\s*:\s*(?=.*(?:TTY|COMMAND)=)(?P<body>.*)$")

_APACHE_RE = re.compile(
    r'^(?P<ip>\S+) '
    r'(?P<ident>\S+) '
    r'(?P<user>\S+) '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+)\s(?P<path>\S+)\s(?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) '
    r'(?P<bytes>\S+) '
    r'"(?P<referer>[^"]*)" '
    r'"(?P<agent>[^"]*)"'
)

_FIREWALL_RE = re.compile(
    r'^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<device>FW-[A-Za-z0-9_-]+)\s+'
    r'(?P<action>ACCEPT|DENY|ALERT)\s+'
    r'(?P<proto>TCP|UDP|ICMP)\s+'
    r'(?P<src_ip>\d+\.\d+\.\d+\.\d+):(?P<src_port>\d+)\s+->\s+'
    r'(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s+'
    r'(?P<service>\S+)\s+'
    r'(?P<direction>Inbound|Outbound)'
    # A nota é opcional e NÃO pode ser o bloco "(Rule-ID: ...)" (bug A9).
    r'(?:\s+\((?!Rule-ID:)(?P<note>[^)]*)\))?'
    r'(?:\s+\(Rule-ID:\s*(?P<rule_id>R\d+)\))?'
    r'(?:\s+Bytes:\s*(?P<bytes>\d+))?'
    r'(?:\s+Pkts:\s*(?P<pkts>\d+))?'
)


def _to_int(value: Any) -> Optional[int]:
    try:
        return int(value) if value not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def _severity_from_level(level: Any) -> Optional[str]:
    if not isinstance(level, str):
        return None
    lv = level.lower()
    if lv in ("debug", "trace"):
        return "debug"
    if lv in ("info", "notice"):
        return "info"
    if lv in ("warn", "warning"):
        return "warning"
    if lv in ("error", "err"):
        return "error"
    if lv in ("critical", "crit", "fatal", "alert", "emerg"):
        return "critical"
    return None


def _base(dataset: str, raw: str, **fields: Any) -> Dict[str, Any]:
    """Esqueleto comum a todos os parsers (contrato com o normalizer)."""
    event: Dict[str, Any] = {
        "dataset": dataset,
        "timestamp": None,
        "host": None,
        "process_name": None,
        "pid": None,
        "command_line": None,
        "service": None,
        "ip": None,
        "source_port": None,
        "user": None,
        "effective_user": None,
        "severity": None,
        "message": raw,
        "raw": raw,
        "category": [],
        "event_type": [],
        "outcome": None,
        "action": None,
        "reason": None,
        "risk_score": 0,
        "risk_reason": None,
        "tags": [],
        "parse_error": None,
    }
    event.update(fields)
    return event


class LogParser:
    """
    Parser central que delega para parsers específicos por tipo de log.

    tz   -- fuso aplicado a horários sem fuso na origem (padrão UTC).
    year -- ano dos eventos syslog (o formato RFC 3164 não tem ano). Sem ele,
            usa o ano corrente e, se a data cair no futuro, o ano anterior.
    now  -- "agora" de referência para a heurística do ano (útil em testes).
    """

    def __init__(self, tz: tzinfo = UTC, year: Optional[int] = None,
                 now: Optional[datetime] = None):
        self.tz = tz
        self.year = year
        self._now = now

    def parse(self, log_type: str, line: str) -> Dict[str, Any]:
        if log_type == "json_app":
            return self._parse_json_log(line)
        if log_type == "apache":
            return self._parse_apache(line)
        if log_type == "firewall":
            return self._parse_firewall(line)
        if log_type == "syslog":
            return self._parse_syslog(line)
        if log_type == "app_text":
            return self._parse_app_text(line)
        return self._parse_unknown(line)

    # ------------------------------------------------------------- helpers
    def _localize(self, dt: datetime) -> datetime:
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=self.tz)

    def _now_local(self) -> datetime:
        now = self._now or datetime.now(UTC)
        return self._localize(now).astimezone(self.tz)

    def _syslog_timestamp(self, month: str, day: str, time_: str) -> Optional[datetime]:
        month_num = MONTHS.get(month)
        if month_num is None:
            return None
        hh, mm, ss = (int(x) for x in time_.split(":"))

        def build(year: int) -> datetime:
            return datetime(year, month_num, int(day), hh, mm, ss, tzinfo=self.tz)

        if self.year is not None:
            try:
                return build(self.year)
            except ValueError:
                return None

        # Heurística: ano corrente; se cair no futuro (tolerância de 1 dia
        # para relógios dessincronizados), ano anterior. 29/02 pula para o
        # último ano bissexto válido.
        now = self._now_local()
        for year in range(now.year, now.year - 5, -1):
            try:
                candidate = build(year)
            except ValueError:
                continue
            if candidate <= now + timedelta(days=1):
                return candidate
        return None

    # ------------------------------------------------------------------
    # JSON LOGS (aplicação estruturada)
    # ------------------------------------------------------------------
    def _parse_json_log(self, line: str) -> Dict[str, Any]:
        raw = line.rstrip("\n")
        try:
            data = json.loads(raw)
        except ValueError as exc:
            return self._invalid("json_app", raw, f"JSON inválido: {exc}")
        if not isinstance(data, dict):
            return self._invalid("json_app", raw, "JSON não é um objeto")

        ts_value = data.get("timestamp") or data.get("time") or data.get("@timestamp")
        timestamp: Optional[datetime] = None
        if isinstance(ts_value, str):
            try:
                timestamp = self._localize(datetime.fromisoformat(ts_value.replace("Z", "+00:00")))
            except ValueError:
                timestamp = None

        level = data.get("level") or data.get("severity") or data.get("log_level")
        severity = _severity_from_level(level)

        service = (
            data.get("service")
            or data.get("app")
            or data.get("application")
            or data.get("component")
        )
        message = data.get("message") or data.get("msg") or data.get("log") or ""
        user = data.get("user") or data.get("username") or data.get("user_id")
        ip = (
            data.get("ip")
            or data.get("ip_address")
            or data.get("client_ip")
            or data.get("remote_addr")
            or data.get("source_ip")
        )
        host = data.get("host") if isinstance(data.get("host"), str) else None

        # ---------------- Heurísticas específicas de aplicação ----------------
        risk_score = 0
        risk_reasons = []
        tags = ["app"]
        msg_lower = str(message).lower()

        if severity == "error":
            risk_score += 10
            risk_reasons.append("Application error level")
        elif severity == "critical":
            risk_score += 30
            risk_reasons.append("Application critical level")

        if any(x in msg_lower for x in ["connection pool exhausted", "too many connections"]):
            risk_score += 60
            risk_reasons.append("DB pool exhausted")
            tags.append("db")
        if "deadlock" in msg_lower:
            risk_score += 50
            risk_reasons.append("DB deadlock")
            tags.append("db")
        if "timeout" in msg_lower:
            risk_score += 20
            risk_reasons.append("DB timeout")
            tags.append("db")
        if "syntax error" in msg_lower and "sql" in msg_lower:
            risk_score += 10
            risk_reasons.append("DB query syntax error")
            tags.append("db")

        if "token expired" in msg_lower:
            tags += ["security", "auth"]
            risk_score += 30
            risk_reasons.append("Auth token expiration event")
        if "invalid token" in msg_lower or "invalid signature" in msg_lower:
            tags += ["security", "auth"]
            risk_score += 40
            risk_reasons.append("Invalid auth token")
        if service and "gateway" in str(service).lower():
            if "auth" in msg_lower or "token" in msg_lower:
                tags += ["gateway", "security"]

        if "unrecoverable error" in msg_lower or "shutting down" in msg_lower:
            tags.append("availability")
            risk_score += 50
            risk_reasons.append("Service shutdown (unrecoverable error)")
        if "out of memory" in msg_lower or "oom" in msg_lower:
            tags.append("availability")
            risk_score += 50
            risk_reasons.append("Service OOM condition detected")

        duration_ms = (
            data.get("duration_ms")
            or data.get("latency_ms")
            or data.get("execution_time_ms")
        )
        if not isinstance(duration_ms, (int, float)) or isinstance(duration_ms, bool):
            duration_ms = None
        is_high_latency = duration_ms is not None and duration_ms >= 1000
        if is_high_latency:
            risk_score += 20
            risk_reasons.append(f"High latency: {duration_ms}ms")

        if severity in ("error", "critical"):
            tags.append("error")

        return _base(
            DATASETS["json_app"], raw,
            timestamp=timestamp,
            host=host,
            service=str(service) if service else None,
            severity=severity,
            message=str(message),
            ip=ip,
            user=str(user) if user is not None else None,
            duration_ms=duration_ms,
            is_high_latency=is_high_latency,
            risk_score=risk_score,
            risk_reason="; ".join(risk_reasons) or None,
            tags=tags,
        )

    # ------------------------------------------------------------------
    # SYSLOG (RFC 3164 / auth.log)
    # ------------------------------------------------------------------
    def _parse_syslog(self, line: str) -> Dict[str, Any]:
        # "Dec 10 10:30:22 server1 sshd[1024]: Failed password for root from 203.0.113.10 port 53122 ssh2"
        raw = line.rstrip("\n")
        m = _SYSLOG_RE.match(raw.strip())
        if not m:
            return self._invalid("syslog", raw, "linha syslog fora do formato esperado")

        timestamp = self._syslog_timestamp(m.group("month"), m.group("day"), m.group("time"))
        if timestamp is None:
            return self._invalid("syslog", raw, "data syslog inválida")

        rest = m.group("rest")
        pm = _SYSLOG_PROC_RE.match(rest)
        if pm:
            process = pm.group("proc")
            pid = _to_int(pm.group("pid"))
            message = pm.group("msg")
        else:
            process, pid, message = None, None, rest

        dataset = "system.auth" if process in AUTH_PROCESSES else "system.syslog"
        ev = _base(
            dataset, raw,
            timestamp=timestamp,
            host=m.group("host"),
            process_name=process,
            pid=pid,
            message=message,
            tags=["syslog"],
        )
        risk_reasons = []
        msg_lower = message.lower()

        if process == "sshd":
            ev["tags"].append("ssh")
            failed = _SSH_FAILED_RE.search(message)
            accepted = _SSH_ACCEPTED_RE.search(message)
            if failed:
                ev.update(
                    severity="warning", user=failed.group("user"), ip=failed.group("ip"),
                    source_port=_to_int(failed.group("port")),
                    category=["authentication"], outcome="failure", action="ssh_login",
                )
                ev["risk_score"] += 30
                risk_reasons.append(f"SSH failed {failed.group('method')}")
                ev["tags"].append("auth-failure")
                if failed.group("invalid"):
                    ev["tags"].append("invalid-user")
            elif accepted:
                ev.update(
                    severity="info", user=accepted.group("user"), ip=accepted.group("ip"),
                    source_port=_to_int(accepted.group("port")),
                    category=["authentication"], outcome="success", action="ssh_login",
                )
                ev["tags"].append("auth-success")

        if process == "sudo":
            ev["tags"].append("sudo")
            ev["severity"] = "info"
            ev["risk_score"] += 10
            risk_reasons.append("sudo usage")
            sm = _SUDO_RE.match(message)
            if sm:
                ev["user"] = sm.group("user")
                ev["category"] = ["process"]
                ev["action"] = "sudo"
                body = sm.group("body")
                target = re.search(r"USER=(?P<u>[^\s;]+)", body)
                cmd = re.search(r"COMMAND=(?P<cmd>.+)$", body)
                if target:
                    ev["effective_user"] = target.group("u")
                if cmd:
                    ev["command_line"] = cmd.group("cmd").strip()
                ev["outcome"] = "failure" if "incorrect password" in body.lower() else "success"

        if process == "kernel":
            ev["tags"].append("kernel")
            if any(x in msg_lower for x in ["panic", "oom-killer", "segfault"]):
                ev["severity"] = "critical"
                ev["risk_score"] += 80
                risk_reasons.append("Kernel critical event")

        if ev["severity"] is None:
            if any(w in msg_lower for w in ["error", "failed", "failure", "critical", "panic"]):
                ev["severity"] = "error"
            else:
                ev["severity"] = "info"

        ev["risk_reason"] = "; ".join(risk_reasons) or None
        return ev

    # ------------------------------------------------------------------
    # APACHE / NGINX ACCESS LOG (combined)
    # ------------------------------------------------------------------
    def _parse_apache(self, line: str) -> Dict[str, Any]:
        raw = line.rstrip("\n")
        m = _APACHE_RE.match(raw)
        if not m:
            return self._invalid("apache", raw, "linha Apache fora do formato combined")

        gd = m.groupdict()
        try:
            timestamp = datetime.strptime(gd["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            timestamp = None

        method, path = gd["method"], gd["path"]
        status = _to_int(gd["status"])
        bytes_sent = _to_int(gd["bytes"])
        referer = None if gd["referer"] in ("", "-") else gd["referer"]
        agent = gd["agent"] or None

        if status is None:
            severity = None
        elif status >= 500:
            severity = "error"
        elif status >= 400:
            severity = "warning"
        else:
            severity = "info"

        is_error = bool(status is not None and status >= 500)
        is_suspicious = False
        reasons = []

        suspicious_paths = ["/admin", "/wp-login.php", "/login", "/wp-admin"]
        if any(path.startswith(p) for p in suspicious_paths):
            is_suspicious = True
            reasons.append(f"Sensitive path: {path}")
        if status in (401, 403, 404, 429):
            is_suspicious = True
            reasons.append(f"Suspicious status: {status}")

        is_bot = False
        if agent and any(x in agent.lower() for x in ["curl", "wget", "bot", "crawler", "spider", "scanner"]):
            is_bot = True
            reasons.append(f"User-Agent looks like bot: {agent}")

        risk_score = 0
        if is_error:
            risk_score += 40
        if is_suspicious:
            risk_score += 30
        if is_bot:
            risk_score += 20
        if severity == "warning":
            risk_score += 10

        return _base(
            DATASETS["apache"], raw,
            timestamp=timestamp,
            host=None,  # bug 4: não fixar host; vem de --host ou fica nulo
            severity=severity,
            message=f"{method} {path} {status}",
            ip=gd["ip"],
            user=None if gd["user"] == "-" else gd["user"],
            category=["web"],
            outcome=None if status is None else ("success" if status < 400 else "failure"),
            http_method=method,
            http_path=path,
            http_version=gd["protocol"].replace("HTTP/", ""),
            http_status=status,
            http_status_class=f"{status // 100}xx" if status is not None else None,
            http_bytes=bytes_sent,
            http_referer=referer,
            http_user_agent=agent,
            is_error=is_error,
            is_suspicious=is_suspicious,
            is_bot=is_bot,
            risk_score=risk_score,
            risk_reason="; ".join(reasons) or None,
            tags=["web"],
        )

    # ------------------------------------------------------------------
    # FIREWALL (formato sintético FW-Prod / FW-Test)
    # ------------------------------------------------------------------
    def _parse_firewall(self, line: str) -> Dict[str, Any]:
        """
        2025-12-10 16:00:01 FW-Prod ACCEPT TCP 192.0.2.5:54321 -> 10.0.0.10:80 HTTP Inbound (Rule-ID: R101) Bytes: 450 Pkts: 5
        """
        raw = line.rstrip("\n")
        m = _FIREWALL_RE.match(raw)
        if not m:
            return self._invalid("firewall", raw, "linha de firewall fora do formato esperado")

        gd = m.groupdict()
        timestamp = self._localize(
            datetime.strptime(f"{gd['date']} {gd['time']}", "%Y-%m-%d %H:%M:%S")
        )
        action = gd["action"]
        dst_port = _to_int(gd["dst_port"])
        direction = gd["direction"]
        note = gd["note"]

        risk_score = 0
        reasons = []
        tags = ["firewall"]
        severity = None
        event_type = []

        if action == "ALERT":
            severity = "critical"
            risk_score += 60
            reasons.append("Firewall ALERT action")
        elif action == "DENY":
            severity = "warning"
            event_type = ["denied"]
            risk_score += 20
            reasons.append("Firewall DENY action")
        elif action == "ACCEPT":
            severity = "info"
            event_type = ["allowed"]

        sensitive_ports = {22: "ssh", 23: "telnet", 3389: "rdp", 3306: "mysql", 1433: "mssql"}
        if dst_port in sensitive_ports:
            risk_score += 20
            reasons.append(f"Sensitive service: {sensitive_ports[dst_port]} on port {dst_port}")
            tags.append("sensitive-service")

        if note:
            note_lower = note.lower()
            if "port scan" in note_lower:
                risk_score += 40
                reasons.append("Port scan attempt")
                tags.append("scan")
            if "syn flood" in note_lower:
                risk_score += 40
                reasons.append("SYN flood attempt")
                tags.append("dos")

        if direction == "Inbound" and action == "DENY":
            risk_score += 10
            reasons.append("Inbound blocked traffic")

        return _base(
            DATASETS["firewall"], raw,
            timestamp=timestamp,
            severity=severity,
            ip=gd["src_ip"],
            source_port=_to_int(gd["src_port"]),
            category=["network"],
            event_type=event_type,
            action=action.lower(),
            reason=note,
            observer=gd["device"],
            dst_ip=gd["dst_ip"],
            dst_port=dst_port,
            transport=gd["proto"].lower(),
            protocol=gd["service"].lower(),
            direction=direction.lower(),
            rule_id=gd["rule_id"],
            net_bytes=_to_int(gd["bytes"]),
            net_packets=_to_int(gd["pkts"]),
            risk_score=risk_score,
            risk_reason="; ".join(reasons) or None,
            tags=tags,
        )

    # ------------------------------------------------------------------
    # APP TEXT (texto livre, sem estrutura)
    # ------------------------------------------------------------------
    def _parse_app_text(self, line: str) -> Dict[str, Any]:
        raw = line.rstrip("\n")
        msg = raw.strip()
        msg_lower = msg.lower()

        risk_score = 0
        reasons = []
        tags = ["app-text"]

        if any(w in msg_lower for w in ["fatal", "panic", "unrecoverable"]):
            severity = "critical"
            risk_score += 50
            reasons.append("Critical keyword detected")
        elif any(w in msg_lower for w in ["error", "failed", "failure", "exception"]):
            severity = "error"
            risk_score += 20
            reasons.append("Error keyword detected")
        elif any(w in msg_lower for w in ["timeout", "latency", "slow"]):
            severity = "warning"
            risk_score += 10
            reasons.append("Performance issue keyword detected")
        else:
            severity = "info"

        if "database" in msg_lower or "db " in msg_lower or "sql" in msg_lower:
            tags.append("db")

        return _base(
            DATASETS["app_text"], raw,
            severity=severity,
            message=msg,
            risk_score=risk_score,
            risk_reason="; ".join(reasons) or None,
            tags=tags,
        )

    # ------------------------------------------------------------------
    # UNKNOWN / INVÁLIDO
    # ------------------------------------------------------------------
    def _parse_unknown(self, line: str) -> Dict[str, Any]:
        return _base(DATASETS["unknown"], line.rstrip("\n"), tags=["unknown"])

    def _invalid(self, log_type: str, raw: str, error: str) -> Dict[str, Any]:
        dataset = "system.syslog" if log_type == "syslog" else DATASETS[log_type]
        return _base(dataset, raw, parse_error=error, tags=["_parse_failure"])
