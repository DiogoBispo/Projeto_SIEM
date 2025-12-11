import json
import re
from datetime import datetime
from typing import Any, Dict, Optional


class LogParser:
    """
    Parser central que delega para parsers específicos por tipo de log:
      - json       -> _parse_json_log
      - apache     -> _parse_apache
      - firewall   -> _parse_firewall
      - syslog     -> _parse_syslog
      - app_text   -> _parse_app_text
      - unknown    -> _parse_unknown
    """

    def parse(self, log_type: str, line: str) -> Dict[str, Any]:
        if log_type == "json":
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

    # ------------------------------------------------------------------
    # JSON LOGS (aplicação estruturada)
    # ------------------------------------------------------------------
    def _parse_json_log(self, line: str) -> Dict[str, Any]:
        try:
            data = json.loads(line)
        except Exception:
            # Se não for JSON válido, cai para texto simples
            return self._parse_app_text(line)

        raw = line.rstrip("\n")

        # timestamp
        ts_value = data.get("timestamp") or data.get("time") or data.get("@timestamp")
        timestamp: Optional[datetime] = None
        if isinstance(ts_value, str):
            try:
                timestamp = datetime.fromisoformat(ts_value.replace("Z", "+00:00"))
            except Exception:
                timestamp = None

        # nível / severidade
        level = data.get("level") or data.get("severity") or data.get("log_level")
        severity = None
        if isinstance(level, str):
            lv = level.lower()
            if lv in ("debug", "trace"):
                severity = "debug"
            elif lv in ("info",):
                severity = "info"
            elif lv in ("warn", "warning"):
                severity = "warning"
            elif lv in ("error", "err"):
                severity = "error"
            elif lv in ("critical", "fatal", "alert", "emerg"):
                severity = "critical"

        source = (
            data.get("service")
            or data.get("app")
            or data.get("application")
            or data.get("component")
        )

        message = (
            data.get("message")
            or data.get("msg")
            or data.get("log")
            or ""
        )

        user = data.get("user") or data.get("username") or data.get("user_id")

        ip = (
            data.get("ip")
            or data.get("ip_address")
            or data.get("client_ip")
            or data.get("remote_addr")
            or data.get("source_ip")
        )

        # ---------------- Heurísticas específicas de aplicação ----------------
        risk_score = 0
        risk_reasons = []
        tags = ["app"]

        msg_lower = str(message).lower()
        
        # Base de risco por severidade genérica
        if severity == "error":
            risk_score += 10
            risk_reasons.append("Application error level")
        elif severity == "critical":
            risk_score += 30
            risk_reasons.append("Application critical level")


        # Erros de banco de dados
        if any(x in msg_lower for x in ["connection pool exhausted", "too many connections"]):
            risk_score += 60
            risk_reasons.append("DB pool exhausted")
            tags.append("db")

        if "deadlock" in msg_lower:
            risk_score += 50
            risk_reasons.append("DB deadlock")
            tags.append("db")

        if "connection timeout" in msg_lower or "timeout" in msg_lower:
            risk_score += 20
            risk_reasons.append("DB timeout")
            tags.append("db")

        if "syntax error" in msg_lower and "sql" in msg_lower:
            risk_score += 10
            risk_reasons.append("DB query syntax error")
            tags.append("db")
            
                # ---------------- Eventos de segurança (auth / token / gateway) ----------------
        if "authentication token expired" in msg_lower or "token expired" in msg_lower:
            tags.append("security")
            tags.append("auth")
            risk_score += 30
            risk_reasons.append("Auth token expiration event")

        if "invalid token" in msg_lower or "invalid signature" in msg_lower:
            tags.append("security")
            tags.append("auth")
            risk_score += 40
            risk_reasons.append("Invalid auth token")

        # Logs de gateway relacionados a auth/segurança
        if source and "gateway" in source.lower():
            if "auth" in msg_lower or "token" in msg_lower:
                tags.append("gateway")
                tags.append("security")

        # ---------------- Eventos de disponibilidade / crash ----------------
        if "unrecoverable error" in msg_lower or "shutting down" in msg_lower:
            tags.append("availability")
            risk_score += 50
            risk_reasons.append("Service shutdown (unrecoverable error)")

        if "out of memory" in msg_lower or "oom" in msg_lower:
            tags.append("availability")
            risk_score += 50
            risk_reasons.append("Service OOM condition detected")


        # Latência
        duration_ms = (
            data.get("duration_ms")
            or data.get("latency_ms")
            or data.get("execution_time_ms")
        )
        is_high_latency = False
        if isinstance(duration_ms, (int, float)):
            if duration_ms >= 1000:
                is_high_latency = True
                risk_score += 20
                risk_reasons.append(f"High latency: {duration_ms}ms")

        # Erros
        if severity in ("error", "critical"):
            tags.append("error")

        risk_reason = "; ".join(risk_reasons) if risk_reasons else None

        return {
            "timestamp": timestamp,
            "host": data.get("host"),
            "source": source or "app-json",
            "severity": severity,
            "message": message,
            "raw": raw,
            "ip": ip,
            "user": user,
            "level": level,
            "service": data.get("service"),
            "duration_ms": duration_ms,
            "is_high_latency": is_high_latency,
            "risk_score": risk_score,
            "risk_reason": risk_reason,
            "tags": tags,
        }

    # ------------------------------------------------------------------
    # SYSLOG
    # ------------------------------------------------------------------
    def _parse_syslog(self, line: str) -> Dict[str, Any]:
        # Exemplo: "Dec 10 10:30:22 server1 sshd[1024]: Failed password for root from 203.0.113.10 port 53122 ssh2"
        raw = line.rstrip("\n")
        parts = raw.split()
        if len(parts) < 5:
            return self._parse_unknown(line)

        month, day, time_ = parts[0], parts[1], parts[2]
        host = parts[3]

        # Process + message
        rest = " ".join(parts[4:])
        proc_match = re.match(r"(?P<proc>[^:]+):\s*(?P<msg>.*)", rest)
        if proc_match:
            process = proc_match.group("proc")
            message = proc_match.group("msg")
        else:
            process = None
            message = rest

        # Timestamp (ano atual)
        now = datetime.now()
        ts_str = f"{now.year} {month} {day} {time_}"
        try:
            timestamp = datetime.strptime(ts_str, "%Y %b %d %H:%M:%S")
        except Exception:
            timestamp = None

        severity = None
        risk_score = 0
        risk_reasons = []
        tags = ["syslog"]
        ip = None
        user = None
        sudo_command = None

        msg_lower = message.lower()

        # SSHD
        if process and process.startswith("sshd"):
            tags.append("ssh")
            if "failed password" in msg_lower:
                severity = "warning"
                risk_score += 30
                risk_reasons.append("SSH failed password")
                m = re.search(
                    r"Failed password for (invalid user\s+)?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
                    message,
                )
                if m:
                    user = m.group("user")
                    ip = m.group("ip")
            if "accepted password" in msg_lower:
                tags.append("auth-success")
                severity = severity or "info"

        # sudo
        if process and process.startswith("sudo"):
            tags.append("sudo")
            severity = severity or "info"
            risk_score += 10
            risk_reasons.append("sudo usage")
            m = re.search(r"COMMAND=(?P<cmd>.+)$", message)
            if m:
                sudo_command = m.group("cmd")

        # kernel
        if process and process.startswith("kernel"):
            tags.append("kernel")
            if any(x in msg_lower for x in ["panic", "oom-killer", "segfault"]):
                severity = "critical"
                risk_score += 80
                risk_reasons.append("Kernel critical event")

        # fallback severity
        if severity is None:
            if any(w in msg_lower for w in ["error", "failed", "failure", "critical", "panic"]):
                severity = "error"
            else:
                severity = "info"

        risk_reason = "; ".join(risk_reasons) if risk_reasons else None

        return {
            "timestamp": timestamp,
            "host": host,
            "source": process or "syslog",
            "severity": severity,
            "message": message,
            "raw": raw,
            "ip": ip,
            "user": user,
            "sudo_command": sudo_command,
            "risk_score": risk_score,
            "risk_reason": risk_reason,
            "tags": tags,
        }

    # ------------------------------------------------------------------
    # APACHE / NGINX ACCESS LOG
    # ------------------------------------------------------------------
    def _parse_apache(self, line: str) -> Dict[str, Any]:
        """
        Parser para Apache/Nginx no formato Combined Log.
        """
        raw = line.rstrip("\n")

        log_pattern = re.compile(
            r'^(?P<ip>\S+) '                # IP
            r'(?P<ident>\S+) '              # ident
            r'(?P<user>\S+) '               # remote user
            r'\[(?P<time>[^\]]+)\] '        # time
            r'"(?P<method>\S+)\s(?P<path>\S+)\s(?P<protocol>[^"]+)" '
            r'(?P<status>\d{3}) '
            r'(?P<bytes>\S+) '
            r'"(?P<referer>[^"]*)" '
            r'"(?P<agent>[^"]*)"'
        )

        m = log_pattern.match(raw)
        if not m:
            parts = raw.split()
            ip = parts[0] if parts else None
            return {
                "timestamp": None,
                "host": None,
                "source": "web-server",
                "severity": None,
                "message": raw,
                "raw": raw,
                "ip": ip,
                "user": None,
            }

        gd = m.groupdict()
        ip = gd.get("ip")
        remote_user = None if gd.get("user") == "-" else gd.get("user")

        # Timestamp
        time_str = gd.get("time")
        timestamp = None
        if time_str:
            try:
                dt = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S %z")
                timestamp = dt
            except Exception:
                timestamp = None

        method = gd.get("method")
        path = gd.get("path")
        status_str = gd.get("status")
        bytes_str = gd.get("bytes")
        referer = gd.get("referer")
        agent = gd.get("agent")

        # Status e bytes
        try:
            status = int(status_str) if status_str is not None else None
        except ValueError:
            status = None

        try:
            bytes_sent = int(bytes_str) if bytes_str not in (None, "-", "") else None
        except ValueError:
            bytes_sent = None

        # Severidade baseada em status HTTP
        severity = None
        if status is not None:
            if 500 <= status <= 599:
                severity = "error"
            elif 400 <= status <= 499:
                severity = "warning"
            elif 300 <= status <= 399:
                severity = "info"
            else:
                severity = "info"

        # Mensagem compacta
        msg = f"{method} {path} {status}" if method and path and status is not None else raw

        # --------- CAMPOS DERIVADOS (classe, flags, risco) ---------
        http_status_class = None
        if status is not None:
            http_status_class = f"{status // 100}xx"

        # flags simples
        is_error = bool(status is not None and status >= 500)
        is_suspicious = False
        suspicious_reasons = []
        tags = ["web"]

        # Paths sensíveis
        suspicious_paths = ["/admin", "/wp-login.php", "/login", "/wp-admin"]
        if path is not None and any(path.startswith(p) for p in suspicious_paths):
            is_suspicious = True
            suspicious_reasons.append(f"Sensitive path: {path}")

        # Status suspeitos
        if status in (401, 403, 404, 429):
            is_suspicious = True
            suspicious_reasons.append(f"Suspicious status: {status}")

        # User-Agent indicando possível bot
        is_bot = False
        if agent:
            agent_lower = agent.lower()
            if any(x in agent_lower for x in ["curl", "wget", "bot", "crawler", "spider", "scanner"]):
                is_bot = True
                suspicious_reasons.append(f"User-Agent looks like bot: {agent}")

        # Scoring de risco simples (0–100)
        risk_score = 0
        if is_error:
            risk_score += 40
        if is_suspicious:
            risk_score += 30
        if is_bot:
            risk_score += 20
        if severity == "warning":
            risk_score += 10

        risk_reason = "; ".join(suspicious_reasons) if suspicious_reasons else None

        return {
            "timestamp": timestamp,
            "host": "web-server",
            "source": "web-server",
            "severity": severity,
            "message": msg,
            "raw": raw,
            "ip": ip,
            "user": remote_user,
            "http_method": method,
            "http_path": path,
            "http_status": status,
            "http_status_class": http_status_class,
            "http_bytes": bytes_sent,
            "http_referer": referer,
            "http_user_agent": agent,
            "is_error": is_error,
            "is_suspicious": is_suspicious,
            "is_bot": is_bot,
            "risk_score": risk_score,
            "risk_reason": risk_reason,
            "tags": tags,
        }

    # ------------------------------------------------------------------
    # FIREWALL (baseado no exemplo FW-Prod / FW-Test)
    # ------------------------------------------------------------------
    def _parse_firewall(self, line: str) -> Dict[str, Any]:
        """
        Exemplo de linha:
        2025-12-10 16:00:01 FW-Prod ACCEPT TCP 192.168.1.5:54321 -> 10.0.0.10:80 HTTP Inbound (Rule-ID: R101) Bytes: 450 Pkts: 5
        """
        raw = line.rstrip("\n")

        fw_pattern = re.compile(
            r'^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
            r'(?P<device>FW-[A-Za-z0-9_-]+)\s+'
            r'(?P<action>ACCEPT|DENY|ALERT)\s+'
            r'(?P<proto>TCP|UDP|ICMP)\s+'
            r'(?P<src_ip>\d+\.\d+\.\d+\.\d+):(?P<src_port>\d+)\s+->\s+'
            r'(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s+'
            r'(?P<service>\S+)\s+'
            r'(?P<direction>Inbound|Outbound)'
            r'(?:\s+\((?P<note>[^)]*)\))?'
            r'(?:\s+\(Rule-ID:\s*(?P<rule_id>R\d+)\))?'
            r'(?:\s+Bytes:\s*(?P<bytes>\d+))?'
            r'(?:\s+Pkts:\s*(?P<pkts>\d+))?'
        )

        m = fw_pattern.match(raw)
        if not m:
            return self._parse_unknown(line)

        gd = m.groupdict()

        date_str = gd.get("date")
        time_str = gd.get("time")
        timestamp = None
        if date_str and time_str:
            try:
                timestamp = datetime.strptime(f"{date_str} {time_str}", "%Y-%m-%d %H:%M:%S")
            except Exception:
                timestamp = None

        src_ip = gd.get("src_ip")
        dst_ip = gd.get("dst_ip")

        try:
            src_port = int(gd.get("src_port")) if gd.get("src_port") else None
        except ValueError:
            src_port = None

        try:
            dst_port = int(gd.get("dst_port")) if gd.get("dst_port") else None
        except ValueError:
            dst_port = None

        action = gd.get("action")
        proto = gd.get("proto")
        service = gd.get("service")
        direction = gd.get("direction")
        rule_id = gd.get("rule_id")
        note = gd.get("note")

        try:
            bytes_count = int(gd.get("bytes")) if gd.get("bytes") else None
        except ValueError:
            bytes_count = None

        try:
            pkts_count = int(gd.get("pkts")) if gd.get("pkts") else None
        except ValueError:
            pkts_count = None

        # ---------------- Heurísticas de firewall ----------------
        risk_score = 0
        risk_reasons = []
        tags = ["firewall"]

        # Severidade
        severity = None
        if action == "ALERT":
            severity = "critical"
            risk_score += 60
            risk_reasons.append("Firewall ALERT action")
        elif action == "DENY":
            severity = "warning"
            risk_score += 20
            risk_reasons.append("Firewall DENY action")
        elif action == "ACCEPT":
            severity = "info"

        # Serviço sensível
        sensitive_ports = {22: "ssh", 23: "telnet", 3389: "rdp", 3306: "mysql", 1433: "mssql"}
        if dst_port in sensitive_ports:
            risk_score += 20
            risk_reasons.append(f"Sensitive service: {sensitive_ports[dst_port]} on port {dst_port}")
            tags.append("sensitive-service")

        # Anotações
        if note:
            note_lower = note.lower()
            if "port scan" in note_lower:
                risk_score += 40
                risk_reasons.append("Port scan attempt")
                tags.append("scan")
            if "syn flood" in note_lower:
                risk_score += 40
                risk_reasons.append("SYN flood attempt")
                tags.append("dos")

        # Direção
        if direction == "Inbound" and action == "DENY":
            risk_score += 10
            risk_reasons.append("Inbound blocked traffic")

        fw_risk_score = risk_score
        fw_risk_reason = "; ".join(risk_reasons) if risk_reasons else None

        return {
            "timestamp": timestamp,
            "host": gd.get("device"),
            "source": "firewall",
            "severity": severity,
            "message": raw,
            "raw": raw,
            "ip": src_ip,
            "user": None,
            "fw_action": action,
            "fw_direction": direction,
            "fw_proto": proto,
            "fw_service": service,
            "fw_rule_id": rule_id,
            "fw_src_ip": src_ip,
            "fw_src_port": src_port,
            "fw_dst_ip": dst_ip,
            "fw_dst_port": dst_port,
            "fw_bytes": bytes_count,
            "fw_pkts": pkts_count,
            "fw_risk_score": fw_risk_score,
            "fw_risk_reason": fw_risk_reason,
            "risk_score": fw_risk_score,
            "risk_reason": fw_risk_reason,
            "tags": tags,
        }

    # ------------------------------------------------------------------
    # APP TEXT (genérico)
    # ------------------------------------------------------------------
    def _parse_app_text(self, line: str) -> Dict[str, Any]:
        raw = line.rstrip("\n")
        msg = raw.strip()
        msg_lower = msg.lower()

        severity = None
        risk_score = 0
        risk_reasons = []
        tags = ["app-text"]

        if any(w in msg_lower for w in ["fatal", "panic", "unrecoverable"]):
            severity = "critical"
            risk_score += 50
            risk_reasons.append("Critical keyword detected")
        elif any(w in msg_lower for w in ["error", "failed", "failure", "exception"]):
            severity = "error"
            risk_score += 20
            risk_reasons.append("Error keyword detected")
        elif any(w in msg_lower for w in ["timeout", "latency", "slow"]):
            severity = "warning"
            risk_score += 10
            risk_reasons.append("Performance issue keyword detected")
        else:
            severity = "info"

        if "database" in msg_lower or "db " in msg_lower or "sql" in msg_lower:
            tags.append("db")

        risk_reason = "; ".join(risk_reasons) if risk_reasons else None

        return {
            "timestamp": None,
            "host": None,
            "source": "app-text",
            "severity": severity,
            "message": msg,
            "raw": raw,
            "ip": None,
            "user": None,
            "risk_score": risk_score,
            "risk_reason": risk_reason,
            "tags": tags,
        }

    # ------------------------------------------------------------------
    # UNKNOWN / FALLBACK
    # ------------------------------------------------------------------
    def _parse_unknown(self, line: str) -> Dict[str, Any]:
        raw = line.rstrip("\n")
        return {
            "timestamp": None,
            "host": None,
            "source": "unknown",
            "severity": None,
            "message": raw,
            "raw": raw,
            "ip": None,
            "user": None,
            "risk_score": 0,
            "risk_reason": None,
            "tags": ["unknown"],
        }
