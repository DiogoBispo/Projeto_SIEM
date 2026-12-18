"""
Força bruta e password spraying em SSH.

Documentação oficial da regra (formato Sigma): detections/rules/ssh_bruteforce.yml.
Este módulo implementa essa lógica em Python, sem tradutor Sigma. Os valores
padrão de SSHBruteforceConfig precisam bater com o YAML (há teste para isso).
"""
import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

from core.normalizer import get_field
from detections.engine import Event, Incident, TimedEvent, WindowRule, event_time

RULE_FILE = "detections/rules/ssh_bruteforce.yml"

TACTIC = {"id": "TA0006", "name": "Credential Access",
          "reference": "https://attack.mitre.org/tactics/TA0006/"}
TECHNIQUE = {"id": "T1110", "name": "Brute Force",
             "reference": "https://attack.mitre.org/techniques/T1110/"}

RULES: Dict[str, Dict[str, Any]] = {
    "ssh_bruteforce": {
        "name": "Força bruta SSH - muitas falhas do mesmo IP",
        "level": "medium",
        "subtechnique": {"id": "T1110.001", "name": "Password Guessing",
                         "reference": "https://attack.mitre.org/techniques/T1110/001/"},
    },
    "ssh_password_spraying": {
        "name": "Password spraying SSH - muitos usuários do mesmo IP",
        "level": "medium",
        "subtechnique": {"id": "T1110.003", "name": "Password Spraying",
                         "reference": "https://attack.mitre.org/techniques/T1110/003/"},
    },
}
ESCALATION = {
    "rule_id": "ssh_bruteforce_success",
    "name": "Login SSH bem-sucedido após força bruta",
    "level": "high",
}


@dataclass
class SSHBruteforceConfig:
    threshold: int = 5              # falhas do mesmo IP...
    window_minutes: float = 5       # ...em X minutos (ssh_bruteforce)
    spray_users: int = 5            # usuários distintos do mesmo IP...
    spray_window_minutes: float = 15  # ...em X minutos (ssh_password_spraying)

    def __post_init__(self) -> None:
        if self.threshold < 2 or self.spray_users < 2:
            raise ValueError("os limites precisam ser >= 2")
        if self.window_minutes <= 0 or self.spray_window_minutes <= 0:
            raise ValueError("as janelas precisam ser > 0")


def _is_ssh_auth(event: Event, outcome: str) -> bool:
    return (
        get_field(event, "event.dataset") == "system.auth"
        and get_field(event, "process.name") == "sshd"
        and "authentication" in (get_field(event, "event.category") or [])
        and get_field(event, "event.outcome") == outcome
        and bool(get_field(event, "source.ip"))
    )


def is_ssh_failure(event: Event) -> bool:
    return _is_ssh_auth(event, "failure")


def is_ssh_success(event: Event) -> bool:
    return _is_ssh_auth(event, "success")


def _source_ip(event: Event) -> Optional[str]:
    return get_field(event, "source.ip")


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def evidence(event: Event) -> Dict[str, Any]:
    """Referência compacta a um evento de origem, para triagem."""
    path = get_field(event, "log.file.path")
    line = get_field(event, "siem.line")
    return {
        "id": f"{path}:{line}" if path is not None and line is not None else None,
        "@timestamp": event.get("@timestamp"),
        "user": get_field(event, "user.name"),
        "outcome": get_field(event, "event.outcome"),
        "host": get_field(event, "host.name"),
    }


def _duration_text(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    return f"{seconds // 60}min{seconds % 60:02d}s"


def _build_alert(rule_id: str, incident: Incident, window: timedelta,
                 threshold: Dict[str, Any], successes: List[TimedEvent]) -> Dict[str, Any]:
    rule = RULES[rule_id]
    events = incident.raw_events
    users = sorted({u for u in (get_field(e, "user.name") for e in events) if u})
    hosts = sorted({h for h in (get_field(e, "host.name") for e in events) if h})

    # Sucesso do mesmo IP durante o incidente ou até `window` depois dele.
    hits = [
        ev for ts, ev in successes
        if _source_ip(ev) == incident.key
        and incident.first_time <= ts <= incident.last_time + window
    ]
    escalated = bool(hits)
    successful_users = sorted({u for u in (get_field(e, "user.name") for e in hits) if u})

    alert_id = hashlib.sha1(
        f"{rule_id}|{incident.key}|{_iso(incident.first_time)}".encode()
    ).hexdigest()[:16]

    message = (
        f"{len(events)} falhas de autenticação SSH de {incident.key} em "
        f"{_duration_text(incident.last_time - incident.first_time)} "
        f"({len(users)} usuário(s): {', '.join(users)})"
    )
    if escalated:
        message += f" seguidas de login bem-sucedido como {', '.join(successful_users)}"

    alert: Dict[str, Any] = {
        "@timestamp": _iso(incident.last_time),
        "message": message,
        "event": {
            "kind": "alert",
            "dataset": "siem.alert",
            "category": ["authentication", "intrusion_detection"],
            "start": _iso(incident.first_time),
            "end": _iso(incident.last_time),
        },
        "rule": {
            "id": rule_id,
            "name": rule["name"],
            "reference": RULE_FILE,
        },
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": TACTIC,
            "technique": {**TECHNIQUE, "subtechnique": rule["subtechnique"]},
        },
        "source": {"ip": incident.key},
        "siem": {
            "alert": {
                "id": alert_id,
                "severity": ESCALATION["level"] if escalated else rule["level"],
                "window_minutes": window.total_seconds() / 60,
                "threshold": threshold,
                "count": len(events),
                "first_seen": _iso(incident.first_time),
                "last_seen": _iso(incident.last_time),
                "source_ips": [incident.key],
                "users": users,
                "hosts": hosts,
                "success_after_failures": escalated,
                "escalation": (
                    {"rule_id": ESCALATION["rule_id"], "name": ESCALATION["name"]}
                    if escalated else None
                ),
                "successful_logins": [evidence(e) for e in hits],
                "source_event_ids": [evidence(e)["id"] for e in events],
                "evidence": [evidence(e) for e in events],
            }
        },
    }
    return alert


def detect(events: Iterable[Event], config: Optional[SSHBruteforceConfig] = None) -> List[Dict[str, Any]]:
    """Roda ssh_bruteforce e ssh_password_spraying e devolve os alertas em ordem cronológica."""
    config = config or SSHBruteforceConfig()
    events = list(events)
    bf_window = timedelta(minutes=config.window_minutes)
    spray_window = timedelta(minutes=config.spray_window_minutes)

    successes: List[TimedEvent] = []
    for ev in events:
        ts = event_time(ev)
        if ts is not None and is_ssh_success(ev):
            successes.append((ts, ev))

    bruteforce = WindowRule(
        matches=is_ssh_failure,
        group_by=_source_ip,
        window=bf_window,
        threshold_reached=lambda window_events: len(window_events) >= config.threshold,
    )
    spraying = WindowRule(
        matches=is_ssh_failure,
        group_by=_source_ip,
        window=spray_window,
        threshold_reached=lambda window_events: len(
            {get_field(e, "user.name") for e in window_events if get_field(e, "user.name")}
        ) >= config.spray_users,
    )

    alerts = [
        _build_alert("ssh_bruteforce", inc, bf_window,
                     {"type": "event_count", "gte": config.threshold}, successes)
        for inc in bruteforce.run(events)
    ] + [
        _build_alert("ssh_password_spraying", inc, spray_window,
                     {"type": "value_count", "field": "user.name", "gte": config.spray_users},
                     successes)
        for inc in spraying.run(events)
    ]
    alerts.sort(key=lambda a: (a["event"]["start"], a["rule"]["id"]))
    return alerts
