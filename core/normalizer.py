"""
Normalização para o esquema de saída, inspirado no Elastic Common Schema (ECS).

A saída é ANINHADA ({"source": {"ip": ...}}), como o ECS define. Para ler
campos por caminho com pontos, use `get_field(event, "source.ip")`.

Campos sempre presentes (podem ser null): ver CORE_FIELDS. Namespaces
opcionais (process, http, network, ...) só aparecem quando há dado.
Campos sem equivalente no ECS ficam em `siem.*`.
"""
from datetime import datetime, timezone, tzinfo
from typing import Any, Dict, List, Optional

UTC = timezone.utc

SEVERITIES = ("debug", "info", "warning", "error", "critical")

CORE_FIELDS = (
    "@timestamp",
    "message",
    "event.kind",
    "event.dataset",
    "event.risk_score",
    "event.original",
    "log.level",
    "host.name",
    "source.ip",
    "user.name",
    "tags",
    "siem.risk_reason",
)

RISK_MIN, RISK_MAX = 0, 100

# Campos do parser que viram siem.* (sem equivalente direto no ECS).
_SIEM_EXTRAS = ("is_error", "is_suspicious", "is_bot", "is_high_latency", "http_status_class")


def get_field(event: Dict[str, Any], path: str, default: Any = None) -> Any:
    """Lê um campo aninhado por caminho com pontos ('source.ip')."""
    if path in event:  # chaves de topo que contêm ponto não existem, mas '@timestamp' sim
        return event[path]
    node: Any = event
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


_CORE_SET = set(CORE_FIELDS)
_CORE_PARENTS = {p.rsplit(".", 1)[0] for p in CORE_FIELDS if "." in p}


def _prune(value: Any, path: str = "") -> Any:
    """Remove recursivamente None, listas vazias e dicts vazios, exceto CORE_FIELDS."""
    if not isinstance(value, dict):
        return value
    result = {}
    for key, child in value.items():
        child_path = f"{path}.{key}" if path else key
        child = _prune(child, child_path)
        if child_path in _CORE_SET or child_path in _CORE_PARENTS:
            result[key] = child
        elif child not in (None, {}, []):
            result[key] = child
    return result


def clamp_risk(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return RISK_MIN
    return max(RISK_MIN, min(RISK_MAX, int(value)))


class LogNormalizer:
    """
    tz           -- fuso assumido para timestamps sem fuso que cheguem aqui.
    default_host -- host.name usado quando o evento não traz host (--host).

    `@timestamp` sai sempre em UTC, ISO 8601 com offset ("+00:00").
    """

    def __init__(self, tz: tzinfo = UTC, default_host: Optional[str] = None):
        self.tz = tz
        self.default_host = default_host

    def _timestamp(self, value: Any) -> Optional[str]:
        dt: Optional[datetime] = None
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, str) and value:
            try:
                dt = datetime.fromisoformat(value.replace(" ", "T").replace("Z", "+00:00"))
            except ValueError:
                return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=self.tz)
        return dt.astimezone(UTC).isoformat()

    def normalize(self, data: Any) -> Dict[str, Any]:
        if not isinstance(data, dict):
            text = "" if data is None else str(data)
            data = {"dataset": "unknown", "message": text, "raw": text}

        tags: List[str] = []
        raw_tags = data.get("tags")
        if isinstance(raw_tags, list):
            tags = [str(t) for t in raw_tags]
        elif isinstance(raw_tags, str):
            tags = [raw_tags]

        severity = data.get("severity")
        if severity not in SEVERITIES:
            severity = None

        duration_ms = data.get("duration_ms")
        duration_ns = int(duration_ms * 1_000_000) if isinstance(duration_ms, (int, float)) else None

        event: Dict[str, Any] = {
            "@timestamp": self._timestamp(data.get("timestamp")),
            "message": data.get("message") or "",
            "event": {
                "kind": "event",
                "dataset": data.get("dataset") or "unknown",
                "category": list(data.get("category") or []),
                "type": list(data.get("event_type") or []),
                "action": data.get("action"),
                "outcome": data.get("outcome"),
                "reason": data.get("reason"),
                "duration": duration_ns,
                "risk_score": clamp_risk(data.get("risk_score")),
                "original": data.get("raw") or "",
            },
            "log": {"level": severity},
            "host": {"name": data.get("host") or self.default_host},
            "observer": {"name": data.get("observer")},
            "process": {
                "name": data.get("process_name"),
                "pid": data.get("pid"),
                "command_line": data.get("command_line"),
            },
            "service": {"name": data.get("service")},
            "source": {"ip": data.get("ip"), "port": data.get("source_port")},
            "destination": {"ip": data.get("dst_ip"), "port": data.get("dst_port")},
            "network": {
                "transport": data.get("transport"),
                "protocol": data.get("protocol"),
                "direction": data.get("direction"),
                "bytes": data.get("net_bytes"),
                "packets": data.get("net_packets"),
            },
            "rule": {"id": data.get("rule_id")},
            "user": {
                "name": data.get("user"),
                "effective": {"name": data.get("effective_user")},
            },
            "http": {
                "version": data.get("http_version"),
                "request": {
                    "method": data.get("http_method"),
                    "referrer": data.get("http_referer"),
                },
                "response": {
                    "status_code": data.get("http_status"),
                    "body": {"bytes": data.get("http_bytes")},
                },
            },
            "url": {"path": data.get("http_path")},
            "user_agent": {"original": data.get("http_user_agent")},
            "error": {"message": data.get("parse_error")},
            "tags": sorted(set(tags)),
            "siem": {
                "risk_reason": (data.get("risk_reason") or "").strip() or None,
                **{k: data.get(k) for k in _SIEM_EXTRAS},
            },
        }

        # Flags False não são informação útil na saída; só True é mantido.
        for key in _SIEM_EXTRAS:
            if event["siem"][key] is False:
                event["siem"][key] = None

        return _prune(event)
