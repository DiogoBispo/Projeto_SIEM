from datetime import datetime
from typing import Any, Dict, List, Union


class LogNormalizer:
    """
    Normaliza a saída do parser para um formato canônico usado em todo o SIEM.

    Campos base:
      - timestamp: str ISO8601 ou None
      - host: str | None
      - source: str | None
      - severity: str | None  (debug, info, warning, error, critical)
      - message: str
      - raw: str
      - ip: str | None
      - user: Any
      - risk_score: int
      - risk_reason: str | None
      - tags: List[str]
    """

    def normalize(self, data: Any) -> Dict[str, Any]:
        # 1) Fallback se o parser retornar None ou algo não-dict
        if not isinstance(data, dict):
            text = "" if data is None else str(data)
            return {
                "timestamp": None,
                "host": None,
                "source": None,
                "severity": None,
                "message": text,
                "raw": text,
                "ip": None,
                "user": None,
                "risk_score": 0,
                "risk_reason": None,
                "tags": [],
            }

        normalized: Dict[str, Any] = {
            "timestamp": None,
            "host": data.get("host"),
            "source": data.get("source"),
            "severity": data.get("severity"),
            "message": (data.get("message", "") or ""),
            "raw": (data.get("raw", "") or ""),
            "ip": data.get("ip"),
            "user": data.get("user"),
            "risk_score": 0,
            "risk_reason": None,
            "tags": [],
        }

        # 2) Timestamp -> string ISO 8601 (com 'T')
        ts_value = data.get("timestamp")
        if isinstance(ts_value, datetime):
            normalized["timestamp"] = ts_value.isoformat()
        elif isinstance(ts_value, str) and ts_value:
            ts_str = ts_value
            dt_obj = None
            try:
                dt_obj = datetime.fromisoformat(ts_str.replace(" ", "T").replace("Z", "+00:00"))
            except Exception:
                dt_obj = None
            if dt_obj is not None:
                normalized["timestamp"] = dt_obj.isoformat()
            else:
                normalized["timestamp"] = ts_str

        # 3) Risk score unificado
        base_risk = data.get("risk_score")
        if isinstance(base_risk, (int, float)):
            normalized["risk_score"] = int(base_risk)
        else:
            normalized["risk_score"] = 0

        risk_reason = data.get("risk_reason")
        if isinstance(risk_reason, str) and risk_reason.strip():
            normalized["risk_reason"] = risk_reason.strip()

        # 4) Tags
        tags: List[str] = []
        raw_tags = data.get("tags")
        if isinstance(raw_tags, list):
            tags.extend(str(t) for t in raw_tags)
        elif isinstance(raw_tags, str):
            tags.append(raw_tags)

        # Tag de tipo com base na source, se não existir
        src = (normalized.get("source") or "").lower()
        if "web" in src and "web" not in tags:
            tags.append("web")
        if "firewall" in src and "firewall" not in tags:
            tags.append("firewall")
        if "syslog" in src and "syslog" not in tags:
            tags.append("syslog")
        if "app" in src and "app" not in tags:
            tags.append("app")

        normalized["tags"] = sorted(set(tags))

        # 5) Copia campos extras do parser
        for key, value in data.items():
            if key not in normalized:
                normalized[key] = value

        return normalized
