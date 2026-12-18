"""Fluxo linha -> evento normalizado: identifier -> parser -> normalizer."""
from datetime import datetime, timezone, tzinfo
from typing import Any, Dict, Optional

from core.identifier import LogIdentifier
from core.normalizer import LogNormalizer, get_field
from core.parser import LogParser

STATUS_OK = "ok"
STATUS_UNKNOWN = "unknown"
STATUS_INVALID = "invalid"

# Datasets sem parser estruturado: a linha foi lida, mas não reconhecida.
UNSTRUCTURED_DATASETS = {"unknown", "app.text"}


def event_status(event: Dict[str, Any]) -> str:
    """ok | unknown (sem formato reconhecido) | invalid (formato reconhecido, parsing falhou)."""
    if get_field(event, "error.message"):
        return STATUS_INVALID
    if get_field(event, "event.dataset") in UNSTRUCTURED_DATASETS:
        return STATUS_UNKNOWN
    return STATUS_OK


class Pipeline:
    def __init__(self, tz: tzinfo = timezone.utc, year: Optional[int] = None,
                 default_host: Optional[str] = None, now: Optional[datetime] = None):
        self.identifier = LogIdentifier()
        self.parser = LogParser(tz=tz, year=year, now=now)
        self.normalizer = LogNormalizer(tz=tz, default_host=default_host)

    def process_line(self, line: str, line_number: Optional[int] = None,
                     path: Optional[str] = None) -> Dict[str, Any]:
        log_type = self.identifier.identify(line)
        event = self.normalizer.normalize(self.parser.parse(log_type, line))
        # Rastreabilidade para triagem: de que arquivo/linha o evento veio.
        if path is not None:
            event["log"]["file"] = {"path": path}
        if line_number is not None:
            event["siem"]["line"] = line_number
        return event
