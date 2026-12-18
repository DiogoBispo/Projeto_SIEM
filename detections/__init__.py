"""Regras de detecção sobre eventos normalizados (ECS). O cli.py só chama `run_detections`."""
from typing import Any, Dict, Iterable, List, Optional

from detections.ssh_bruteforce import SSHBruteforceConfig, detect as detect_ssh_bruteforce


def run_detections(events: Iterable[Dict[str, Any]],
                   ssh: Optional[SSHBruteforceConfig] = None) -> List[Dict[str, Any]]:
    return detect_ssh_bruteforce(events, ssh)


__all__ = ["run_detections", "SSHBruteforceConfig"]
