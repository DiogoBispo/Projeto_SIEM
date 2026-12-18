"""Testes do esquema de saída (ECS aninhado)."""
from datetime import datetime, timedelta, timezone

import pytest

from core.normalizer import CORE_FIELDS, LogNormalizer, get_field
from core.pipeline import STATUS_INVALID, STATUS_OK, STATUS_UNKNOWN, event_status
from tests.conftest import fixture_line, run_pipeline

_MISSING = object()

ALL_FIXTURE_LINES = [
    ("apache.log", 0),
    ("firewall.log", 0),
    ("firewall.log", 1),
    ("syslog_sshd.log", 0),
    ("syslog_sshd.log", 1),
    ("syslog_sudo.log", 0),
    ("json_app.log", 0),
    ("broken_json.log", 0),
    ("unknown.log", 0),
]


@pytest.mark.parametrize("fixture, index", ALL_FIXTURE_LINES)
def test_campos_core_presentes_em_todo_evento(fixture, index):
    ev = run_pipeline(fixture_line(fixture, index))
    for path in CORE_FIELDS:
        assert get_field(ev, path, _MISSING) is not _MISSING, path
    assert isinstance(ev["tags"], list)
    assert ev["tags"] == sorted(set(ev["tags"]))
    assert ev["event"]["kind"] == "event"


@pytest.mark.parametrize("fixture, index", ALL_FIXTURE_LINES)
def test_timestamp_iso_em_utc_ou_none(fixture, index):
    ts = run_pipeline(fixture_line(fixture, index))["@timestamp"]
    if ts is not None:
        assert datetime.fromisoformat(ts).utcoffset() == timedelta(0)


@pytest.mark.parametrize("fixture, index", ALL_FIXTURE_LINES)
def test_risk_score_entre_0_e_100(fixture, index):
    assert 0 <= run_pipeline(fixture_line(fixture, index))["event"]["risk_score"] <= 100


@pytest.mark.parametrize("raw, expected", [(250, 100), (100, 100), (-5, 0), (42.9, 42), (None, 0), ("x", 0), (True, 0)])
def test_risk_score_com_teto(raw, expected):
    # Bug 5
    assert LogNormalizer().normalize({"risk_score": raw})["event"]["risk_score"] == expected


def test_firewall_alert_port_scan_e_limitado_a_100():
    # Soma das regras = 120 (ALERT 60 + ssh 20 + port scan 40)
    assert run_pipeline(fixture_line("firewall.log", 0))["event"]["risk_score"] == 100


@pytest.mark.parametrize("fixture, index", [("firewall.log", 0), ("syslog_sshd.log", 0)])
def test_timestamp_sempre_com_fuso(fixture, index):
    # Bug 1
    ts = run_pipeline(fixture_line(fixture, index))["@timestamp"]
    assert datetime.fromisoformat(ts).tzinfo is not None


def test_tz_aplicada_e_convertida_para_utc():
    ev = run_pipeline(fixture_line("firewall.log", 0), tz=timezone(timedelta(hours=-3)))
    assert ev["@timestamp"] == "2025-12-10T19:00:01+00:00"


def test_apache_offset_da_origem_e_convertido_para_utc():
    assert run_pipeline(fixture_line("apache.log"))["@timestamp"] == "2024-12-10T13:20:32+00:00"


# ------------------------------------------------------------ mapeamento ECS
def test_ecs_sshd():
    ev = run_pipeline(fixture_line("syslog_sshd.log", 0), year=2025)
    assert ev["@timestamp"] == "2025-12-10T10:30:22+00:00"
    assert ev["event"]["dataset"] == "system.auth"
    assert ev["event"]["category"] == ["authentication"]
    assert ev["event"]["outcome"] == "failure"
    assert ev["host"] == {"name": "server1"}
    assert ev["process"] == {"name": "sshd", "pid": 1024}
    assert ev["source"] == {"ip": "203.0.113.10", "port": 53122}
    assert ev["user"] == {"name": "admin"}
    assert ev["log"]["level"] == "warning"


def test_ecs_sudo():
    ev = run_pipeline(fixture_line("syslog_sudo.log"))
    assert ev["user"] == {"name": "alice", "effective": {"name": "root"}}
    assert ev["process"] == {"name": "sudo", "command_line": "/bin/cat /etc/shadow"}


def test_ecs_apache():
    ev = run_pipeline(fixture_line("apache.log"))
    assert ev["event"]["dataset"] == "apache.access"
    assert ev["http"]["request"] == {"method": "GET"}
    assert ev["http"]["response"] == {"status_code": 403, "body": {"bytes": 214}}
    assert ev["url"] == {"path": "/admin"}
    assert ev["user_agent"] == {"original": "Mozilla/5.0"}
    assert ev["host"] == {"name": None}
    assert ev["siem"]["is_suspicious"] is True
    assert "is_bot" not in ev["siem"]  # flags False são omitidas


def test_host_padrao_preenche_host_ausente():
    # Bug 4: --host
    ev = run_pipeline(fixture_line("apache.log"), default_host="web01")
    assert ev["host"]["name"] == "web01"


def test_host_padrao_nao_sobrescreve_host_da_origem():
    ev = run_pipeline(fixture_line("syslog_sshd.log", 0), default_host="web01")
    assert ev["host"]["name"] == "server1"


def test_ecs_firewall():
    ev = run_pipeline(fixture_line("firewall.log", 1))
    assert ev["observer"] == {"name": "FW-Prod"}
    assert ev["destination"] == {"ip": "10.0.0.10", "port": 80}
    assert ev["network"]["transport"] == "tcp"
    assert ev["rule"] == {"id": "R102"}
    assert ev["event"]["action"] == "deny"
    assert ev["event"]["type"] == ["denied"]


def test_ecs_json_app():
    ev = run_pipeline(fixture_line("json_app.log"))
    assert ev["event"]["dataset"] == "app.json"
    assert ev["service"] == {"name": "orders-api"}
    assert ev["event"]["duration"] == 1_500_000_000  # ns
    assert ev["siem"]["is_high_latency"] is True


def test_json_invalido_tem_error_message():
    ev = run_pipeline(fixture_line("broken_json.log"))
    assert ev["error"]["message"].startswith("JSON inválido")
    assert ev["event"]["original"] == fixture_line("broken_json.log")


@pytest.mark.parametrize(
    "fixture, expected",
    [("apache.log", STATUS_OK), ("unknown.log", STATUS_UNKNOWN), ("broken_json.log", STATUS_INVALID)],
)
def test_event_status(fixture, expected):
    assert event_status(run_pipeline(fixture_line(fixture))) == expected


# --------------------------------------------------------------- unidade
def test_normalizer_aceita_entrada_nao_dict():
    ev = LogNormalizer().normalize(None)
    assert ev["message"] == "" and ev["event"]["risk_score"] == 0 and ev["tags"] == []
    assert ev["event"]["dataset"] == "unknown"


def test_normalizer_converte_timestamp_string_com_z():
    ev = LogNormalizer().normalize({"timestamp": "2025-12-10 16:03:01Z"})
    assert ev["@timestamp"] == "2025-12-10T16:03:01+00:00"


def test_normalizer_timestamp_sem_fuso_recebe_tz():
    ev = LogNormalizer(tz=timezone(timedelta(hours=-3))).normalize({"timestamp": "2025-12-10 16:00:00"})
    assert ev["@timestamp"] == "2025-12-10T19:00:00+00:00"


def test_get_field():
    ev = {"@timestamp": "t", "source": {"ip": "192.0.2.1"}}
    assert get_field(ev, "source.ip") == "192.0.2.1"
    assert get_field(ev, "@timestamp") == "t"
    assert get_field(ev, "source.port") is None
    assert get_field(ev, "x.y", "d") == "d"
