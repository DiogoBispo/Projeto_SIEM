"""Testes do contrato plano do parser (antes do ECS)."""
from datetime import datetime, timedelta, timezone

import pytest

from core.parser import LogParser
from tests.conftest import fixture_line

UTC = timezone.utc
BRT = timezone(timedelta(hours=-3))


@pytest.fixture
def parser():
    return LogParser()


# ----------------------------------------------------------------- Apache
def test_apache_campos_http(parser):
    ev = parser.parse("apache", fixture_line("apache.log"))
    assert ev["dataset"] == "apache.access"
    assert ev["ip"] == "192.0.2.10"
    assert ev["http_method"] == "GET"
    assert ev["http_path"] == "/admin"
    assert ev["http_status"] == 403
    assert ev["http_status_class"] == "4xx"
    assert ev["http_bytes"] == 214
    assert ev["http_user_agent"] == "Mozilla/5.0"
    assert ev["http_referer"] is None  # "-" vira nulo
    assert ev["severity"] == "warning"
    assert ev["outcome"] == "failure"
    assert ev["is_suspicious"] is True
    assert ev["timestamp"].utcoffset() == timedelta(hours=-3)


def test_apache_host_nao_e_fixo(parser):
    # Bug 4
    assert parser.parse("apache", fixture_line("apache.log"))["host"] is None


def test_apache_fora_do_formato_e_invalido(parser):
    ev = parser.parse("apache", '192.0.2.11 - - [10/Dec/2024:10:20:31 -0300] "GET / HTTP/1.1" 500 12')
    assert ev["parse_error"]
    assert ev["dataset"] == "apache.access"


# --------------------------------------------------------------- Firewall
def test_firewall_campos_com_nota(parser):
    ev = parser.parse("firewall", fixture_line("firewall.log", 0))
    assert ev["dataset"] == "firewall.log"
    assert ev["observer"] == "FW-Prod"
    assert ev["action"] == "alert"
    assert ev["transport"] == "tcp"
    assert ev["ip"] == "198.51.100.5"
    assert ev["source_port"] == 54321
    assert ev["dst_port"] == 22
    assert ev["rule_id"] == "R101"
    assert ev["reason"] == "Port scan detected"
    assert ev["net_bytes"] == 450
    assert ev["net_packets"] == 5
    assert ev["severity"] == "critical"
    assert "scan" in ev["tags"]


def test_firewall_rule_id_sem_nota(parser):
    # A9
    ev = parser.parse("firewall", fixture_line("firewall.log", 1))
    assert ev["rule_id"] == "R102"
    assert ev["reason"] is None
    assert ev["event_type"] == ["denied"]


def test_firewall_timestamp_usa_tz_padrao_utc(parser):
    # Bug 1
    ev = parser.parse("firewall", fixture_line("firewall.log", 0))
    assert ev["timestamp"] == datetime(2025, 12, 10, 16, 0, 1, tzinfo=UTC)


def test_firewall_timestamp_usa_tz_configurada():
    ev = LogParser(tz=BRT).parse("firewall", fixture_line("firewall.log", 0))
    assert ev["timestamp"].astimezone(UTC) == datetime(2025, 12, 10, 19, 0, 1, tzinfo=UTC)


# ----------------------------------------------------------------- Syslog
def test_syslog_sshd_failed_password(parser):
    ev = parser.parse("syslog", fixture_line("syslog_sshd.log", 0))
    assert ev["dataset"] == "system.auth"
    assert ev["host"] == "server1"
    assert ev["user"] == "admin"
    assert ev["ip"] == "203.0.113.10"
    assert ev["source_port"] == 53122
    assert ev["severity"] == "warning"
    assert ev["outcome"] == "failure"
    assert ev["category"] == ["authentication"]
    assert {"ssh", "auth-failure", "invalid-user"} <= set(ev["tags"])
    assert (ev["timestamp"].month, ev["timestamp"].day) == (12, 10)


def test_syslog_separa_processo_e_pid(parser):
    # Bug 3
    ev = parser.parse("syslog", fixture_line("syslog_sshd.log", 0))
    assert ev["process_name"] == "sshd"
    assert ev["pid"] == 1024


def test_syslog_sshd_accepted_extrai_user_ip(parser):
    # A10
    ev = parser.parse("syslog", fixture_line("syslog_sshd.log", 1))
    assert ev["user"] == "alice"
    assert ev["ip"] == "203.0.113.10"
    assert ev["outcome"] == "success"
    assert "auth-success" in ev["tags"]


def test_syslog_sudo(parser):
    # A11
    ev = parser.parse("syslog", fixture_line("syslog_sudo.log"))
    assert ev["command_line"] == "/bin/cat /etc/shadow"
    assert ev["user"] == "alice"
    assert ev["effective_user"] == "root"
    assert "sudo" in ev["tags"]


def test_syslog_sudo_pam_nao_confunde_usuario(parser):
    line = "Dec 10 10:31:00 server1 sudo: pam_unix(sudo:session): session opened for user root"
    assert parser.parse("syslog", line)["user"] is None


def test_syslog_processo_sem_pid_e_dataset_syslog(parser):
    ev = parser.parse("syslog", "Dec 10 10:00:00 server1 kernel: [12.3] Out of memory: oom-killer")
    assert ev["process_name"] == "kernel"
    assert ev["pid"] is None
    assert ev["dataset"] == "system.syslog"
    assert ev["severity"] == "critical"


def test_syslog_timestamp_tem_fuso(parser):
    # Bug 1
    ev = parser.parse("syslog", fixture_line("syslog_sshd.log", 0))
    assert ev["timestamp"].tzinfo is not None


# Bug 2 — ano do syslog
LINE_DEC31 = "Dec 31 23:59:00 server1 sshd[1]: test"


def test_syslog_ano_explicito():
    ev = LogParser(year=2025).parse("syslog", LINE_DEC31)
    assert ev["timestamp"] == datetime(2025, 12, 31, 23, 59, tzinfo=UTC)


def test_syslog_evento_de_dezembro_processado_em_janeiro_usa_ano_anterior():
    p = LogParser(now=datetime(2026, 1, 5, 9, 0, tzinfo=UTC))
    assert p.parse("syslog", LINE_DEC31)["timestamp"].year == 2025


def test_syslog_data_passada_usa_ano_corrente():
    p = LogParser(now=datetime(2026, 12, 18, 9, 0, tzinfo=UTC))
    assert p.parse("syslog", fixture_line("syslog_sshd.log", 0))["timestamp"].year == 2026


def test_syslog_tolera_ate_um_dia_no_futuro():
    # Relógio da origem algumas horas adiantado não deve jogar o evento um ano para trás.
    p = LogParser(now=datetime(2026, 12, 10, 9, 0, tzinfo=UTC))
    assert p.parse("syslog", "Dec 10 20:00:00 server1 sshd[1]: x")["timestamp"].year == 2026
    assert p.parse("syslog", "Dec 12 20:00:00 server1 sshd[1]: x")["timestamp"].year == 2025


def test_syslog_29_fevereiro_vai_para_ano_bissexto():
    p = LogParser(now=datetime(2027, 3, 1, tzinfo=UTC))
    assert p.parse("syslog", "Feb 29 10:00:00 server1 sshd[1]: x")["timestamp"].year == 2024


def test_syslog_ano_explicito_com_data_impossivel_e_invalido():
    ev = LogParser(year=2025).parse("syslog", "Feb 29 10:00:00 server1 sshd[1]: x")
    assert ev["parse_error"]


# ------------------------------------------------------------------- JSON
def test_json_app_campos(parser):
    ev = parser.parse("json_app", fixture_line("json_app.log"))
    assert ev["dataset"] == "app.json"
    assert ev["service"] == "orders-api"
    assert ev["severity"] == "error"
    assert ev["message"] == "connection pool exhausted"
    assert ev["ip"] == "192.0.2.20"
    assert ev["user"] == "svc_orders"
    assert ev["duration_ms"] == 1500
    assert ev["is_high_latency"] is True
    assert ev["timestamp"].utcoffset() == timedelta(0)
    assert "db" in ev["tags"]


def test_json_usa_msg_quando_nao_ha_message(parser):
    line = '{"timestamp": "2025-01-01T10:00:00", "level": "info", "service": "auth-api", "msg": "service started"}'
    ev = parser.parse("json_app", line)
    assert ev["message"] == "service started"
    assert ev["severity"] == "info"
    assert ev["timestamp"].tzinfo is not None  # sem offset na origem -> tz padrão


def test_json_quebrado_e_invalido(parser):
    # A12: antes caía silenciosamente como app-text 'info'
    ev = parser.parse("json_app", fixture_line("broken_json.log"))
    assert ev["parse_error"].startswith("JSON inválido")
    assert ev["severity"] is None
    assert ev["tags"] == ["_parse_failure"]


# -------------------------------------------------------------- Fallbacks
def test_unknown_preserva_raw(parser):
    line = fixture_line("unknown.log")
    ev = parser.parse("unknown", line)
    assert ev["raw"] == line
    assert ev["timestamp"] is None
    assert ev["dataset"] == "unknown"
