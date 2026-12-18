import pytest

from core.identifier import LogIdentifier
from tests.conftest import fixture_line


@pytest.mark.parametrize(
    "fixture, index, expected",
    [
        ("apache.log", 0, "apache"),
        ("firewall.log", 0, "firewall"),
        ("firewall.log", 1, "firewall"),
        ("syslog_sshd.log", 0, "syslog"),
        ("syslog_sshd.log", 1, "syslog"),
        ("syslog_sudo.log", 0, "syslog"),
        ("json_app.log", 0, "json_app"),
        ("unknown.log", 0, "unknown"),
    ],
)
def test_identifica_tipo_por_formato(fixture, index, expected):
    assert LogIdentifier().identify(fixture_line(fixture, index)) == expected


@pytest.mark.parametrize("line", ["", "   ", "\t"])
def test_linha_vazia_e_unknown(line):
    assert LogIdentifier().identify(line) == "unknown"


def test_json_quebrado_e_classificado_como_json_app_pelo_identifier():
    # O identifier só olha as chaves { }; a validação acontece no parser.
    assert LogIdentifier().identify(fixture_line("broken_json.log")) == "json_app"


def test_texto_livre_comecando_com_letra_vira_app_text():
    line = "User JohnDoe performed login at 2025-01-01 10:20:00"
    assert LogIdentifier().identify(line) == "app_text"


def test_tipos_retornados_sao_os_documentados():
    # Bug 8: README e código usam os mesmos nomes (LOG_TYPES).
    from core.identifier import LOG_TYPES
    assert LOG_TYPES == ("json_app", "syslog", "apache", "firewall", "app_text", "unknown")
