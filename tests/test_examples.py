"""Os exemplos de data/ produzem exatamente a saída de data/expected/.

Se a mudança na saída for intencional: python3 tests/update_expected.py
"""
import json

import pytest

from tests.update_expected import DATA, EXPECTED, run_detect, run_example

EXAMPLES = sorted(DATA.glob("*.log"))


def test_existem_exemplos_para_cada_formato():
    names = {p.name for p in EXAMPLES}
    assert {"apache_example.log", "syslog_example.log", "firewall_example.log",
            "json_example2.log", "ssh_bruteforce_example.log"} <= names


@pytest.mark.parametrize("log_file", EXAMPLES, ids=lambda p: p.name)
def test_saida_igual_a_esperada(log_file):
    expected_file = EXPECTED / f"{log_file.stem}.jsonl"
    assert expected_file.exists(), f"rode tests/update_expected.py para criar {expected_file.name}"
    result = run_example(log_file)
    actual = [json.loads(line) for line in result.stdout.splitlines()]
    expected = [json.loads(line) for line in expected_file.read_text(encoding="utf-8").splitlines()]
    assert actual == expected


@pytest.mark.parametrize("log_file", EXAMPLES, ids=lambda p: p.name)
def test_exemplos_sem_linhas_invalidas(log_file):
    result = run_example(log_file)
    assert "inválidas: 0" in result.stderr


@pytest.mark.parametrize("log_file", EXAMPLES, ids=lambda p: p.name)
def test_alertas_iguais_aos_esperados(log_file):
    expected_file = EXPECTED / f"{log_file.stem}.alerts.jsonl"
    actual = [json.loads(line) for line in run_detect(log_file).stdout.splitlines()]
    if not expected_file.exists():
        assert actual == [], f"alertas inesperados; rode tests/update_expected.py se for intencional"
        return
    expected = [json.loads(line) for line in expected_file.read_text(encoding="utf-8").splitlines()]
    assert actual == expected


def test_exemplo_ssh_gera_bruteforce_elevado_e_spraying():
    alerts = [json.loads(l) for l in run_detect(DATA / "ssh_bruteforce_example.log").stdout.splitlines()]
    assert [(a["rule"]["id"], a["siem"]["alert"]["severity"]) for a in alerts] == [
        ("ssh_bruteforce", "high"),
        ("ssh_password_spraying", "medium"),
    ]
