"""Os exemplos de data/ produzem exatamente a saída de data/expected/.

Se a mudança na saída for intencional: python3 tests/update_expected.py
"""
import json

import pytest

from tests.update_expected import DATA, EXPECTED, run_example

EXAMPLES = sorted(DATA.glob("*.log"))


def test_existem_exemplos_para_cada_formato():
    names = {p.name for p in EXAMPLES}
    assert {"apache_example.log", "syslog_example.log",
            "firewall_example.log", "json_example2.log"} <= names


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
