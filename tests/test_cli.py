"""Testes de CLI (inclui os cenários convertidos de test/cli/test_cli.md, T001-T012)."""
import json
import os
import shutil

import pytest

from tests.conftest import FIXTURES, fixture_lines, run_cli


def jsonl(result):
    return [json.loads(line) for line in result.stdout.splitlines()]


def fx(name):
    return str(FIXTURES / name)


# T001
def test_ajuda():
    r = run_cli("-h")
    assert r.returncode == 0
    assert "usage:" in r.stdout
    assert "SIEM CLI - Log Processor" in r.stdout
    for opt in ("--file", "--tz", "--year", "--host", "--strict"):
        assert opt in r.stdout


# T003
def test_sem_file_e_erro_de_uso():
    r = run_cli()
    assert r.returncode == 2
    assert "required: --file" in r.stderr


# T004 + 2.5 — erros de entrada: mensagem clara, código 1, sem traceback
def test_arquivo_inexistente():
    r = run_cli("--file", "nao_existe.log")
    assert r.returncode == 1
    assert "Traceback" not in r.stderr
    assert "[ERRO] arquivo não encontrado: nao_existe.log" in r.stderr
    assert r.stdout == ""


def test_diretorio():
    r = run_cli("--file", "tests")
    assert r.returncode == 1
    assert "Traceback" not in r.stderr
    assert "diretório" in r.stderr


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="requer POSIX sem root")
def test_sem_permissao(tmp_path):
    f = tmp_path / "secreto.log"
    shutil.copy(FIXTURES / "apache.log", f)
    f.chmod(0)
    try:
        r = run_cli("--file", str(f))
    finally:
        f.chmod(0o600)
    assert r.returncode == 1
    assert "Traceback" not in r.stderr
    assert "sem permissão" in r.stderr


def test_arquivo_vazio():
    r = run_cli("--file", fx("empty.log"))
    assert r.returncode == 1
    assert "arquivo vazio" in r.stderr


def test_arquivo_so_com_linhas_em_branco(tmp_path):
    f = tmp_path / "brancos.log"
    f.write_text("\n   \n\t\n")
    r = run_cli("--file", str(f))
    assert r.returncode == 1
    assert "arquivo vazio" in r.stderr


# 2.5 — resumo e --strict
def test_resumo_no_stderr():
    r = run_cli("--file", fx("mixed.log"), "--format", "jsonl")
    assert r.returncode == 0
    assert "[resumo] processadas: 6 | desconhecidas: 2 | inválidas: 0" in r.stderr
    assert "[resumo]" not in r.stdout


def test_resumo_conta_invalidas():
    r = run_cli("--file", fx("broken_json.log"), "--format", "jsonl")
    assert r.returncode == 0
    assert "inválidas: 1" in r.stderr
    assert jsonl(r)[0]["error"]["message"].startswith("JSON inválido")


def test_strict_falha_em_linha_invalida():
    r = run_cli("--file", fx("broken_json.log"), "--strict")
    assert r.returncode == 3
    assert "linha 1 inválida" in r.stderr
    assert "Traceback" not in r.stderr


def test_strict_passa_sem_linhas_invalidas():
    # Linhas desconhecidas não são inválidas.
    r = run_cli("--file", fx("mixed.log"), "--strict")
    assert r.returncode == 0


def test_numero_da_linha_considera_linhas_em_branco(tmp_path):
    f = tmp_path / "com_brancos.log"
    f.write_text("\n" + fixture_lines("apache.log")[0] + "\n")
    ev = jsonl(run_cli("--file", str(f), "--format", "jsonl"))[0]
    assert ev["siem"]["line"] == 2
    assert ev["log"]["file"]["path"] == str(f)


# T002 / T006 / T007 — uma linha JSONL por linha de entrada
@pytest.mark.parametrize(
    "fixture",
    ["apache.log", "firewall.log", "syslog_sshd.log", "syslog_sudo.log",
     "json_app.log", "unknown.log", "mixed.log"],
)
def test_jsonl_um_evento_por_linha(fixture):
    r = run_cli("--file", fx(fixture), "--format", "jsonl")
    assert r.returncode == 0, r.stderr
    events = jsonl(r)
    assert [e["event"]["original"] for e in events] == fixture_lines(fixture)


def test_formato_json_e_um_array_valido():
    r = run_cli("--file", fx("mixed.log"), "--format", "json")
    assert r.returncode == 0
    events = json.loads(r.stdout)
    assert isinstance(events, list) and len(events) == 6


def test_formato_text_uma_linha_por_evento():
    r = run_cli("--file", fx("mixed.log"))
    assert r.returncode == 0
    lines = r.stdout.splitlines()
    assert len(lines) == 6
    assert "[warning] apache.access" in lines[0]


# T008
def test_apache_ip_preenchido():
    assert jsonl(run_cli("--file", fx("apache.log"), "--format", "jsonl"))[0]["source"]["ip"] == "192.0.2.10"


# T009
def test_json_timestamp_iso():
    ev = jsonl(run_cli("--file", fx("json_app.log"), "--format", "jsonl"))[0]
    assert ev["@timestamp"] == "2025-12-10T16:03:01+00:00"


# T010
def test_unknown_fallback():
    ev = jsonl(run_cli("--file", fx("unknown.log"), "--format", "jsonl"))[0]
    assert ev["@timestamp"] is None
    assert ev["event"]["original"] == fixture_lines("unknown.log")[0]


# T011
def test_mixed_identifica_cada_formato():
    r = run_cli("--file", fx("mixed.log"), "--format", "jsonl")
    assert [e["event"]["dataset"] for e in jsonl(r)] == [
        "apache.access", "firewall.log", "system.auth", "app.json", "app.text", "unknown",
    ]


# T012
def test_encoding_quebrado_nao_derruba():
    r = run_cli("--file", fx("broken_encoding.log"), "--format", "jsonl")
    assert r.returncode == 0
    assert "Traceback" not in r.stderr
    assert len(jsonl(r)) == 1


# Opções de contexto: --tz, --year, --host
def test_opcao_tz():
    ev = jsonl(run_cli("--file", fx("firewall.log"), "--format", "jsonl", "--tz", "America/Sao_Paulo"))[0]
    assert ev["@timestamp"] == "2025-12-10T19:00:01+00:00"


def test_opcao_tz_invalida():
    r = run_cli("--file", fx("firewall.log"), "--tz", "Marte/Olympus")
    assert r.returncode == 2
    assert "fuso horário desconhecido" in r.stderr


def test_opcao_year():
    ev = jsonl(run_cli("--file", fx("syslog_sshd.log"), "--format", "jsonl", "--year", "2025"))[0]
    assert ev["@timestamp"] == "2025-12-10T10:30:22+00:00"


def test_opcao_host():
    ev = jsonl(run_cli("--file", fx("apache.log"), "--format", "jsonl", "--host", "web01"))[0]
    assert ev["host"]["name"] == "web01"


# Filtros
def test_filtro_ip():
    r = run_cli("--file", fx("mixed.log"), "--format", "jsonl", "--ip", "203.0.113.10")
    assert [e["source"]["ip"] for e in jsonl(r)] == ["203.0.113.10"]


def test_filtro_path_contains():
    r = run_cli("--file", fx("mixed.log"), "--format", "jsonl", "--path-contains", "/admin")
    assert [e["url"]["path"] for e in jsonl(r)] == ["/admin"]


@pytest.mark.parametrize("value", ["critical", "CRITICAL", "Critical"])
def test_filtro_severity_sem_diferenciar_maiusculas(value):
    # Bug 7
    r = run_cli("--file", fx("mixed.log"), "--format", "jsonl", "--severity", value)
    assert [e["log"]["level"] for e in jsonl(r)] == ["critical"]


def test_filtro_severity_invalida():
    r = run_cli("--file", fx("mixed.log"), "--severity", "urgente")
    assert r.returncode == 2


# Etapa 4 — detecção
def test_detect_sem_arquivo_manda_so_alertas_para_stdout():
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--year", "2025", "--detect")
    assert r.returncode == 0
    alerts = jsonl(r)
    assert [a["event"]["kind"] for a in alerts] == ["alert", "alert"]
    assert "alertas: 2" in r.stderr


def test_detect_com_arquivo_mantem_eventos_no_stdout(tmp_path):
    out = tmp_path / "alertas.jsonl"
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--year", "2025",
                "--format", "jsonl", "--detect", str(out))
    assert r.returncode == 0
    assert len(jsonl(r)) == 18  # eventos
    alerts = [json.loads(l) for l in out.read_text().splitlines()]
    assert {a["rule"]["id"] for a in alerts} == {"ssh_bruteforce", "ssh_password_spraying"}


def test_detect_ignora_filtros_de_saida(tmp_path):
    # O filtro --ip limita os eventos impressos, mas as regras veem todos.
    out = tmp_path / "alertas.jsonl"
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--year", "2025", "--format", "jsonl",
                "--ip", "192.0.2.30", "--detect", str(out))
    assert len(jsonl(r)) == 3
    assert len(out.read_text().splitlines()) == 2


def test_detect_parametros_pela_cli():
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--year", "2025", "--detect",
                "--bf-threshold", "10")
    assert [a["rule"]["id"] for a in jsonl(r)] == ["ssh_password_spraying"]


def test_detect_parametro_invalido():
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--detect", "--bf-threshold", "1")
    assert r.returncode == 2
    assert "Traceback" not in r.stderr


def test_detect_destino_invalido():
    r = run_cli("--file", "data/ssh_bruteforce_example.log", "--detect", "tests")
    assert r.returncode == 1
    assert "não foi possível gravar os alertas" in r.stderr


def test_sem_detect_nao_ha_contagem_de_alertas():
    r = run_cli("--file", "data/ssh_bruteforce_example.log")
    assert "alertas" not in r.stderr
