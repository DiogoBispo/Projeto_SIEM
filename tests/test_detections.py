"""Testes do motor de janela temporal e da regra de força bruta / spraying SSH."""
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core.pipeline import Pipeline
from detections import SSHBruteforceConfig, run_detections
from detections.engine import WindowRule
from detections.ssh_bruteforce import ESCALATION, RULES

ROOT = Path(__file__).resolve().parent.parent
BASE = datetime(2025, 12, 10, 3, 0, 0)
PIPELINE = Pipeline(year=2025)


def failure(seconds, ip="203.0.113.15", user="root", invalid=False):
    t = BASE + timedelta(seconds=seconds)
    who = f"invalid user {user}" if invalid else user
    return f"{t:%b %d %H:%M:%S} srv01 sshd[100]: Failed password for {who} from {ip} port 40000 ssh2"


def success(seconds, ip="203.0.113.15", user="root"):
    t = BASE + timedelta(seconds=seconds)
    return f"{t:%b %d %H:%M:%S} srv01 sshd[101]: Accepted password for {user} from {ip} port 40001 ssh2"


def events(lines):
    return [PIPELINE.process_line(line, n, "teste.log") for n, line in enumerate(lines, start=1)]


def detect(lines, **config):
    return run_detections(events(lines), SSHBruteforceConfig(**config))


def by_rule(alerts, rule_id):
    return [a for a in alerts if a["rule"]["id"] == rule_id]


# ------------------------------------------------------------ força bruta
def test_dispara_com_n_falhas_dentro_da_janela():
    lines = [failure(i * 20) for i in range(5)]  # 5 falhas em 80s
    alerts = by_rule(detect(lines), "ssh_bruteforce")
    assert len(alerts) == 1
    a = alerts[0]
    s = a["siem"]["alert"]
    assert a["event"]["kind"] == "alert"
    assert a["source"]["ip"] == "203.0.113.15"
    assert s["count"] == 5
    assert s["window_minutes"] == 5
    assert s["threshold"] == {"type": "event_count", "gte": 5}
    assert s["source_ips"] == ["203.0.113.15"]
    assert s["users"] == ["root"]
    assert s["hosts"] == ["srv01"]
    assert s["first_seen"] == "2025-12-10T03:00:00+00:00"
    assert s["last_seen"] == "2025-12-10T03:01:20+00:00"
    assert s["source_event_ids"] == [f"teste.log:{n}" for n in range(1, 6)]
    assert s["severity"] == "medium"
    assert s["success_after_failures"] is False
    assert a["threat"]["technique"]["subtechnique"]["id"] == "T1110.001"


def test_abaixo_do_limite_nao_dispara():
    assert detect([failure(i * 20) for i in range(4)]) == []


def test_falhas_espalhadas_fora_da_janela_nao_disparam():
    # 6 falhas a cada 2 min: nunca há 5 em 5 minutos (no máximo 3).
    lines = [failure(i * 120, user=f"u{i % 2}") for i in range(6)]
    assert by_rule(detect(lines), "ssh_bruteforce") == []


def test_limite_exato_na_borda_da_janela_dispara():
    # 5 falhas, a primeira e a última separadas por exatamente 5 minutos.
    lines = [failure(i * 75) for i in range(5)]
    assert len(by_rule(detect(lines), "ssh_bruteforce")) == 1


def test_sucesso_logo_apos_falhas_eleva_severidade():
    lines = [failure(i * 10) for i in range(5)] + [success(70)]
    a = by_rule(detect(lines), "ssh_bruteforce")[0]
    s = a["siem"]["alert"]
    assert s["severity"] == "high"
    assert s["success_after_failures"] is True
    assert s["escalation"]["rule_id"] == ESCALATION["rule_id"]
    assert [x["id"] for x in s["successful_logins"]] == ["teste.log:6"]
    assert s["successful_logins"][0]["user"] == "root"
    assert "login bem-sucedido como root" in a["message"]
    assert s["count"] == 5  # o sucesso não conta como falha


def test_sucesso_de_outro_ip_nao_eleva():
    lines = [failure(i * 10) for i in range(5)] + [success(70, ip="192.0.2.99")]
    s = by_rule(detect(lines), "ssh_bruteforce")[0]["siem"]["alert"]
    assert s["severity"] == "medium"
    assert s["successful_logins"] == []


def test_sucesso_muito_depois_da_janela_nao_eleva():
    lines = [failure(i * 10) for i in range(5)] + [success(40 + 6 * 60)]
    assert by_rule(detect(lines), "ssh_bruteforce")[0]["siem"]["alert"]["severity"] == "medium"


def test_sucesso_com_falhas_abaixo_do_limite_nao_gera_alerta():
    # Usuário legítimo errando a senha duas vezes e acertando.
    assert detect([failure(0, user="alice"), failure(15, user="alice"), success(30, user="alice")]) == []


def test_rajada_continua_gera_um_unico_alerta():
    lines = [failure(i * 15) for i in range(12)]  # 12 falhas em 2min45s
    alerts = by_rule(detect(lines), "ssh_bruteforce")
    assert len(alerts) == 1
    assert alerts[0]["siem"]["alert"]["count"] == 12


def test_duas_rajadas_separadas_geram_dois_alertas():
    burst1 = [failure(i * 10) for i in range(5)]
    burst2 = [failure(3600 + i * 10) for i in range(5)]
    alerts = by_rule(detect(burst1 + burst2), "ssh_bruteforce")
    assert len(alerts) == 2
    assert alerts[0]["siem"]["alert"]["id"] != alerts[1]["siem"]["alert"]["id"]


def test_ips_diferentes_sao_contados_separadamente():
    lines = [failure(i * 10, ip="198.51.100.1") for i in range(3)] + \
            [failure(i * 10 + 5, ip="198.51.100.2") for i in range(3)]
    assert detect(lines) == []


def test_eventos_fora_de_ordem_sao_ordenados():
    lines = [failure(s) for s in (40, 0, 30, 10, 20)]
    s = by_rule(detect(lines), "ssh_bruteforce")[0]["siem"]["alert"]
    assert s["first_seen"] == "2025-12-10T03:00:00+00:00"
    assert s["last_seen"] == "2025-12-10T03:00:40+00:00"


def test_parametros_configuraveis():
    lines = [failure(i * 60) for i in range(3)]  # 3 falhas em 2 min
    assert detect(lines) == []
    alerts = by_rule(detect(lines, threshold=3, window_minutes=2), "ssh_bruteforce")
    assert alerts[0]["siem"]["alert"]["threshold"]["gte"] == 3
    assert alerts[0]["siem"]["alert"]["window_minutes"] == 2


def test_eventos_que_nao_sao_ssh_sao_ignorados():
    lines = ['{"timestamp": "2025-12-10T03:00:00Z", "level": "error", "message": "Failed password", "ip": "203.0.113.15"}'] * 6
    assert detect(lines) == []


@pytest.mark.parametrize("kwargs", [{"threshold": 1}, {"window_minutes": 0}, {"spray_users": 0}])
def test_configuracao_invalida(kwargs):
    with pytest.raises(ValueError):
        SSHBruteforceConfig(**kwargs)


# ------------------------------------------------------- password spraying
def test_spraying_dispara_com_muitos_usuarios():
    users = ["test", "guest", "oracle", "postgres", "ubuntu"]
    lines = [failure(i * 120, ip="198.51.100.77", user=u, invalid=True) for i, u in enumerate(users)]
    alerts = detect(lines)
    assert by_rule(alerts, "ssh_bruteforce") == []  # 2 min de intervalo: não é força bruta
    spray = by_rule(alerts, "ssh_password_spraying")
    assert len(spray) == 1
    s = spray[0]["siem"]["alert"]
    assert s["users"] == sorted(users)
    assert s["threshold"] == {"type": "value_count", "field": "user.name", "gte": 5}
    assert spray[0]["threat"]["technique"]["subtechnique"]["id"] == "T1110.003"


def test_spraying_nao_dispara_com_poucos_usuarios():
    lines = [failure(i * 10, user=["root", "admin"][i % 2]) for i in range(8)]
    alerts = detect(lines)
    assert by_rule(alerts, "ssh_password_spraying") == []
    assert len(by_rule(alerts, "ssh_bruteforce")) == 1


def test_spraying_seguido_de_sucesso_eleva():
    users = ["a1", "a2", "a3", "a4", "a5"]
    lines = [failure(i * 60, user=u) for i, u in enumerate(users)] + [success(330, user="a3")]
    s = by_rule(detect(lines), "ssh_password_spraying")[0]["siem"]["alert"]
    assert s["severity"] == "high"


# ------------------------------------------------------------------ motor
def test_window_rule_generica():
    t0 = datetime(2025, 1, 1, tzinfo=timezone.utc)
    evs = [{"@timestamp": (t0 + timedelta(seconds=s)).isoformat(), "k": "x"} for s in (0, 1, 2)]
    rule = WindowRule(matches=lambda e: True, group_by=lambda e: e["k"],
                      window=timedelta(seconds=5), threshold_reached=lambda w: len(w) >= 3)
    incidents = rule.run(evs + [{"@timestamp": None, "k": "x"}])
    assert len(incidents) == 1 and len(incidents[0].events) == 3


# --------------------------------------------------- YAML Sigma x código
RULE_YAML = (ROOT / "detections" / "rules" / "ssh_bruteforce.yml").read_text(encoding="utf-8")


def _sigma_doc(name):
    for doc in RULE_YAML.split("\n---\n"):
        if re.search(rf"^name: {name}$", doc, re.M):
            return doc
    raise AssertionError(f"regra {name} não encontrada no YAML")


def _field(doc, key):
    m = re.search(rf"^\s*{key}: (.+)$", doc, re.M)
    assert m, key
    return m.group(1).strip()


def test_yaml_bruteforce_bate_com_o_codigo():
    doc = _sigma_doc("ssh_bruteforce")
    cfg = SSHBruteforceConfig()
    assert _field(doc, "type") == "event_count"
    assert _field(doc, "timespan") == f"{cfg.window_minutes:g}m"
    assert _field(doc, "gte") == str(cfg.threshold)
    assert _field(doc, "level") == RULES["ssh_bruteforce"]["level"]
    assert "attack.t1110.001" in doc


def test_yaml_spraying_bate_com_o_codigo():
    doc = _sigma_doc("ssh_password_spraying")
    cfg = SSHBruteforceConfig()
    assert _field(doc, "type") == "value_count"
    assert _field(doc, "timespan") == f"{cfg.spray_window_minutes:g}m"
    assert _field(doc, "field") == "user.name"
    assert _field(doc, "gte") == str(cfg.spray_users)
    assert _field(doc, "level") == RULES["ssh_password_spraying"]["level"]
    assert "attack.t1110.003" in doc


def test_yaml_escalonamento_bate_com_o_codigo():
    doc = _sigma_doc(ESCALATION["rule_id"])
    assert _field(doc, "type") == "temporal_ordered"
    assert _field(doc, "level") == ESCALATION["level"]
    assert _field(doc, "timespan") == f"{SSHBruteforceConfig().window_minutes:g}m"
