"""Regenera data/expected/*.jsonl a partir de data/*.log.

Uso (na raiz do repositório):  python3 tests/update_expected.py

Revise o `git diff data/expected/` antes de commitar: a saída esperada é o
contrato que tests/test_examples.py verifica.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
EXPECTED = DATA / "expected"

# Argumentos fixos para que a saída não dependa da data/fuso de quem roda.
CLI_ARGS = ["--format", "jsonl", "--tz", "UTC", "--year", "2025"]


def run_example(log_file: Path) -> subprocess.CompletedProcess:
    rel = log_file.relative_to(ROOT).as_posix()
    return subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), "--file", rel, *CLI_ARGS],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )


def main() -> None:
    EXPECTED.mkdir(exist_ok=True)
    for log_file in sorted(DATA.glob("*.log")):
        out = EXPECTED / f"{log_file.stem}.jsonl"
        out.write_text(run_example(log_file).stdout, encoding="utf-8")
        print(f"gerado {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
