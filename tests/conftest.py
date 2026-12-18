import subprocess
import sys
from pathlib import Path

import pytest

from core.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture_lines(name: str) -> list:
    """Linhas não vazias de um arquivo em tests/fixtures/."""
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line.strip()]


def fixture_line(name: str, index: int = 0) -> str:
    return fixture_lines(name)[index]


def run_pipeline(line: str, **kwargs) -> dict:
    """Identifica, faz parsing e normaliza uma linha (mesmo fluxo do cli.py)."""
    return Pipeline(**kwargs).process_line(line)


def run_cli(*args: str) -> subprocess.CompletedProcess:
    """Executa cli.py como subprocesso a partir da raiz do repositório."""
    return subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
