from typing import Iterator, List, Tuple

import chardet


class LogLoader:
    def _decode(self, path: str) -> List[str]:
        with open(path, "rb") as f:
            raw = f.read()

        encoding = chardet.detect(raw).get("encoding") or "utf-8"
        try:
            return raw.decode(encoding, errors="replace").splitlines()
        except LookupError:
            return raw.decode("utf-8", errors="replace").splitlines()

    def iter_lines(self, path: str) -> Iterator[Tuple[int, str]]:
        """(número da linha no arquivo, começando em 1; texto) das linhas não vazias.

        Erros de E/S (arquivo inexistente, diretório, permissão) são propagados
        como OSError para quem chama decidir a mensagem.
        """
        for number, line in enumerate(self._decode(path), start=1):
            if line.strip():
                yield number, line

    def load_file(self, path: str) -> List[str]:
        """Linhas não vazias, sem numeração (compatibilidade)."""
        return [line for _, line in self.iter_lines(path)]
