import chardet


class LogLoader:
    def load_file(self, path: str) -> list[str]:
        with open(path, "rb") as f:
            raw = f.read()

        # Detecta encoding
        detection = chardet.detect(raw)
        encoding = detection.get("encoding") or "utf-8"

        try:
            content = raw.decode(encoding, errors="replace").splitlines()
        except Exception:
            content = raw.decode("utf-8", errors="replace").splitlines()

        # Remove linhas em branco
        content = [line for line in content if line.strip()]

        return content
