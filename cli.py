import argparse
import json

from core.loader import LogLoader
from core.identifier import LogIdentifier
from core.parser import LogParser
from core.normalizer import LogNormalizer


def event_passes_filters(event: dict, args: argparse.Namespace) -> bool:
    # Filtro por severity exata (info, warning, error, critical, debug)
    if args.severity and event.get("severity") != args.severity:
        return False

    # Filtro por substring no path
    if args.path_contains:
        path = event.get("http_path") or event.get("message") or ""
        if args.path_contains not in str(path):
            return False

    # Filtro por IP exato
    if args.ip and event.get("ip") != args.ip:
        return False

    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM CLI - Log Processor")
    parser.add_argument("--file", required=True, help="Caminho do arquivo de log")
    parser.add_argument(
        "--format",
        choices=["text", "json", "jsonl"],
        default="text",
        help="Formato da saída: text (padrão), json, jsonl",
    )
    parser.add_argument(
        "--severity",
        help="Filtrar por severity (info, warning, error, critical, debug)",
    )
    parser.add_argument(
        "--path-contains",
        help="Filtrar eventos cujo http_path (ou message) contém este texto",
    )
    parser.add_argument(
        "--ip",
        help="Filtrar por IP de origem exato",
    )

    args = parser.parse_args()

    loader = LogLoader()
    identifier = LogIdentifier()
    log_parser = LogParser()
    normalizer = LogNormalizer()

    lines = loader.load_file(args.file)

    for line in lines:
        if not line.strip():
            continue

        log_type = identifier.identify(line)
        parsed = log_parser.parse(log_type, line)
        
        normalized = normalizer.normalize(parsed)

        if not event_passes_filters(normalized, args):
            continue

        if args.format == "text":
            print(normalized)
        elif args.format == "json":
            print(json.dumps(normalized, indent=2, ensure_ascii=False))
        elif args.format == "jsonl":
            print(json.dumps(normalized, ensure_ascii=False))


if __name__ == "__main__":
    main()
