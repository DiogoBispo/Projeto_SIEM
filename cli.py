import argparse
import json
import os
import sys
from datetime import timezone, tzinfo
from typing import Any, Dict, List, Optional

from core.loader import LogLoader
from core.normalizer import SEVERITIES, get_field
from core.pipeline import STATUS_INVALID, STATUS_UNKNOWN, Pipeline, event_status
from detections import SSHBruteforceConfig, run_detections

EXIT_OK = 0
EXIT_INPUT_ERROR = 1  # arquivo inexistente, diretório, sem permissão, vazio
# 2 = erro de uso (argparse)
EXIT_STRICT = 3  # --strict e linha inválida encontrada


def tz_arg(value: str) -> tzinfo:
    if value.upper() == "UTC":
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(value)
    except Exception:
        raise argparse.ArgumentTypeError(
            f"fuso horário desconhecido: {value!r} (use um nome IANA, ex.: America/Sao_Paulo)"
        )


def year_arg(value: str) -> int:
    try:
        year = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"ano inválido: {value!r}")
    if not 1970 <= year <= 9999:
        raise argparse.ArgumentTypeError(f"ano fora do intervalo 1970-9999: {year}")
    return year


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SIEM CLI - Log Processor")
    parser.add_argument("--file", required=True, help="Caminho do arquivo de log")
    parser.add_argument(
        "--format", choices=["text", "json", "jsonl"], default="text",
        help="Formato da saída: text (padrão), json (array), jsonl",
    )
    parser.add_argument(
        "--severity", type=str.lower, choices=SEVERITIES,
        help="Filtrar por log.level (maiúsculas ou minúsculas)",
    )
    parser.add_argument(
        "--path-contains",
        help="Filtrar eventos cujo url.path (ou message) contém este texto",
    )
    parser.add_argument("--ip", help="Filtrar por source.ip exato")
    parser.add_argument(
        "--tz", type=tz_arg, default=timezone.utc, metavar="FUSO",
        help="Fuso dos horários sem fuso na origem (firewall, syslog). Padrão: UTC",
    )
    parser.add_argument(
        "--year", type=year_arg, metavar="ANO",
        help="Ano dos eventos syslog (o formato não traz ano). "
             "Padrão: ano atual, ou o anterior se a data cair no futuro",
    )
    parser.add_argument(
        "--host", metavar="NOME",
        help="host.name para eventos sem host na origem (ex.: Apache)",
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="Falhar (código 3) na primeira linha inválida",
    )

    det = parser.add_argument_group("detecção")
    det.add_argument(
        "--detect", nargs="?", const="-", metavar="ARQUIVO",
        help="Rodar as regras de detecção e gravar os alertas em JSONL no ARQUIVO. "
             "Sem ARQUIVO (ou com '-'), os alertas vão para o stdout no lugar dos eventos. "
             "As regras veem todos os eventos, independentemente dos filtros",
    )
    det.add_argument("--bf-threshold", type=int, default=SSHBruteforceConfig.threshold, metavar="N",
                     help="Força bruta SSH: falhas do mesmo IP (padrão: %(default)s)")
    det.add_argument("--bf-window", type=float, default=SSHBruteforceConfig.window_minutes,
                     metavar="MIN", help="Força bruta SSH: janela em minutos (padrão: %(default)s)")
    det.add_argument("--spray-users", type=int, default=SSHBruteforceConfig.spray_users, metavar="N",
                     help="Password spraying SSH: usuários distintos do mesmo IP (padrão: %(default)s)")
    det.add_argument("--spray-window", type=float, default=SSHBruteforceConfig.spray_window_minutes,
                     metavar="MIN", help="Password spraying SSH: janela em minutos (padrão: %(default)s)")
    return parser


def event_passes_filters(event: Dict[str, Any], args: argparse.Namespace) -> bool:
    if args.severity and get_field(event, "log.level") != args.severity:
        return False
    if args.path_contains:
        path = get_field(event, "url.path") or event.get("message") or ""
        if args.path_contains not in str(path):
            return False
    if args.ip and get_field(event, "source.ip") != args.ip:
        return False
    return True


def format_text(event: Dict[str, Any]) -> str:
    def show(value: Any) -> str:
        return "-" if value is None else str(value)

    return (
        f"{show(event.get('@timestamp'))} "
        f"[{show(get_field(event, 'log.level'))}] "
        f"{get_field(event, 'event.dataset')} "
        f"host={show(get_field(event, 'host.name'))} "
        f"src={show(get_field(event, 'source.ip'))} "
        f"user={show(get_field(event, 'user.name'))} "
        f"risk={get_field(event, 'event.risk_score')} "
        f"| {event.get('message')}"
    )


def error(message: str) -> None:
    print(f"[ERRO] {message}", file=sys.stderr)


def load_lines(path: str) -> Optional[List]:
    try:
        return list(LogLoader().iter_lines(path))
    except FileNotFoundError:
        error(f"arquivo não encontrado: {path}")
    except IsADirectoryError:
        error(f"o caminho é um diretório, não um arquivo: {path}")
    except PermissionError:
        error(f"sem permissão para ler o arquivo: {path}")
    except OSError as exc:
        error(f"não foi possível ler {path}: {exc.strerror or exc}")
    return None


def write_alerts(alerts: List[Dict[str, Any]], destination: str) -> bool:
    payload = "".join(json.dumps(a, ensure_ascii=False) + "\n" for a in alerts)
    if destination == "-":
        sys.stdout.write(payload)
        return True
    try:
        with open(destination, "w", encoding="utf-8") as f:
            f.write(payload)
    except OSError as exc:
        error(f"não foi possível gravar os alertas em {destination}: {exc.strerror or exc}")
        return False
    return True


def main(argv: Optional[List[str]] = None) -> int:
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)

    ssh_config = None
    if args.detect is not None:
        try:
            ssh_config = SSHBruteforceConfig(
                threshold=args.bf_threshold,
                window_minutes=args.bf_window,
                spray_users=args.spray_users,
                spray_window_minutes=args.spray_window,
            )
        except ValueError as exc:
            arg_parser.error(str(exc))
    alerts_only = args.detect == "-"

    lines = load_lines(args.file)
    if lines is None:
        return EXIT_INPUT_ERROR
    if not lines:
        error(f"arquivo vazio (nenhuma linha com conteúdo): {args.file}")
        return EXIT_INPUT_ERROR

    pipeline = Pipeline(tz=args.tz, year=args.year, default_host=args.host)
    counts = {"processadas": 0, "desconhecidas": 0, "inválidas": 0}
    json_events: List[Dict[str, Any]] = []
    all_events: List[Dict[str, Any]] = []
    exit_code = EXIT_OK

    for line_number, line in lines:
        event = pipeline.process_line(line, line_number, args.file)
        counts["processadas"] += 1
        if ssh_config is not None:
            all_events.append(event)
        status = event_status(event)
        if status == STATUS_UNKNOWN:
            counts["desconhecidas"] += 1
        elif status == STATUS_INVALID:
            counts["inválidas"] += 1
            if args.strict:
                error(f"linha {line_number} inválida ({get_field(event, 'error.message')}): "
                      f"{line.strip()}")
                exit_code = EXIT_STRICT
                break

        if alerts_only or not event_passes_filters(event, args):
            continue

        if args.format == "json":
            json_events.append(event)
        elif args.format == "jsonl":
            print(json.dumps(event, ensure_ascii=False))
        else:
            print(format_text(event))

    if args.format == "json" and exit_code == EXIT_OK and not alerts_only:
        print(json.dumps(json_events, indent=2, ensure_ascii=False))

    if ssh_config is not None and exit_code == EXIT_OK:
        alerts = run_detections(all_events, ssh_config)
        counts["alertas"] = len(alerts)
        if not write_alerts(alerts, args.detect):
            exit_code = EXIT_INPUT_ERROR

    print(
        "[resumo] " + " | ".join(f"{k}: {v}" for k, v in counts.items()),
        file=sys.stderr,
    )
    return exit_code


if __name__ == "__main__":
    try:
        code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        # Saída fechada antes do fim (ex.: `| head`): encerra sem traceback.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        code = EXIT_OK
    sys.exit(code)
