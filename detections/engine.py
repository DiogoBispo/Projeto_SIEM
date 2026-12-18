"""
Motor simples de regras com janela temporal deslizante, em memória.

Não conhece nenhuma regra específica: recebe eventos normalizados (ECS) e
funções que dizem quais eventos interessam, como agrupá-los e quando a janela
atingiu o limite. Ver detections/ssh_bruteforce.py para um uso concreto.

Limitações conscientes (estudo, não produção):
  - processa um lote de eventos já carregado, não um fluxo contínuo;
  - eventos sem @timestamp são ignorados pelas regras;
  - a memória cresce com o número de eventos que casam com a regra.
"""
from collections import deque
from datetime import datetime, timedelta
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Tuple

Event = Dict[str, Any]
TimedEvent = Tuple[datetime, Event]


def event_time(event: Event) -> Optional[datetime]:
    value = event.get("@timestamp")
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


class Incident:
    """Sequência de eventos de um mesmo grupo que disparou uma regra."""

    def __init__(self, key: str, events: List[TimedEvent]):
        self.key = key
        self.events: List[TimedEvent] = list(events)

    def add(self, item: TimedEvent) -> None:
        self.events.append(item)

    @property
    def first_time(self) -> datetime:
        return self.events[0][0]

    @property
    def last_time(self) -> datetime:
        return self.events[-1][0]

    @property
    def raw_events(self) -> List[Event]:
        return [ev for _, ev in self.events]


class WindowRule:
    """
    Regra de janela deslizante.

    matches          -- o evento interessa à regra?
    group_by         -- chave de agrupamento (ex.: source.ip); None descarta o evento
    window           -- tamanho da janela (X minutos)
    threshold_reached-- recebe os eventos dentro da janela e diz se o limite foi atingido

    Semântica de um incidente:
      - abre quando, em algum instante, os eventos dos últimos `window` atingem o limite
        (o incidente já nasce com todos os eventos da janela);
      - continua recebendo eventos do mesmo grupo enquanto cada novo evento chegar até
        `window` depois do anterior;
      - fecha quando há um intervalo maior que `window`. Um incidente vira um alerta.
    """

    def __init__(
        self,
        matches: Callable[[Event], bool],
        group_by: Callable[[Event], Optional[str]],
        window: timedelta,
        threshold_reached: Callable[[List[Event]], bool],
    ):
        self.matches = matches
        self.group_by = group_by
        self.window = window
        self.threshold_reached = threshold_reached

    def _groups(self, events: Iterable[Event]) -> Dict[str, List[TimedEvent]]:
        groups: Dict[str, List[TimedEvent]] = {}
        for event in events:
            if not self.matches(event):
                continue
            ts = event_time(event)
            key = self.group_by(event)
            if ts is None or key is None:
                continue
            groups.setdefault(key, []).append((ts, event))
        return groups

    def run(self, events: Iterable[Event]) -> List[Incident]:
        incidents: List[Incident] = []
        for key, items in self._groups(events).items():
            items.sort(key=lambda item: item[0])  # estável: empate mantém a ordem do arquivo
            window: Deque[TimedEvent] = deque()
            current: Optional[Incident] = None
            for item in items:
                ts = item[0]
                if current is not None and ts - current.last_time > self.window:
                    incidents.append(current)
                    current = None
                window.append(item)
                while ts - window[0][0] > self.window:
                    window.popleft()
                if current is not None:
                    current.add(item)
                elif self.threshold_reached([ev for _, ev in window]):
                    current = Incident(key, list(window))
            if current is not None:
                incidents.append(current)
        incidents.sort(key=lambda inc: (inc.first_time, inc.key))
        return incidents
