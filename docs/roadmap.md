# Roadmap

Itens registrados e **fora do escopo** da rodada atual (fase 1 confiável + primeira
regra de correlação). Nada aqui está implementado.

## Formatos de log

### AWS CloudTrail (retirado na revisão da fase 1)
O antigo `data/cloud_provider_example.json` foi removido porque não seguia o esquema
real do CloudTrail: faltavam o envelope `{"Records": [...]}` e o objeto `userIdentity`,
havia campos inventados no topo (`requester`, `bucketName`) e IPs públicos reais. Esses
eventos eram lidos como JSON de aplicação genérico, com todos os campos relevantes nulos.

Para reintroduzir o formato:
- exemplos no formato oficial (envelope `Records`, `userIdentity.type/arn/userName`,
  `eventTime`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`,
  `errorCode`), com IPs de documentação;
- parser `cloudtrail` mapeando para ECS (`cloud.provider`, `cloud.region`,
  `event.action`, `event.provider`, `source.ip`, `user.name`, `event.outcome`);
- testes com fixture por tipo de identidade (IAMUser, AssumedRole, Root).

### Outros
- Apache *common log* (sem referer/agent) e clientes IPv6: hoje a linha common é
  marcada como inválida, e a linha IPv6 vira `unknown` (achado A14).
- Windows Event Logs (EVTX), NGINX error log, Kubernetes audit.

## Caso da conta de serviço (telemetria de processos)
- Perfil de comportamento por host para contas de serviço.
- Correlação por id de execução (ex.: `process.entity_id`/GUID), não por PID: o PID
  é reutilizado pelo sistema.
- Registrar telemetria ausente (lacunas de coleta) como sinal, não como silêncio.
- Pré-requisito: um runbook (`docs/runbook_conta_servico.md`), que ainda não existe.

## Laboratório
- VirtualBox com uma VM alvo (auditd + rsyslog) encaminhando para a máquina de análise.
- Gerar dados reais para substituir os exemplos sintéticos de `data/`.

## Plataforma
- API de ingestão (ex.: FastAPI).
- Armazenamento e busca (OpenSearch) e visualização (Grafana/Loki, dashboards).
- Playbooks de resposta.

## Dívida técnica conhecida
- As heurísticas de `risk_score` ficam dentro de cada parser. O ideal é separar a
  extração (parser) da pontuação (enriquecimento), para testar e ajustar os pesos
  sem mexer no parsing.
- O syslog suporta apenas RFC 3164. RFC 5424 (com ano e fuso) não é reconhecido.
