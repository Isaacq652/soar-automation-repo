# SOAR Automation Pipeline (Sandbox) – Scripts + Unit Tests

Repositorio de ejemplo para la **fase de Codificación** de la macroactividad:
1) Escaneo de vulnerabilidades (**Nmap / OpenVAS**)  
2) **Parsing** de logs **Fortinet** (formato syslog/kv)  
3) Generación de **alertas JSON** listas para consumir por SIEM/SOAR (ej. Wazuh/TheHive)

> Nota: Los módulos están diseñados para funcionar en un **sandbox**. OpenVAS se integra mediante wrapper (CLI) y/o parsing de reportes; Nmap usa `-oX` para salida XML.

## Estructura
```
soar-automation-repo/
├─ src/soar_pipeline/
│  ├─ scanners/
│  │  ├─ nmap_scanner.py
│  │  └─ openvas_scanner.py
│  ├─ parsers/
│  │  └─ fortinet_parser.py
│  ├─ alerts/
│  │  └─ json_alert.py
│  ├─ cli/
│  │  └─ main.py
│  └─ utils/
│     ├─ subprocess_runner.py
│     └─ time.py
├─ policies/
│  └─ severity_mapping.yml
├─ tests/
│  ├─ data/
│  │  ├─ nmap_sample.xml
│  │  └─ fortinet_sample.log
│  ├─ test_nmap_scanner.py
│  ├─ test_fortinet_parser.py
│  └─ test_json_alert.py
├─ .gitlab-ci.yml
├─ requirements.txt
└─ pyproject.toml
```

## Instalación local
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q
```

## Uso (CLI)
### 1) Nmap (XML) -> alertas JSON
```bash
python -m soar_pipeline.cli.main scan-nmap --targets 192.168.1.0/24 --ports "1-1024" --out out/nmap_alerts.json
```

### 2) Fortinet logs -> alertas JSON
```bash
python -m soar_pipeline.cli.main parse-fortinet --logfile tests/data/fortinet_sample.log --out out/fortinet_alerts.json
```

### 3) OpenVAS (wrapper)
```bash
python -m soar_pipeline.cli.main scan-openvas --report-path tests/data/openvas_report.xml --out out/openvas_alerts.json
```

## Integración SIEM
El módulo `alerts/json_alert.py` genera un JSON por evento con:
- `event_id`, `timestamp`, `source`, `category`, `severity`
- `asset`, `ioc`, `evidence`
- `recommended_actions`

Estos JSON pueden enviarse por webhook o ser ingeridos por un agente (ej. Filebeat/Wazuh).


## Orquestación: GitLab CI/CD + Docker + Wazuh + Dashboard (Kibana/OpenSearch)

### Pipeline CI/CD
- `.gitlab-ci.yml` construye la imagen Docker del proyecto, corre `ruff` + `pytest` y ejecuta jobs de ejemplo que generan `out/*.ndjson` (formato Wazuh).

### Despliegue en contenedores (Sandbox)
En `deploy/docker-compose.yml` se incluye una pila de laboratorio con **Wazuh Manager/Indexer/Dashboard** y el contenedor `pipeline-job`.

Pasos (lab):
```bash
cd deploy
mkdir -p shared/in shared/out
cp ../tests/data/fortinet_sample.log shared/in/fortinet.log
docker compose up -d --build
```

### Reglas Wazuh
Reglas y decoders de ejemplo en:
- `deploy/wazuh/decoders/soar_pipeline_decoders.xml`
- `deploy/wazuh/rules/soar_pipeline_rules.xml`

### Dashboard
Importa `deploy/kibana/soar_pipeline_dashboard.ndjson` en el dashboard (Saved Objects → Import).
Filtro base: `integration : "soar_pipeline"`.

> Nota: En stacks Wazuh recientes el dashboard es OpenSearch Dashboards; el import NDJSON es similar.
