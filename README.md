# Ransomware Detection and Response System (RDRS)

## 1. Overview

The **Ransomware Detection and Response System (RDRS)** is a Python-based defensive security application designed to monitor file-system activity, analyze suspicious behavior, identify potential ransomware indicators, and generate security incidents.

The system combines real-time file monitoring, Shannon entropy analysis, process monitoring, threat scoring, incident management, evidence preservation, REST API access, and a web-based dashboard.

RDRS operates in **simulation mode** during development and testing. Its default monitoring scope is restricted to the configured testing sandbox.

## 2. Project Objectives

- Monitor file-system activity in real time.
- Identify suspicious file modifications and renames.
- Calculate Shannon entropy to identify potentially encrypted files.
- Collect process-related metrics.
- Analyze activity using configurable detection thresholds.
- Calculate threat scores and generate security alerts.
- Create and manage security incidents.
- Preserve evidence through simulation-mode quarantine handling.
- Provide REST API access to monitoring and incident information.
- Generate JSON and CSV reports.
- Maintain structured application and audit logs.

## 3. Key Features

### Real-Time File Monitoring
Uses Watchdog to monitor configured directories for file-system activity.

### Entropy Analysis
Uses Shannon entropy to help identify files with unusually high randomness, which may indicate encryption.

### Process Monitoring
Collects process information and system metrics using psutil.

### Threat Analysis
Analyzes file activity, entropy, and process-related indicators within a configurable time window.

### Threat Scoring
Combines weighted detection indicators to calculate a threat score between 0 and 100.

### Incident and Alert Management
Creates security incidents and alerts when suspicious activity reaches the configured threat level. Supports incident filtering, pagination, and incident closure. Closing an incident also closes its associated OPEN alerts.

### Evidence Preservation
Supports simulation-mode quarantine handling. Original files are preserved during simulation testing.

### Database Storage
Uses SQLite and SQLAlchemy to store monitoring events, process information, alerts, and incidents.

### REST API
Uses FastAPI to expose monitoring, incident, alert, and reporting functionality.

### Dashboard
Provides a web-based interface built with HTML, CSS, and JavaScript.

### Report Generation
Generates JSON and CSV reports for threat scores and incident information.

### Structured Logging
Uses Loguru to maintain application, error, event, alert, and audit logs.

## 4. System Architecture

```mermaid
flowchart TD
    A["config.yaml"] --> B["RDRS Application"]
    B --> C["File Monitoring"]
    B --> D["Process Monitoring"]
    C --> E["Detection and Analysis Engine"]
    D --> E
    E --> F["Threat Scoring"]
    F --> G["Alerts and Incidents"]
    G --> H[("SQLite Database")]
    G --> I["Simulation-mode Evidence Handling"]
    H --> J["Report Generator"]
    J --> K["JSON and CSV Reports"]
    H --> L["FastAPI"]
    L --> M["Web Dashboard"]
    L --> N["REST API"]
    B --> O["Loguru Logging"]
    O --> P["Application Logs"]
```

## 5. Threat Scoring

RDRS combines the following indicators using configurable weights:

| Indicator | Weight |
|---|---:|
| File modifications | 40 |
| File renames | 30 |
| High entropy | 25 |
| CPU spike | 15 |
| Unknown process | 10 |

The calculated score is capped at 100.

### Threat Levels

| Threat level | Score |
|---|---:|
| NORMAL | Below 40 |
| WARNING | 40–69 |
| CRITICAL | 70–100 |

Detection thresholds and the analysis window are configurable through `config.yaml`.

File modification thresholds are based on distinct monitored file paths within the analysis window.

## 6. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Watchdog | File-system monitoring |
| psutil | Process monitoring |
| SQLAlchemy | Database operations |
| SQLite | Data storage |
| FastAPI | REST API |
| Uvicorn | API server |
| Loguru | Application logging |
| PyYAML | Configuration management |
| HTML, CSS, JavaScript | Dashboard |
| Pytest | Automated testing |
| pytest-cov | Code coverage |
| Docker | Containerized API deployment |

## 7. Project Structure

```text
Project3/
├── app/
│   ├── api/
│   │   └── main.py
│   ├── core/
│   ├── dashboard/
│   │   └── index.html
│   ├── database/
│   ├── detectors/
│   ├── reports/
│   ├── static/
│   │   ├── css/
│   │   └── js/
│   └── main.py
├── data/
│   ├── sandbox/
│   ├── quarantine/
│   └── rdrs.db
├── generated_reports/
├── logs/
├── tests/
├── config.yaml
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .gitignore
└── README.md
```

## 8. Installation

### Prerequisites

- Windows 10 or Windows 11
- Python 3.11
- pip
- PowerShell
- Docker Desktop with Docker Compose

### Step 1: Open the project

Open PowerShell in the project directory.

### Step 2: Create a virtual environment

```powershell
python -m venv .venv
```

### Step 3: Activate the virtual environment

```powershell
.\.venv\Scripts\Activate
```

### Step 4: Install dependencies

```powershell
python -m pip install -r requirements.txt
```

## 9. Configuration

RDRS uses `config.yaml` for application configuration.

Default configuration:

```yaml
watch_paths:
  - data/sandbox

quarantine_dir: data/quarantine
reports_dir: generated_reports
logs_dir: logs

analysis_window_seconds: 60

thresholds:
  modifications: 3
  renames: 2
  entropy: 7.2
  cpu_percent: 80.0
  unknown_process: 1

simulation_mode: true

trusted_processes: []
trusted_process_names: []
```

**Safety note:** Keep `simulation_mode: true` for development and testing. The monitoring service is designed to refuse startup if simulation mode is disabled.

The default monitoring scope is `data/sandbox`. Use harmless sample files for testing.

## 10. Running the Application

The current development deployment uses Docker for the API and dashboard, while the monitoring process runs natively on Windows.

### Step 1: Start the API and dashboard using Docker

Open PowerShell in the project directory.

Run:

```powershell
docker compose up -d --build rdrs
```

This builds and starts the API container without starting a separate Docker monitoring container.

### Step 2: Start the native Windows monitoring process

Open a second PowerShell terminal in the project directory.

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate
```

Start monitoring:

```powershell
python -m app.main
```

Keep this terminal running while monitoring is required.

Press `Ctrl+C` in this terminal to stop native monitoring.

### Step 3: Open the dashboard

Open:

http://127.0.0.1:8000/

### Step 4: Open API documentation

http://127.0.0.1:8000/docs

### Step 5: Check application health

http://127.0.0.1:8000/health

### Docker management

Check running containers:

```powershell
docker compose ps
```

View API logs:

```powershell
docker compose logs -f rdrs
```

Stop the API container:

```powershell
docker compose stop rdrs
```

Start it again:

```powershell
docker compose start rdrs
```

**Important:** Do not use commands that remove Docker volumes or delete the project database. The project uses persistent local folders for database records, reports, logs, and evidence.

## 11. REST API and Dashboard

The application provides API functionality for:

- Application health and monitoring status.
- File-system events and threat scores.
- Security alerts.
- Incident listing and filtering.
- Incident pagination.
- Incident closure.
- Report generation and downloading.

The incident close endpoint is:

```text
PATCH /incidents/{incident_id}/close
```

Expected behavior:

- Returns HTTP 200 when an OPEN incident is successfully closed.
- Returns HTTP 404 when the incident does not exist.
- Returns HTTP 409 when the incident is already closed.
- Sets the incident's closure timestamp.
- Closes associated OPEN alerts.

API documentation is available at:

http://127.0.0.1:8000/docs

### Latest Verified Test and Coverage Results

| Metric | Result |
|---|---:|
| Total tests passed | 184 |
| Failed tests | 0 |
| Execution time | 5.79 seconds |
| Overall code coverage | 94% |
| Total statements | 1,127 |
| Covered statements | 1,065 |
| Missed statements | 62 |

The project achieved 94% overall code coverage,
exceeding the assignment's minimum requirement of 90%.

The test suite covers API endpoints, file monitoring,
threat analysis, incident management, database operations,
reporting, configuration, and related components.

Coverage represents executed code during testing;
it does not guarantee the absence of defects.
## 13. Logging and Monitoring

RDRS maintains five categories of application logs:

| Log category | Purpose | Retention |
|---|---|---|
| System | General application activity | 10 days |
| Error | Application errors | 10 days |
| Events | File and monitoring events | 10 days |
| Alerts | Security alerts | 10 days |
| Audit | Audit-related activity | 30 days |

Log files are process-specific, with filenames containing the process ID.

Loguru is configured with:

- 1 MB file rotation.
- ZIP compression of rotated logs.
- Retention policies.
- UTF-8 encoding.

Logs are stored in the `logs/` directory. Preserve existing logs when investigating incidents or reviewing application behavior.

## 14. Reports and Evidence

Generated reports are stored in:

```text
generated_reports/
```

Supported formats:

- JSON
- CSV

Application data and testing evidence are maintained in:

```text
data/
```

The SQLite database is stored in:

```text
data/rdrs.db
```

The `data/quarantine/` directory stores simulation-mode evidence. The `data/sandbox/` directory is the default monitored testing location.

Preserve existing database records, quarantine evidence, and generated reports.

## 15. Safety Considerations

- RDRS is configured for simulation-mode operation.
- Only the configured testing sandbox is monitored by default.
- Do not use real ransomware or malicious payloads for testing.
- Use harmless sample files in the sandbox.
- Preserve database records, audit logs, and incident evidence.
- Review configuration changes before running the application.
- Do not delete database files or quarantine evidence during normal testing.

## 16. Screenshots and Demonstration

The following screenshots and recordings provide evidence of the implemented RDRS functionality:

1. Security Dashboard showing the Monitoring Overview.
2. Recent File Activity showing monitored file-system events.
3. Security Alerts and Incident Details.
4. Incident Reports showing generated report information.
5. NORMAL, WARNING, and CRITICAL threat-scoring demonstrations.
6. Incident creation and incident closure.
7. Linked alert closure when an incident is closed.
8. Generated JSON and CSV reports.
9. Automated test results showing the latest test execution and 94% code coverage.

Only include screenshots and recordings of functionality that has actually been tested and demonstrated.

## 17. Future Improvements

- Improve detection accuracy using additional behavioral indicators.
- Add advanced anomaly detection.
- Introduce centralized log management.
- Add configurable notification mechanisms.
- Improve cross-platform compatibility.
- Add additional dashboard visualizations.
- Introduce automated deployment workflows.

## 18. Conclusion

RDRS demonstrates a modular approach to defensive ransomware monitoring and response. It combines file-system monitoring, entropy analysis, process monitoring, threat assessment, incident management, structured logging, and reporting.

The project emphasizes controlled testing, evidence preservation, modular design, and automated verification.

## 19. References

- Python Documentation: https://docs.python.org/3/
- FastAPI Documentation: https://fastapi.tiangolo.com/
- SQLAlchemy Documentation: https://docs.sqlalchemy.org/
- Watchdog Documentation: https://python-watchdog.readthedocs.io/
- psutil Documentation: https://psutil.readthedocs.io/
- Pytest Documentation: https://docs.pytest.org/
- Loguru Documentation: https://loguru.readthedocs.io/
- Docker Compose Documentation: https://docs.docker.com/compose/
