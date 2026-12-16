# Ransomware Detection and Response System (RDRS)

## 1. Overview

The **Ransomware Detection and Response System (RDRS)** is a Python-based defensive security application designed to monitor file-system activity, analyze suspicious behavior, identify potential ransomware indicators, and generate security incidents.

The system combines real-time file monitoring, file entropy analysis, process monitoring, threat scoring, incident management, and a web-based dashboard.

RDRS is configured to operate in **simulation mode** during development and testing. Its monitoring scope is restricted to the dedicated testing sandbox by default.

## 2. Project Objectives

- Monitor file-system activity in real time.
- Identify suspicious file modifications, renames, and other activity.
- Calculate Shannon entropy to identify potentially encrypted files.
- Collect process-related metrics.
- Analyze activity using configurable detection thresholds.
- Generate threat scores and security alerts.
- Create and manage security incidents.
- Preserve evidence through simulation-mode quarantine handling.
- Provide REST API access to monitoring and incident information.
- Generate JSON and CSV incident reports.
- Maintain structured application and audit logs.

## 3. Key Features

### Real-Time File Monitoring
Monitors the configured directory for file-system events using Watchdog.

### Entropy Analysis
Uses Shannon entropy to help identify files with unusually high randomness, which may indicate encryption.

### Process Monitoring
Collects process information and metrics using psutil.

### Threat Analysis
Analyzes file activity, entropy, and process-related indicators within a configurable time window.

### Threat Scoring
Combines detection indicators to help assess suspicious activity and assign threat levels.

### Incident Response
Creates incident records, tracks evidence, and supports simulation-mode quarantine handling.

### Database Storage
Uses SQLite and SQLAlchemy to store monitoring events, process information, alerts, and incidents.

### REST API
Uses FastAPI to expose application functionality and monitoring information.

### Dashboard
Provides a web-based interface using HTML, CSS, and JavaScript.

### Report Generation
Generates JSON and CSV reports containing incident information.

### Structured Logging
Uses Loguru to maintain separate system, error, event, alert, and audit logs.


```mermaid
flowchart TD
    A["RDRS Application"] --> B["File Monitoring"]
    A --> C["Process Monitoring"]
    B --> D["Detection Engine"]
    C --> D
    D --> E["Threat Analyzer"]
    E --> F["Threat Score and Alerts"]
    F --> G["Incident Response"]
    G --> H[("SQLite Database")]
    G --> I["Quarantine - Simulation Mode"]
    H --> J["Report Generator"]
    J --> K["JSON and CSV Reports"]
    H --> L["FastAPI"]
    L --> M["Dashboard"]
    L --> N["REST API"]
    O["config.yaml"] --> A
    P["Loguru"] --> Q["Application Logs"]
```

## 5. Technologies Used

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
| Pytest | Automated testing |
| pytest-cov | Code coverage |

## 6. Project Structure

```text
Project3/
│
├── app/
│   ├── api/
│   │   └── main.py
│   ├── core/
│   │   ├── config.py
│   │   ├── entropy.py
│   │   └── logger.py
│   ├── dashboard/
│   │   └── index.html
│   ├── database/
│   │   ├── db.py
│   │   └── models.py
│   ├── detectors/
│   │   ├── detection_engine.py
│   │   ├── entropy_analyzer.py
│   │   ├── file_monitor.py
│   │   ├── process_monitor.py
│   │   └── threat_analyzer.py
│   ├── reports/
│   │   ├── incident_response.py
│   │   └── report_generator.py
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css
│   │   └── js/
│   │       └── dashboard.js
│   └── main.py
│
├── data/
│   ├── sandbox/
│   ├── quarantine/
│   └── rdrs.db
│
├── generated_reports/
├── logs/
├── tests/
├── config.yaml
├── requirements.txt
├── .gitignore
└── README.md
```

## 7. Installation

### Prerequisites

- Windows 10 or Windows 11
- Python 3.11
- pip
- PowerShell

### Step 1: Clone or download the project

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

## 8. Configuration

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

**Safety note:** The application currently requires `simulation_mode: true`. The monitoring service refuses to start if simulation mode is disabled.

The default monitoring scope is `data/sandbox`. Use a dedicated testing directory when evaluating the application.

## 9. Running the Application

Activate the virtual environment before starting the application.

### Start the monitoring service

Open the first PowerShell terminal:

```powershell
python -m app.main
```

The monitoring service initializes the database and begins monitoring the configured sandbox.

Press `Ctrl+C` to stop the service.
### Start the REST API and Dashboard

Open a second PowerShell terminal in the project directory.

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate
```

Start the API server:

```powershell
uvicorn app.api.main:app --reload
```

Open the dashboard:

http://127.0.0.1:8000/

API documentation:

http://127.0.0.1:8000/docs

Health check:

http://127.0.0.1:8000/health


## 10. Running Automated Tests

Run the complete test suite:

```powershell
python -m pytest -v
```

Run tests with code coverage:

```powershell
python -m pytest --cov=app --cov-report=term-missing
```

### Verified Test Results

Latest verified project test results:

| Metric | Result |
|---|---:|
| Total tests passed | 155 |
| Failed tests | 0 |
| Overall code coverage | 92% |
| Total statements | 1,057 |
| Uncovered statements | 89 |

Some important modules have achieved 100% coverage, including:

- Entropy analysis
- Database initialization
- Database models
- Detection engine
- Threat analyzer
- Incident response
- Report generator

Coverage represents executed code during testing; it does not guarantee the absence of defects.

## 11. Logging and Monitoring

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

- 1 MB file rotation
- Automatic ZIP compression of rotated logs
- Retention policies
- UTF-8 encoding

Logs are stored in the `logs/` directory. Existing logs should be preserved when investigating incidents or reviewing application behavior.

## 12. Reports and Evidence

Generated incident reports are stored in:

```text
generated_reports/
```

Supported report formats:

- JSON
- CSV

Application data and testing evidence are maintained in:

```text
data/
```

The database is stored in:

```text
data/rdrs.db
```

Quarantine and sandbox directories are used for controlled testing and evidence handling.

## 13. Safety Considerations

- RDRS is configured for simulation-mode operation.
- Only the configured testing sandbox is monitored by default.
- Do not use real ransomware or malicious payloads for testing.
- Use harmless sample files in the sandbox.
- Preserve database records, audit logs, and incident evidence.
- Review configuration changes before running the application.

## 14. Screenshots and Demonstration

Add screenshots of the following project components before submission:

1. RDRS dashboard.
2. File monitoring activity.
3. Detection and threat scoring.
4. Generated incident details.
5. Quarantine or simulation response.
6. JSON or CSV report output.
7. Automated test results showing 92% coverage.

## 15. Future Improvements

- Improve detection accuracy using additional behavioral indicators.
- Add advanced anomaly detection.
- Improve dashboard visualization and incident filtering.
- Introduce centralized log management.
- Add configurable notification mechanisms.
- Improve cross-platform compatibility.
- Add containerized deployment and automated deployment workflows.

## 16. Conclusion

RDRS demonstrates a modular approach to defensive ransomware monitoring and response. It combines file-system monitoring, entropy analysis, process monitoring, threat assessment, incident management, structured logging, and reporting in one application.

The project emphasizes controlled testing, evidence preservation, modular design, and automated verification.

## 17. References

- Python Documentation: https://docs.python.org/3/
- FastAPI Documentation: https://fastapi.tiangolo.com/
- SQLAlchemy Documentation: https://docs.sqlalchemy.org/
- Watchdog Documentation: https://python-watchdog.readthedocs.io/
- psutil Documentation: https://psutil.readthedocs.io/
- Pytest Documentation: https://docs.pytest.org/
- Loguru Documentation: https://loguru.readthedocs.io/
