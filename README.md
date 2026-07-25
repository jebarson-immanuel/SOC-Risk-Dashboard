# SOC Endpoint Risk Dashboard Using Wazuh

**An Endpoint-Centric Risk Aggregation and Prioritization Framework**

A post-processing layer built on [Wazuh](https://wazuh.com/) that shifts SOC triage from individual alert queues to endpoint-level cumulative risk scoring. The system parses Wazuh alerts, computes weighted threat scores per endpoint using severity, category, recency decay, compliance framework impact, and MITRE ATT&CK tactics, then presents results in a real-time browser-based dashboard.

> Studies report over 70% of SOC alerts are dismissed without investigation due to volume alone. This system addresses that by ranking *endpoints* rather than individual events, surfacing machines that accumulate the most threat activity over time.

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Architecture](#architecture)
- [Scoring Model](#scoring-model)
- [Dashboard](#dashboard)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Experimental Validation](#experimental-validation)
- [Documentation](#documentation)
- [Tech Stack](#tech-stack)
- [Authors](#authors)
- [License](#license)

---

## Problem Statement

Wazuh assigns each alert a per-event severity score (1-15). Analysts triage from a queue ordered by that severity, with no mechanism to identify which endpoints have accumulated the highest cumulative threat activity. An endpoint generating 50 moderate-severity events over two hours looks identical to one generating a single event - as long as no individual alert crosses the escalation threshold.

**This system solves that** by replacing undifferentiated alert queues with a scored, ranked, tier-classified view of endpoint risk.

---

## Architecture

The system operates as a four-layer pipeline above Wazuh's standard alert flow:

```mermaid
graph TB
    subgraph "Layer 1 - Edge"
        A1["Endpoint: Windows"]
        A2["Endpoint: Linux"]
    end

    subgraph "Layer 2 - Collection"
        B["Wazuh Manager<br/><i>Ubuntu Server</i>"]
        C[("alerts.json")]
    end

    subgraph "Layer 3 - Risk Processing"
        D["Python Risk Engine<br/><i>soc_parser_scorer.py</i>"]
        E[("risk_scores.json")]
    end

    subgraph "Layer 4 - Presentation"
        F["Web Dashboard<br/><i>HTML/CSS/JS + Chart.js</i>"]
    end

    G(("SOC Analyst"))

    A1 -->|"TCP/1514<br/>Encrypted"| B
    A2 -->|"TCP/1514<br/>Encrypted"| B
    B -->|"Rule Engine<br/>Match + Write"| C
    C -->|"Read Alerts"| D
    D -->|"Score + Classify"| E
    E -->|"Fetch API<br/>60s Poll"| F
    F -->|"Risk Insights<br/>+ Interaction"| G
```

**Data Flow:** Endpoint Event &rarr; Agent (encrypt + forward) &rarr; Manager (parse + match) &rarr; `alerts.json` &rarr; Python Engine (weight + aggregate) &rarr; `risk_scores.json` &rarr; Dashboard &rarr; SOC Analyst

### Component Diagram

```mermaid
graph LR
    WA["Wazuh Agent"] -->|Security Events| WM["Wazuh Manager"]
    WM -->|Writes JSON| AJ[("alerts.json")]
    AJ -->|Reads Alerts| PRE["Python Risk Engine"]
    PRE -->|Writes Scores| RS[("risk_scores.json")]
    WD["Web Dashboard"] -->|Queries| AJ
    WD -->|Queries| RS
    WD -->|Visualizes for| SA(("SOC Analyst"))
```

### Sequence Diagram

```mermaid
sequenceDiagram
    participant EP as Endpoint
    participant WA as Wazuh Agent
    participant WM as Wazuh Manager
    participant AJ as alerts.json
    participant RE as Risk Engine
    participant RS as risk_scores.json
    participant DB as Dashboard
    participant AN as SOC Analyst

    rect rgb(40, 40, 60)
        Note over EP,WA: Event Detection Phase
        EP->>WA: Generate Security Event
        WA->>WM: Send Encrypted Log
    end

    rect rgb(40, 50, 40)
        Note over WM,AJ: Alert Generation Phase
        WM->>WM: Process & Match Rules
        WM->>AJ: Append Alert Data (JSON)
    end

    rect rgb(50, 40, 40)
        Note over AJ,RS: Risk Calculation Phase
        AJ-->>RE: Read New Alerts
        RE->>RE: Calculate Risk Score
        RE->>RS: Update/Append Risk Score
    end

    rect rgb(40, 40, 50)
        Note over RS,AN: Visualization Phase
        DB->>AJ: Fetch Raw Alert Context
        DB->>RS: Fetch Aggregated Risk Scores
        DB->>DB: Render Security Dashboard
        DB-->>AN: View & Analyze Results
    end
```

### Deployment Diagram

```mermaid
graph TB
    subgraph "Edge Layer"
        E1["Endpoint: Windows<br/>Wazuh Agent"]
        E2["Endpoint: Linux<br/>Wazuh Agent"]
    end

    subgraph "Central Server - Ubuntu"
        subgraph "Wazuh Stack"
            WM["Wazuh Manager"]
            AJ[("alerts.json")]
        end
        subgraph "Risk Processing"
            RE["Python Risk Engine"]
            RS[("risk_scores.json")]
        end
        subgraph "Presentation"
            WD["Web Dashboard<br/>SimpleHTTPServer :8080"]
        end
    end

    subgraph "Access Layer"
        BR["Client Browser<br/>HTTP/HTTPS"]
    end

    E1 -->|"TCP 9200/1514"| WM
    E2 -->|"TCP 9200/1514"| WM
    WM --> AJ
    AJ --> RE
    RE --> RS
    RS --> WD
    WD -->|"HTTP :8080"| BR
```

### Use Case Diagram

```mermaid
graph LR
    EP(("Endpoint<br/>System"))
    SA(("SOC<br/>Analyst"))

    subgraph "SOC Monitoring System"
        UC1["Monitor Endpoint Activity"]
        UC2["Generate Alerts"]
        UC3["Calculate Risk Score"]
        UC4["Analyze Suspicious Behavior"]
        UC5["View Dashboard"]
    end

    EP --> UC1
    UC1 -.->|include| UC2
    UC2 -.->|include| UC3
    SA --> UC4
    UC4 -.->|include| UC2
    SA --> UC5
```

### Data Flow (Level 0)

```mermaid
graph LR
    EP(("Endpoint")) -->|Security Events| RPS["Risk Processing<br/>System"]
    RPS -->|Risk Scores &<br/>Visualizations| SA(("SOC Analyst"))
    SA -->|Query / Filter<br/>Requests| RPS
```

### Data Flow (Level 1)

```mermaid
graph TB
    EP(("Endpoint"))
    EP -->|Raw Logs / Events| P1

    P1["1.0 Log Collection"]
    P1 -->|Forwarded Logs| P2

    P2["2.0 Alert Processing"]
    P2 -->|Structured JSON| D1[("alerts.json")]

    D1 -->|Read Alerts| P3
    P3["3.0 Risk Calculation"]
    P3 -->|Calculated Scores| D2[("risk_scores.json")]

    D2 -->|Risk Metrics| P4
    P3 -->|Alert Context| P4
    P4["4.0 Dashboard Visualization"]

    P4 -->|Visual Insights +<br/>Interaction| SA(("SOC Analyst"))
```

### Entity Relationship Diagram

```mermaid
erDiagram
    ENDPOINT {
        string endpoint_id PK
        string hostname
        string IP
        string OS
    }

    ALERT {
        string alert_id PK
        string endpoint_id FK
        string metadata_id FK
        string rule_id
        int rule_level
        string description
        timestamp timestamp
    }

    RISKSCORE {
        string risk_id PK
        string endpoint_id FK
        float score
        string classification
    }

    METADATA {
        string metadata_id PK
        string IP_address
        string geo_location
        string browser_info
    }

    ENDPOINT ||--o{ ALERT : generates
    ENDPOINT ||--o| RISKSCORE : assigned
    ALERT ||--o| METADATA : associated_with
```

---

## Scoring Model

### Threat Index Formula

```
Threat_Index(E) = Σ[ SevW(l) × CatM(g) × e^(-λ × t) ]
                  + Σ[ fw_weight × log(1 + count) ]
                  + Σ[ mitre_danger_weight ]
```

The score is composed of three additive components:

| Component | Description |
|-----------|-------------|
| **Base Score** | `severity_weight × category_multiplier × recency_factor` per alert |
| **Compliance Impact** | Log-scaled framework weight per compliance violation |
| **MITRE Impact** | Sum of tactic danger weights for observed ATT&CK tactics |

### Severity Weights

| Rule Level | Weight | Significance |
|:----------:|:------:|:-------------|
| 1 - 7 | 1.0 | Informational |
| 8 - 11 | 3.0 | Notable |
| 12 - 15 | 7.0 | Critical |

### Category Multipliers

| Alert Category | Multiplier |
|:---------------|:----------:|
| `malware` | 4.5x |
| `brute_force` | 3.5x |
| `rootcheck` | 2.5x |
| `authentication_failed` | 2.0x |
| `access_control` | 1.8x |
| `syscheck` | 1.5x |
| All others | 1.0x |

### Recency Decay

Alerts are weighted by how recently they occurred using exponential decay:

```
recency = e^(-0.02 × minutes_ago)
```

| Time Ago | Factor | Effect |
|:---------|:------:|:-------|
| Just now | 1.000 | Full weight |
| 30 min | 0.549 | Half weight |
| 1 hour | 0.301 | ~30% weight |
| 2 hours | 0.091 | ~9% weight |

### Compliance Framework Weights

| Framework | Weight |
|:----------|:------:|
| HIPAA | 3.0 |
| PCI-DSS | 2.5 |
| GDPR | 2.0 |
| NIST 800-53 | 1.5 |
| GPG13 | 1.0 |
| TSC | 0.8 |

### MITRE ATT&CK Danger Weights

| Tactic | Weight |
|:-------|:------:|
| Exfiltration | 10.0 |
| Impact | 9.0 |
| Command and Control | 8.0 |
| Lateral Movement | 8.0 |
| Privilege Escalation | 7.0 |
| Defense Evasion | 6.0 |
| Credential Access | 6.0 |
| Persistence | 5.0 |
| Execution | 5.0 |
| Discovery | 4.0 |
| Collection | 4.0 |
| Initial Access | 3.0 |
| Reconnaissance | 2.0 |

### Risk Tier Classification

| Tier | Score Range | Action |
|:-----|:----------:|:-------|
| **LOW** | 0 - 25 | Routine monitoring |
| **MEDIUM** | 25 - 60 | Analyst review and potential escalation |
| **HIGH** | 61 - 120 | Priority investigation required |
| **CRITICAL** | > 120 | Immediate response and containment |

---

## Dashboard

The dashboard is a single-page application built with HTML5, CSS3, and vanilla JavaScript. It fetches `risk_scores.json` and auto-refreshes every 60 seconds.

### Features

- **Endpoint Priority Queue** - Sortable risk table with color-coded tiers and threat score bars
- **KPI Summary** - Real-time counts of endpoints per risk tier
- **Threat Score Formula Banner** - Visual breakdown of the scoring components
- **Tier Distribution Chart** - Donut chart showing endpoint distribution across tiers
- **Threat Score Comparison** - Horizontal bar chart ranking all endpoints
- **Compliance Impact Panel** - Framework-level impact aggregation
- **MITRE ATT&CK Panel** - Observed tactics with danger weights
- **Alert Activity Timeline** - Visual scatter of alert events over time
- **Forensic Inspection Modal** - Per-endpoint deep-dive with:
  - Score decomposition (base + compliance + MITRE)
  - IP/Geolocation metadata
  - Browser metadata (analyst context)
  - Compliance framework impact bars
  - MITRE ATT&CK tactic breakdown
  - Top contributing rules with severity levels
- **Search and Filter** - Filter by tier, search by endpoint name, sort by score/alerts/name
- **JSON Export** - One-click export of full risk data

---

## Project Structure

```
SOC-Risk-Dashboard/
├── README.md
├── LICENSE
├── .gitignore
│
├── engine/
│   ├── soc_parser_scorer.py      # Risk scoring engine
│   └── run_scorer.sh             # Cron wrapper script
│
├── dashboard/
│   └── index.html                # Self-contained web dashboard
│
├── data/
│   └── risk_scores.sample.json   # Sample output for testing
│
├── docs/
│   └── diagrams/                 # Architecture & design diagrams
│       ├── component-diagram.png
│       ├── deployment-diagram.png
│       ├── er-diagram.png
│       ├── sequence-diagram.png
│       ├── usecase-diagram.png
│       ├── dfd-level0.png
│       ├── dfd-level1.png
│       ├── functional-testing.png
│       └── sprint-retrospective.png
│
└── paper/
    └── IEEE-SOC-Risk-Dashboard.pdf
```

---

## Prerequisites

- **Wazuh Manager** 4.x on Ubuntu 22.04 LTS (or compatible)
- **Wazuh Agent** deployed on monitored endpoints (Windows/Linux)
- **Python** 3.8+
- A modern web browser (Chrome, Firefox, Edge)

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/<your-username>/SOC-Risk-Dashboard.git
cd SOC-Risk-Dashboard
```

### 2. Configure Wazuh

Ensure JSON alert output is enabled in the Wazuh Manager configuration (`/var/ossec/etc/ossec.conf`):

```xml
<global>
  <jsonout_output>yes</jsonout_output>
</global>
```

Verify alerts are being written to:
```
/var/ossec/logs/alerts/alerts.json
```

### 3. Deploy Wazuh Agents

Install and register agents on target endpoints. Enable the following modules:
- **Syscheck** (File Integrity Monitoring)
- **Rootcheck** (Rootkit Detection)
- **Log Analysis** (Authentication, Syslog, Kernel)
- **SCA** (Security Configuration Assessment)

---

## Configuration

Edit the constants at the top of `engine/soc_parser_scorer.py`:

```python
ALERTS_FILE       = "/var/ossec/logs/alerts/alerts.json"
OUTPUT_FILE       = "risk_scores.json"
TIME_WINDOW_HOURS = 24
DEMO_MODE         = True       # Set False in production
LAMBDA_DECAY      = 0.02       # Recency decay rate (per minute)
```

---

## Usage

### Run the Risk Engine

```bash
cd engine
python3 soc_parser_scorer.py
```

This parses Wazuh alerts, computes risk scores, and writes `risk_scores.json`.

### Serve the Dashboard

```bash
cd dashboard
cp ../engine/risk_scores.json .
python3 -m http.server 8080
```

Open `http://localhost:8080` in your browser.

### Automate with Cron

```bash
chmod +x engine/run_scorer.sh

# Run every 5 minutes
crontab -e
*/5 * * * * /path/to/engine/run_scorer.sh
```

---

## Experimental Validation

Four attack scenarios were simulated to validate the scoring model:

| Scenario | Method | Rules Triggered | Expected Result |
|:---------|:-------|:----------------|:----------------|
| SSH Brute Force | Hydra | Rule 5503, Level 10 | Score escalation via `authentication_failures` multiplier |
| Port Scan | Nmap | Levels 5-9 | Moderate score accumulation |
| File Integrity Violation | Manual file modification | Rule 550, Levels 7/12 | High severity weight contribution |
| Combined Attack | All three simultaneous | Multiple | Highest cumulative score, HIGH tier |

### Results (Combined Scenario)

| Endpoint | Score | Tier |
|:---------|:-----:|:----:|
| WIN-SRV-01 | 112 | HIGH |
| LINUX-WEB-02 | 88 | HIGH |
| WIN-PC-04 | 57 | MEDIUM |
| WIN-HR-07 | 14 | LOW |

The system correctly surfaced high-activity endpoints that are invisible in per-event severity queues.

---

## Documentation

| Document | Description |
|:---------|:------------|
| [IEEE Paper](paper/IEEE-SOC-Risk-Dashboard.pdf) | Full research paper submitted to IEEE |
| [Component Diagram](docs/diagrams/component-diagram.png) | System component relationships |
| [Deployment Diagram](docs/diagrams/deployment-diagram.png) | Infrastructure deployment layout |
| [Sequence Diagram](docs/diagrams/sequence-diagram.png) | End-to-end data flow sequence |
| [ER Diagram](docs/diagrams/er-diagram.png) | Entity relationship model |
| [Use Case Diagram](docs/diagrams/usecase-diagram.png) | UML use case diagram |
| [DFD Level 0](docs/diagrams/dfd-level0.png) | Context-level data flow |
| [DFD Level 1](docs/diagrams/dfd-level1.png) | Detailed process-level data flow |
| [Functional Testing](docs/diagrams/functional-testing.png) | Test case results matrix |
| [Sprint Retrospective](docs/diagrams/sprint-retrospective.png) | Agile development retrospective |

---

## Tech Stack

| Layer | Technology |
|:------|:-----------|
| Endpoint Monitoring | Wazuh Agent 4.x |
| SIEM / Log Collection | Wazuh Manager 4.x |
| Risk Engine | Python 3.8+ |
| Dashboard | HTML5, CSS3, Vanilla JavaScript |
| Charting | Chart.js 4.x |
| Server | Python SimpleHTTPServer |
| OS (Manager) | Ubuntu 22.04 LTS |

---

## Authors

| Name | Role | Contact |
|:-----|:-----|:--------|
| **Jebarson Immanuel J** | Developer | ji5213@srmist.edu.in |
| **Niranjan K** | Developer | nk8819@srmist.edu.in |
| **Dr. Mahendran M** | Project Supervisor | mahendranm@srmist.edu.in |

Department of Networking and Communications
SRM Institute of Science and Technology, Chennai, India

---

## License

This project is licensed under the [MIT License](LICENSE).
