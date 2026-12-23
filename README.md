# VulnLens

### AI-Assisted Vulnerability Management Platform

VulnLens is a vulnerability management platform that combines security scanner findings, vulnerability intelligence, contextual risk prioritization, and local AI analysis in one dashboard.

## Features

- **Multi-Scanner Import:** Nmap, Trivy, Semgrep, OWASP ZAP, SARIF and CSV.
- **Finding Normalization:** Converts scanner results into a unified format.
- **Vulnerability Enrichment:** CVSS, EPSS and CISA KEV intelligence.
- **Risk Prioritization:** Contextual scoring based on severity, exploit intelligence and asset criticality.
- **AI Analysis:** Plain-language explanations, priority rationale and remediation recommendations.
- **Pattern Analysis:** Identifies recurring vulnerability patterns.
- **Baseline Comparison:** Tracks new, fixed and persistent findings.
- **Dashboard & Reports:** Vulnerability overview and report exports.

## Technology Stack

- Python and FastAPI
- HTML, CSS and JavaScript
- Ollama
- Foundation-Sec-8B-Instruct
- CVSS, EPSS and CISA KEV

## Requirements

- Python 3.10 or later
- Ollama for AI features
- Internet connection for live vulnerability intelligence
- Sufficient RAM and disk space for the AI model

## Installation

**1. Clone the repository**

```bash
git clone https://github.com/sidhaarrrthh/VulnLens.git
cd VulnLens
```

**2. Create and activate a virtual environment**

```bash
python -m venv .venv
```

Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

**3. Install dependencies**

```bash
python -m pip install -r requirements.txt
```

**4. Start the application**

```bash
python -m uvicorn server:app --host 127.0.0.1 --port 8000
```

Open: [http://127.0.0.1:8000](http://127.0.0.1:8000)

## AI Configuration

Install [Ollama](https://ollama.com/download), then download the model used during development:

```bash
ollama pull hf.co/DevQuasar/fdtn-ai.Foundation-Sec-8B-Instruct-GGUF:Q4_K_M
```

Ensure Ollama is running and configure the model in VulnLens settings.

**Note:** The AI model is downloaded separately and is not included in this repository. AI features require Ollama and the configured model. Core features may still work without them, with fallback analysis where supported.

## Usage

1. Import supported scanner reports.
2. Review normalized vulnerability findings.
3. Configure asset context and criticality.
4. Review CVSS, EPSS, KEV and contextual risk scores.
5. Run AI analysis for explanations and remediation guidance.
6. Review recurring patterns.
7. Compare scans against a saved baseline.
8. Export vulnerability reports.

## Project Structure

```text
VulnLens/
├── core.py
├── server.py
├── requirements.txt
├── README.md
└── static/
    ├── index.html
    ├── style.css
    ├── app.js
    └── fonts/
```

## Limitations

- Designed as a local, single-user prototype.
- Application data and baseline state are held in memory and are not persistent across server restarts.
- AI-generated recommendations require human verification.
- Live vulnerability intelligence requires internet access.

## Disclaimer

VulnLens is a research and demonstration prototype, not a replacement for professional vulnerability management or security validation.

## License

No open-source license has been assigned. All rights reserved unless otherwise stated.
