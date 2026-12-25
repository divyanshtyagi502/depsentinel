# DepSentinel

DepSentinel checks a Python package **before you install it** and explains why it looks risky. It reads the package’s code as text. It never installs, imports or runs it.

## Why

Developers and AI coding assistants can install the wrong package by mistake: a lookalike name, a made-up name, or code that runs during installation. Vulnerability scanners mainly report known flaws, so a newly published malicious package can slip through.

## How it works

```
package name
     │
     ├─► name check       edit distance, then a Siamese network
     ├─► PyPI metadata    age, releases, repository link
     ├─► safe download    checksum, size limits, no path escape
     ├─► AST analysis     exec, subprocess, network, secrets
     ├─► models           XGBoost and CodeBERT
     ▼
score + verdict + evidence ──► PostgreSQL
     ▲
CLI · FastAPI · Streamlit dashboard · MCP server · GitHub Action
```

| Score | Verdict | Advice |
|---|---|---|
| 0–34 | Low risk | Allow with normal caution |
| 35–69 | Medium risk | Review before installing |
| 70–100 | High risk | Block until reviewed |

If the package cannot be inspected, the result is **insufficient evidence**. The models can raise a low verdict to medium, but never lower one.

The LangGraph workflow (command line and MCP) investigates doubtful packages further: it shows the suspicious lines and also checks the wheel.

## Results

**Data:** malicious samples from [DataDog’s dataset](https://github.com/DataDog/malicious-software-packages-dataset) and popular PyPI packages. After removing duplicates: 445 malicious and 476 popular.

### Trained on older malware, tested on newer (185 packages)

| Method | Precision | Recall | False alarms | AUC |
|---|---|---|---|---|
| Rules only | 0.55 | 0.20 | 0.16 | 0.61 |
| Logistic Regression | 0.90 | 0.61 | 0.06 | 0.83 |
| XGBoost | 0.92 | 0.61 | 0.05 | 0.85 |
| CodeBERT | 1.00 | 0.71 | 0.00 | 0.89 |
| XGBoost + CodeBERT average | 1.00 | 0.70 | 0.00 | 0.93 |

“Rules only” here uses the code rules alone, without name or metadata checks.

### False alarms on 290 unseen, less popular packages

| Model | Flagged at score ≥ 0.5 |
|---|---|
| XGBoost | 13.8% |
| CodeBERT | 2.1% |
| Average of both | 1.7% |

### Typosquat detection

| Method | Generated fakes caught | False alarms |
|---|---|---|
| Edit distance | 88% | 6.2% |
| Siamese network | 89% | 7.7% |
| Either one | 99% | 10.7% |

The fakes were generated the same way as the Siamese training data, so these numbers are optimistic. On 1,815 real malicious package names (many are not typosquats), edit distance flagged 137 and adding the Siamese network raised this to 170.

### Experiments that did not work

- **Monotonic XGBoost**, meant to stop attackers lowering their score, reduced recall on newer attacks from 0.61 to 0.52 and raised false alarms from 0.05 to 0.14.
- **Description and code mismatch** using text embeddings scored an AUC of 0.41, so it is not part of the score. Missing descriptions were informative: 22% of malicious packages against 2% of popular ones.

## Setup (Windows)

You need Python 3.11, Git and PostgreSQL.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,dl,ui]"
createdb -U postgres depsentinel
```

If `createdb` is not found, it is in the `bin` folder of your PostgreSQL installation.

Create a `.env` file:

```
DB_PASSWORD='your_password'
```

Then create the tables:

```powershell
python -m alembic upgrade head
```

### Train the models (optional)

Model files are not stored in this repository. Without them, the scanner uses its rules only.

```powershell
git clone --depth 1 --no-checkout --filter=blob:none https://github.com/DataDog/malicious-software-packages-dataset ..\mal
python -m depsentinel.build_dataset ..\mal --n 500
python -m depsentinel.train
python -m depsentinel.siamese --dataset ..\mal
```

For CodeBERT, upload `scripts/colab_codebert.py`, `src/depsentinel/static.py` and `data/dataset.csv` to Google Colab with a GPU, run the script, and copy the `codebert_model` folder into `models/`.

> **Safety:** the dataset contains real malware. These scripts only read it in memory. Do not extract or install any sample.

## Usage

```powershell
python -m depsentinel.scanner requests          # one scan
python -m depsentinel.agent numpy               # scan and investigate
python -m uvicorn depsentinel.api:app           # API, docs at /docs
python -m streamlit run src\depsentinel\dashboard.py   # needs the API running
python -m depsentinel.ci pyproject.toml         # scan a project’s dependencies
python -m pytest -q                             # tests
```

### API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/scan` | Start a scan |
| GET | `/api/v1/scan/{scan_id}` | Status and result |
| GET | `/api/v1/package/{name}` | Package information |
| GET | `/api/v1/package/{name}/history` | Past scans |
| GET | `/api/v1/health` | Health check |

### MCP server

`.vscode/mcp.json` connects the server to VS Code. Tools: `scan_package`, `check_package_name`, `explain_findings` and `get_scan_history`. Code lines are not sent to the AI agent, to reduce the risk of prompt injection.

## Limitations

- A low-risk result does **not** prove a package is safe.
- Rule weights and thresholds are starting choices, not validated security boundaries. The model review rule was chosen after seeing test results.
- Popular packages are assumed to be safe. The test sets are small and come from single training runs.
- Static analysis misses heavily hidden code, compiled extensions and non-Python files.
- Only direct dependencies are scanned, and usually only one archive per package.
- GitHub Actions runs without the trained models, so it gives more false warnings.
- The API has no authentication. Run it on your own computer only.
- The MCP server advises an agent. It cannot stop an installation.

## Built with

Python, scikit-learn, XGBoost, PyTorch, Transformers (CodeBERT), LangGraph, MCP, FastAPI, PostgreSQL, SQLAlchemy, Alembic, Streamlit, pytest and GitHub Actions.