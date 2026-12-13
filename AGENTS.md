# AI Bug Hunter — Project Agents Guide
Wajib bahasa indonesia
## Project Structure
```
ai-bug-hunter/
├── config.json                # Project configuration
├── train.py                   # Model training CLI
├── scan.py                    # Website scanning CLI
├── evaluate.py                # Model evaluation CLI
├── requirements.txt           # Python dependencies
├── src/
│   ├── data/
│   │   ├── dataset.py         # Dataset builder & synthetic generator
│   │   └── collector.py       # Real data collector from websites
│   ├── features/
│   │   └── extractor.py       # 114-feature extraction pipeline
│   ├── models/
│   │   ├── classifier.py      # PyTorch model architectures
│   │   └── trainer.py         # Training loop & evaluation
│   ├── scanner/
│   │   ├── web_scanner.py     # HTTP scanner & endpoint discovery
│   │   └── inference.py       # AI inference & report generation
│   └── utils/
│       └── helpers.py         # Utility functions
├── datasets/                  # Training & test data (.npz, .json)
├── checkpoints/               # Model checkpoints (.pth)
└── reports/                   # Generated scan reports (.md, .json)
```

## Quick Start

### 1. Install Dependencies
```bash
pip install torch scikit-learn numpy pandas requests beautifulsoup4 lxml tldextract dnspython rich click
```

### 2. Train Model (Synthetic Data)
```bash
python train.py --mode synthetic --samples 20000 --epochs 50 --model full
```

### 3. Scan a Website
```bash
python scan.py --url https://example.com
python scan.py --target https://example.com --max-pages 20
python scan.py --urls-file urls.txt --output reports/scan.md --json
```

### 4. Evaluate Model
```bash
python evaluate.py --model checkpoints/best_model.pth --generate-test 5000
```

### 5. Collect Real Training Data
```bash
python -m src.data.collector --target https://example.com --max-pages 30
```

## Model Architecture

### Full Model (BugHunterEnsemble)
- FeatureAttention: Squeeze-and-excitation over 114 input features
- VulnerabilityClassifier: 114→256→128→64→15 with residual connections
- Multi-label head for overlapping vulnerability detection

### Light Model (BugHunterLight)
- 114→64→32→15 simple feedforward for fast inference

## Feature Engineering (114 features)
- URL features: length, depth, params, entropy, sensitive paths
- Header features: security headers, CORS, server version, cookie flags
- Body features: XSS/SQLi patterns, forms, scripts, error leaks, PII
- Response features: status code, timing, content type
- DNS features: MX, SPF, DMARC, DKIM, domain age
- Cookie features: SameSite, HttpOnly, Secure, session ID detection
- JS features: postMessage, localStorage, dynamic scripts, prototype pollution, eval variants
- Form features: external action, GET+password, autocomplete, CSRF, multipart tokens
- API features: GraphQL, introspection, REST IDs, CORS credentials, WebSocket
- CSP features: unsafe-inline/eval, wildcards, directives, HSTS, nosniff
- Cache features: Cache-Control, no-store, Pragma, charset, Vary
- Tech features: framework detection (React/Vue/Angular/jQuery/Next.js), CMS detection, stack traces
- Auth features: JWT tokens, price/quantity fields, role fields, OAuth params, session IDs

## Vulnerability Categories (15 classes)
| ID | Category | Severity |
|----|----------|----------|
| 0 | secure | 0 |
| 1 | xss | HIGH |
| 2 | sqli | CRITICAL |
| 3 | csrf_missing | HIGH |
| 4 | idor | HIGH |
| 5 | info_leak | MEDIUM |
| 6 | misconfig | MEDIUM |
| 7 | auth_bypass | CRITICAL |
| 8 | ssrf | HIGH |
| 9 | open_redirect | MEDIUM |
| 10 | session_fixation | MEDIUM |
| 11 | clickjacking | MEDIUM |
| 12 | cors_misconfig | HIGH |
| 13 | rate_limit_missing | MEDIUM |
| 14 | sensitive_data_exposure | HIGH |

## Commands Reference
| Command | Purpose |
|---------|---------|
| `python train.py --mode synthetic` | Train with synthetic data |
| `python train.py --mode real --data-path data.json` | Train with real collected data |
| `python train.py --resume` | Resume training from checkpoint |
| `python scan.py --url URL` | Quick scan single URL |
| `python scan.py --target URL` | Full target analysis |
| `python scan.py --urls-file file.txt` | Batch scan multiple URLs |
| `python evaluate.py --model path.pth` | Evaluate model performance |
| `python -m src.data.collector --target URL` | Collect real training data |
