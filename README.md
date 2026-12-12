# Havoc0x — AI Bug Hunter

ML-Powered Website Vulnerability Scanner with AI Reasoning Engine.

## Quick Start

```bash
# Install
pip install -r requirements.txt

# Train model
python train.py --mode synthetic --samples 50000 --epochs 50

# Scan website
python scan.py --url https://target.com

# Full target scan
python scan.py --target https://target.com --max-pages 20

# Web UI
python run_web.py
# Open http://localhost:5000
# Admin: http://localhost:5000/admin

# Demo
python demo.py
```

## Architecture

```
Havoc0x/
├── src/
│   ├── core/           # ML model & training
│   │   ├── classifier.py   # Neural network (114→256→128→64→15)
│   │   └── trainer.py      # Training pipeline
│   ├── ai/             # AI engines
│   │   ├── reasoning_engine.py    # Main AI coordinator
│   │   ├── anomaly_detector.py    # Find unknown patterns
│   │   ├── chain_builder.py       # Combine bugs into chains
│   │   ├── code_analyzer.py       # Deep JS/HTML analysis
│   │   ├── smart_fuzzer.py        # Auto-generate payloads
│   │   ├── active_tester.py       # Send real requests
│   │   ├── full_active_ai.py      # 6-phase testing
│   │   ├── llm_engine.py          # LLM thinking (MIMO)
│   │   ├── mimo_unlimited.py      # Unlimited LLM analysis
│   │   ├── rag_knowledge.py       # Knowledge base (RAG)
│   │   ├── rag_engine.py          # RAG + LLM split tasks
│   │   ├── security_llm.py        # Security knowledge base
│   │   ├── thinking_ai.py         # 7-step thinking pipeline
│   │   ├── target_discovery.py    # Smart endpoint discovery
│   │   ├── baseline_engine.py     # False positive fixer
│   │   └── auto_learner.py        # Learn from scans
│   ├── scanner/        # Web scanner
│   │   ├── web_scanner.py         # HTTP scanner
│   │   └── inference.py           # ML inference + reports
│   ├── features/       # Feature extraction
│   │   └── extractor.py           # 114 features
│   ├── data/           # Dataset management
│   │   ├── dataset.py             # Dataset builder
│   │   ├── collector.py           # Data collector
│   │   └── converter.py           # Report converter
│   └── utils/          # Utilities
│       └── helpers.py
├── web/                # Web interface
│   ├── app.py          # Flask backend
│   └── templates/      # HTML templates
├── datasets/           # Training data (53 JSON files)
├── checkpoints/        # Model files (15 models)
├── reports/            # Scan reports
├── colab/              # Google Colab notebooks
├── train.py            # Training CLI
├── scan.py             # Scanner CLI
├── evaluate.py         # Evaluation CLI
├── demo.py             # Demo script
└── run_web.py          # Web UI launcher
```

## Features

- **114 input features** (URL, headers, body, cookies, JS, forms, API, CSP, cache, DNS)
- **15 vulnerability classes** (XSS, SQLi, SSTI, SSRF, IDOR, CSRF, auth bypass, etc.)
- **16 AI engines** (ML, anomaly detection, chain building, code analysis, fuzzing, active testing, LLM reasoning, RAG)
- **120+ bug types** covered
- **Web UI** with admin panel
- **Google Colab** training support (A100/H100 GPU)

## Models

| Model | Accuracy | Features |
|-------|----------|----------|
| ultimate_best | 98.91% | 114 features, 1M+ samples |
| session1-4 | 99%+ | Various configs |
| real_world | ~99% | Real exploit data |
| light | ~90% | Fast inference |

## Colab Training

Upload `colab/colab_ultimate.ipynb` + `ai-bug-hunter.zip` to Google Colab.
Select A100 GPU → Run All.

## License

For authorized security testing only.
