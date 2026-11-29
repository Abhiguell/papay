# Papay Security Lab service

Local, educational ransomware-behaviour simulation service for Papay. All data
is synthetic; nothing is encrypted, and nothing outside `sandbox/` is touched.

```bash
python -m venv .venv
```

Activate it (Windows: `.venv\Scripts\activate`; macOS/Linux: `source .venv/bin/activate`), then:

```bash
pip install -r requirements.txt
```

```bash
python run_lab.py
```

```bash
python -m pytest
```

Full documentation: [../docs/SECURITY_LAB.md](../docs/SECURITY_LAB.md).
