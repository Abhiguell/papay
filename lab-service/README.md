# Papay Security Lab API

Flask + SQLite API for controlled, status-only security simulations. It listens on
loopback only, accepts browser requests only from the Security Lab frontend
(`security-lab/`), and reaches Papay exclusively through the signed
`security-lab-gateway` Edge Function. No files are touched and no money moves.

```bash
python -m venv .venv
```

Activate it (Windows: `.venv\Scripts\activate`; macOS/Linux: `source .venv/bin/activate`), then:

```bash
pip install -r requirements.txt
```

Set `LAB_GATEWAY_URL` and `LAB_GATEWAY_SECRET`, then:

```bash
python run_lab.py
```

```bash
python -m pytest
```

Full documentation: [../docs/SECURITY_LAB.md](../docs/SECURITY_LAB.md).
