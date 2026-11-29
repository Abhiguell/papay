"""Start the Papay Security Lab service on the loopback interface.

    python run_lab.py

Environment variables (all optional):
    LAB_PORT             default 5800
    LAB_ALLOWED_ORIGINS  comma-separated loopback origins (default: Papay on :5500)
    LAB_PAIRING_CODE     fixed pairing code (default: random each start)
"""
from __future__ import annotations

import sys

from papay_lab import create_app
from papay_lab.config import LabConfig


def main() -> int:
    try:
        config = LabConfig.from_env()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    app = create_app(config)
    print("=" * 64)
    print(" Papay Security Lab - educational simulation service")
    print(f" Listening on http://{config.host}:{config.port} (loopback only)")
    print(f" Allowed Papay origins: {', '.join(config.allowed_origins)}")
    print(f" Pairing code: {config.pairing_code}")
    print(" Enter this code on the Security Lab page to connect.")
    print(" All data is synthetic. Press Ctrl+C to stop.")
    print("=" * 64, flush=True)
    app.run(host=config.host, port=config.port, debug=False, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
