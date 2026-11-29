"""Start the Papay Security Lab API on the loopback interface.

    python run_lab.py

Environment variables:
    LAB_GATEWAY_URL      required  https://<project>.supabase.co/functions/v1/security-lab-gateway
    LAB_GATEWAY_SECRET   required  same value as the Edge Function's LAB_GATEWAY_SECRET (32+ chars)
    LAB_PORT             default 5800
    LAB_ALLOWED_ORIGINS  default http://localhost:5600,http://127.0.0.1:5600 (the Security Lab frontend)
    LAB_BASE_DIR         default this folder (data/ is created inside it)
    LAB_SYNC_INTERVAL    default 15 seconds (delivery retries + payment read-back)
"""
from __future__ import annotations

import os
import sys
import threading

from papay_lab import create_app
from papay_lab.config import LabConfig


def start_background_sync(app, interval: float) -> None:
    """Retry due event deliveries and read back ransom payment status from Papay."""
    engine = app.extensions["lab"].engine
    stop = threading.Event()

    def loop():
        while not stop.wait(interval):
            for task in (lambda: engine.deliver_pending(due_only=True), engine.sync_payments):
                try:
                    task()
                except Exception as exc:  # noqa: BLE001 - keep the loop alive; errors are logged per delivery
                    app.logger.warning("background sync: %s", exc)

    threading.Thread(target=loop, name="papay-lab-sync", daemon=True).start()


def main() -> int:
    try:
        config = LabConfig.from_env()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    app = create_app(config)
    start_background_sync(app, float(os.environ.get("LAB_SYNC_INTERVAL", "15")))
    print("=" * 64)
    print(" Papay Security Lab API - controlled, status-only simulations")
    print(f" Listening on http://{config.host}:{config.port} (loopback only)")
    print(f" Allowed frontend origins: {', '.join(config.allowed_origins)}")
    print(" Sign in on the Security Lab page with a Papay admin account.")
    print(" No files are touched; the Lab never moves money. Press Ctrl+C to stop.")
    print("=" * 64, flush=True)
    app.run(host=config.host, port=config.port, debug=False, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
