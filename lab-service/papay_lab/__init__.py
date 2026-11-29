"""Papay Security Lab service: controlled, status-only security simulations.

Simulations are records in the lab's own SQLite database. Nothing on any
device is read, encrypted, changed or deleted, and no Papay wallet or
transaction is touched. The service talks to Papay only through the signed
`security-lab-gateway` Edge Function and never holds Supabase credentials.
"""
from __future__ import annotations

from dataclasses import dataclass

from flask import Flask

from .config import LabConfig
from .engine import SimulationEngine
from .papay_gateway import Gateway, PapayGateway
from .security import install_security
from .storage import Storage


@dataclass
class LabServices:
    config: LabConfig
    storage: Storage
    gateway: Gateway
    engine: SimulationEngine


def create_app(config: LabConfig | None = None, gateway: Gateway | None = None) -> Flask:
    config = config or LabConfig.from_env()
    config.validate(require_gateway=gateway is None)
    storage = Storage(config.db_path)
    gateway = gateway or PapayGateway(config)
    engine = SimulationEngine(storage, gateway)

    app = Flask(__name__)
    app.json.sort_keys = False
    app.extensions["lab"] = LabServices(config, storage, gateway, engine)
    install_security(app, config)

    from .api import bp
    app.register_blueprint(bp)
    return app
