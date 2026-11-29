"""Papay Security Lab: a local, educational ransomware-behaviour simulation service.

Everything this service touches is synthetic: generated documents inside
``sandbox/``, records inside ``data/lab.sqlite3`` and fictional LAB credits.
It has no access to Papay's Supabase project or wallet.
"""
from __future__ import annotations

from dataclasses import dataclass

from flask import Flask

from .config import LabConfig
from .sandbox import Sandbox
from .security import install_security
from .simulation_engine import SimulationEngine
from .storage import Storage


@dataclass
class LabServices:
    config: LabConfig
    storage: Storage
    sandbox: Sandbox
    engine: SimulationEngine


def create_app(config: LabConfig | None = None) -> Flask:
    config = (config or LabConfig.from_env()).validate()
    storage = Storage(config.db_path)
    sandbox = Sandbox(config.sandbox_dir)
    engine = SimulationEngine(storage, sandbox, config)

    app = Flask(__name__)
    app.json.sort_keys = False
    app.extensions["lab"] = LabServices(config, storage, sandbox, engine)
    install_security(app, config)

    from .api import bp
    app.register_blueprint(bp)
    return app
