#!/usr/bin/env python3
"""NADAR — Config Loader"""

import yaml
from pathlib import Path

DEFAULTS = {
    "target": "",
    "domains": [],
    "keywords": [],
    "export_dir": "./exports",
    "enabled_modules": ["crtsh","ransomware","github","urlscan","pastebin","leakix","hibp","shodan"],
    "api_keys": {"hibp":"","shodan":"","github":"","urlscan":"","leakix":""},
    "scan": {"timeout": 15, "max_concurrent": 5, "retry": 2},
    "notifications": {"slack_webhook": ""},
}


def load_config(path: str = "config.yaml") -> dict:
    config = dict(DEFAULTS)
    config_file = Path(path)
    if config_file.exists():
        with open(config_file, "r") as f:
            user_config = yaml.safe_load(f) or {}
        for key in ("api_keys", "scan", "notifications"):
            if key in user_config:
                config[key] = {**DEFAULTS.get(key, {}), **user_config.pop(key)}
        config.update(user_config)
    return config
