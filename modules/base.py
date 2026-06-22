#!/usr/bin/env python3
"""NADAR — Base Module"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import List, Optional
from core.scoring import score_finding


@dataclass
class Finding:
    id: str
    source: str
    category: str
    organization: str
    asset: str
    title: str
    description: str
    severity: str
    confidence: int
    tags: List[str] = field(default_factory=list)
    evidence_url: Optional[str] = None
    detected_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    raw: dict = field(default_factory=dict)

    def dict(self):
        return asdict(self)


class BaseModule(ABC):
    NAME = "base"

    def __init__(self, config: dict):
        self.config = config
        self.target = config.get("target", "")
        self.domains = config.get("domains", [])
        self.keywords = config.get("keywords", [])
        self.api_keys = config.get("api_keys", {})
        self.timeout = config.get("scan", {}).get("timeout", 15)

    @abstractmethod
    async def run(self) -> List[Finding]:
        pass

    def make_finding(self, source, category, asset, title, description,
                     confidence=60, tags=None, evidence_url=None, raw=None) -> Finding:
        severity = score_finding(category, confidence, asset, description)
        return Finding(
            id=f"{source}-{asset}-{hash(title) % 99999}",
            source=source, category=category, organization=self.target,
            asset=asset, title=title, description=description,
            severity=severity, confidence=confidence,
            tags=tags or [], evidence_url=evidence_url, raw=raw or {},
        )
