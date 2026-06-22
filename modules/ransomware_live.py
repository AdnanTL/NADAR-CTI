#!/usr/bin/env python3
"""NADAR — Ransomware.live Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class RansomwareModule(BaseModule):
    NAME = "ransomware"

    async def run(self) -> List[Finding]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get("https://api.ransomware.live/victims")
                r.raise_for_status()
                victims = r.json()
        except Exception:
            return []

        terms = [self.target.lower()] + [d.lower() for d in self.domains]
        findings = []
        for victim in victims:
            combined = " ".join(str(v) for v in victim.values()).lower()
            if any(t in combined for t in terms):
                group = victim.get("group_name", "Unknown")
                findings.append(self.make_finding(
                    source="ransomware.live", category="ransomware_mention",
                    asset=self.target,
                    title=f"Ransomware claim by {group}: {victim.get('post_title','')}",
                    description=f"Group {group} claimed an attack on {self.target}.",
                    confidence=90, tags=["ransomware", group.lower()],
                    evidence_url=victim.get("post_url"), raw=victim,
                ))
        return findings
