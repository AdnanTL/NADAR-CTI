#!/usr/bin/env python3
"""NADAR — crt.sh Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class CrtshModule(BaseModule):
    NAME = "crtsh"

    async def run(self) -> List[Finding]:
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain))
        return findings

    async def _search(self, domain: str) -> List[Finding]:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(url)
                r.raise_for_status()
                data = r.json()
        except Exception:
            return []

        seen = set()
        findings = []
        for item in data:
            for name in item.get("name_value", "").split("\n"):
                name = name.strip().lstrip("*.")
                if not name or name in seen or domain not in name:
                    continue
                seen.add(name)
                sensitive = any(kw in name for kw in ["admin","vpn","dev","staging","api","mail","ftp","ssh"])
                findings.append(self.make_finding(
                    source="crt.sh", category="certificate_transparency",
                    asset=name, title=f"Subdomain in CT logs: {name}",
                    description=f"Subdomain of {domain} found in Certificate Transparency logs.",
                    confidence=80 if sensitive else 50,
                    tags=["ct","subdomain","certificate"],
                    evidence_url=f"https://crt.sh/?q={name}", raw=item,
                ))
        return findings
