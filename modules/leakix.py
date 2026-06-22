#!/usr/bin/env python3
"""NADAR — LeakIX Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class LeakixModule(BaseModule):
    NAME = "leakix"

    async def run(self) -> List[Finding]:
        key = self.api_keys.get("leakix", "")
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain, key))
        return findings

    async def _search(self, domain, key):
        headers = {"accept": "application/json"}
        if key:
            headers["api-key"] = key
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(f"https://leakix.net/api/search?scope=leak&q={domain}", headers=headers)
                if r.status_code in (401, 403):
                    return []
                data = r.json()
        except Exception:
            return []
        findings = []
        for item in (data if isinstance(data, list) else []):
            host = item.get("host", domain)
            findings.append(self.make_finding(
                source="leakix.net", category="infrastructure_leak",
                asset=host, title=f"Infrastructure exposure on {host}",
                description=item.get("summary", f"LeakIX detected exposure on {host}."),
                confidence=70, tags=["leakix","infrastructure"],
                evidence_url=f"https://leakix.net/host/{host}", raw=item,
            ))
        return findings
