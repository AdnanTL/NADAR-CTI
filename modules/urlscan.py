#!/usr/bin/env python3
"""NADAR — URLScan.io Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class UrlscanModule(BaseModule):
    NAME = "urlscan"

    async def run(self) -> List[Finding]:
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain))
        return findings

    async def _search(self, domain):
        headers = {}
        key = self.api_keys.get("urlscan", "")
        if key:
            headers["API-Key"] = key
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=10", headers=headers)
                r.raise_for_status()
                results = r.json().get("results", [])
        except Exception:
            return []
        findings = []
        for item in results:
            page = item.get("page", {})
            url = page.get("url", "")
            findings.append(self.make_finding(
                source="urlscan.io", category="urlscan_exposure",
                asset=url, title=f"URL scanned publicly: {url}",
                description=f"Page '{page.get('title','')}' on IP {page.get('ip','')} was publicly scanned.",
                confidence=55, tags=["urlscan","exposure"],
                evidence_url=item.get("result"), raw=item,
            ))
        return findings

