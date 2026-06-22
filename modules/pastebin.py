#!/usr/bin/env python3
"""NADAR — Paste Sites Monitor"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class PastebinModule(BaseModule):
    NAME = "pastebin"

    async def run(self) -> List[Finding]:
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain))
        return findings

    async def _search(self, domain):
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.post("https://html.duckduckgo.com/html/",
                    data={"q": f"site:pastebin.com OR site:paste.ee {domain}"})
                text = r.text
        except Exception:
            return []
        if domain not in text:
            return []
        return [self.make_finding(
            source="paste_sites", category="paste_mention",
            asset=domain, title=f"{domain} found in paste site results",
            description=f"{domain} appears in public paste site search. Manual check recommended.",
            confidence=40, tags=["pastebin","paste","mention"],
            evidence_url=f"https://duckduckgo.com/?q=site:pastebin.com+{domain}",
        )]
