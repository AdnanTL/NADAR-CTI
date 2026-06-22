#!/usr/bin/env python3
"""NADAR — Have I Been Pwned Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class HibpModule(BaseModule):
    NAME = "hibp"

    async def run(self) -> List[Finding]:
        key = self.api_keys.get("hibp", "")
        if not key:
            return []
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain, key))
        return findings

    async def _search(self, domain, key):
        headers = {"hibp-api-key": key, "user-agent": "NADAR-CTI"}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}", headers=headers)
                if r.status_code == 404:
                    return []
                r.raise_for_status()
                data = r.json()
        except Exception:
            return []
        findings = []
        for email, breaches in data.items():
            findings.append(self.make_finding(
                source="haveibeenpwned", category="credential_exposure",
                asset=f"{email}@{domain}",
                title=f"Email exposed in {len(breaches)} breach(es)",
                description=f"{email}@{domain} found in: {', '.join(breaches)}.",
                confidence=95, tags=["hibp","credential","breach"] + breaches,
                evidence_url=f"https://haveibeenpwned.com/account/{email}@{domain}",
                raw={"email": email, "breaches": breaches},
            ))
        return findings
