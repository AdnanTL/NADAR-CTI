#!/usr/bin/env python3
"""NADAR — Shodan Module"""

import httpx
from typing import List
from modules.base import BaseModule, Finding

RISKY_PORTS = {22:"SSH",23:"Telnet",3389:"RDP",5900:"VNC",
               27017:"MongoDB",6379:"Redis",9200:"Elasticsearch",
               3306:"MySQL",5432:"PostgreSQL"}


class ShodanModule(BaseModule):
    NAME = "shodan"

    async def run(self) -> List[Finding]:
        key = self.api_keys.get("shodan", "")
        if not key:
            return []
        findings = []
        for domain in self.domains:
            findings.extend(await self._search(domain, key))
        return findings

    async def _search(self, domain, key):
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get("https://api.shodan.io/shodan/host/search",
                    params={"key": key, "query": f"hostname:{domain}", "minify": True})
                r.raise_for_status()
                matches = r.json().get("matches", [])
        except Exception:
            return []
        findings = []
        for match in matches:
            ip = match.get("ip_str", "")
            port = match.get("port", 0)
            service = RISKY_PORTS.get(port, f"Port {port}")
            vulns = match.get("vulns", {})
            findings.append(self.make_finding(
                source="shodan", category="public_service_exposure",
                asset=f"{ip}:{port}",
                title=f"{'⚠️ ' if port in RISKY_PORTS else ''}Service exposed: {service} on {ip}:{port}",
                description=f"Host {ip} exposes {service} publicly." +
                            (f" CVEs: {', '.join(list(vulns.keys())[:3])}" if vulns else ""),
                confidence=85 if (port in RISKY_PORTS or vulns) else 55,
                tags=["shodan","exposure",service.lower()],
                evidence_url=f"https://www.shodan.io/host/{ip}", raw=match,
            ))
        return findings
