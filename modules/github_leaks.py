#!/usr/bin/env python3
"""NADAR — GitHub Leak Scanner"""

import httpx
from typing import List
from modules.base import BaseModule, Finding


class GithubLeaksModule(BaseModule):
    NAME = "github"
    PATTERNS = ["password","secret","api_key","token","credentials","private_key"]

    async def run(self) -> List[Finding]:
        token = self.api_keys.get("github", "")
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        findings = []
        for domain in self.domains:
            for pattern in self.PATTERNS[:4]:
                findings.extend(await self._search(domain, pattern, headers))
        return findings

    async def _search(self, domain, pattern, headers):
        url = "https://api.github.com/search/code"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(url, headers=headers, params={"q": f'"{domain}" {pattern}', "per_page": 5})
                if r.status_code in (403, 422, 429):
                    return []
                r.raise_for_status()
                items = r.json().get("items", [])
        except Exception:
            return []
        findings = []
        for item in items:
            repo = item.get("repository", {}).get("full_name", "")
            findings.append(self.make_finding(
                source="github", category="github_leak",
                asset=f"{repo}/{item.get('path','')}",
                title=f"Potential leak in public repo: {repo}",
                description=f'Keyword "{pattern}" + "{domain}" found in {repo}.',
                confidence=65, tags=["github","leak",pattern],
                evidence_url=item.get("html_url"), raw=item,
            ))
        return findings
