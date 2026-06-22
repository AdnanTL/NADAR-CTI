#!/usr/bin/env python3
"""NADAR — Async Scanner Orchestrator"""

import asyncio
import json
import csv
from datetime import datetime
from pathlib import Path

from modules.crtsh import CrtshModule
from modules.ransomware_live import RansomwareModule
from modules.github_leaks import GithubLeaksModule
from modules.urlscan import UrlscanModule
from modules.pastebin import PastebinModule
from modules.leakix import LeakixModule
from modules.hibp import HibpModule
from modules.shodan import ShodanModule

MODULE_REGISTRY = {
    "crtsh":      CrtshModule,
    "ransomware": RansomwareModule,
    "github":     GithubLeaksModule,
    "urlscan":    UrlscanModule,
    "pastebin":   PastebinModule,
    "leakix":     LeakixModule,
    "hibp":       HibpModule,
    "shodan":     ShodanModule,
}


class Scanner:
    def __init__(self, config: dict):
        self.config = config
        self.findings = []
        self.source_status = {}
        self.start_time = None

    async def run_module(self, name, module_cls):
        try:
            self.source_status[name] = "running"
            module = module_cls(self.config)
            results = await module.run()
            self.findings.extend(results)
            self.source_status[name] = f"done ({len(results)} findings)"
            return results
        except Exception as e:
            self.source_status[name] = f"error: {e}"
            return []

    async def run_all(self):
        self.start_time = datetime.utcnow()
        self.findings = []
        enabled = self.config.get("enabled_modules", list(MODULE_REGISTRY.keys()))
        sem = asyncio.Semaphore(self.config.get("scan", {}).get("max_concurrent", 5))

        async def run_with_sem(name, cls):
            async with sem:
                return await self.run_module(name, cls)

        tasks = [run_with_sem(n, c) for n, c in MODULE_REGISTRY.items() if n in enabled]
        await asyncio.gather(*tasks)
        self._export()
        return self.findings

    def _export(self):
        export_dir = Path(self.config.get("export_dir", "./exports"))
        export_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        slug = self.config.get("target", "org").lower().replace(" ", "_")
        base_name = f"nadar_{slug}_{ts}"
        findings_data = [f if isinstance(f, dict) else f.dict() for f in self.findings]

        # JSON
        with open(export_dir / f"{base_name}.json", "w") as jf:
            json.dump({
                "tool": "NADAR v1.0",
                "target": self.config.get("target"),
                "domains": self.config.get("domains"),
                "scan_date": self.start_time.isoformat(),
                "total_findings": len(findings_data),
                "findings": findings_data,
            }, jf, indent=2, default=str)

        # CSV
        if findings_data:
            keys = ["id","source","category","severity","asset","title","description","detected_at"]
            with open(export_dir / f"{base_name}.csv", "w", newline="") as cf:
                writer = csv.DictWriter(cf, fieldnames=keys, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(findings_data)

        # HTML
        self._export_html(export_dir / f"{base_name}.html", findings_data)
        print(f"[+] Exports → {export_dir}/{base_name}.[json|csv|html]")

    def _export_html(self, path, findings):
        rows = ""
        for f in findings:
            sev = f.get("severity", "LOW")
            color = {"CRITICAL":"#e74c3c","HIGH":"#e67e22","MEDIUM":"#f1c40f","LOW":"#2ecc71"}.get(sev,"#aaa")
            rows += f"<tr><td><span style='color:{color};font-weight:bold'>{sev}</span></td><td>{f.get('source','')}</td><td>{f.get('asset','')}</td><td>{f.get('title','')}</td><td>{f.get('detected_at','')}</td></tr>"
        html = f"""<!DOCTYPE html><html><head><meta charset='UTF-8'><title>NADAR Report</title>
<style>body{{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:2rem}}
h1{{color:#58a6ff}}table{{width:100%;border-collapse:collapse;margin-top:1rem}}
th{{background:#161b22;color:#58a6ff;padding:.6rem 1rem;text-align:left}}
td{{padding:.5rem 1rem;border-bottom:1px solid #21262d}}tr:hover{{background:#161b22}}</style></head>
<body><h1>🛡️ NADAR v1.0 — CTI Report</h1>
<p>Target: <strong>{self.config.get('target')}</strong> | Findings: {len(findings)}</p>
<table><thead><tr><th>Severity</th><th>Source</th><th>Asset</th><th>Title</th><th>Date</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""
        path.write_text(html)

