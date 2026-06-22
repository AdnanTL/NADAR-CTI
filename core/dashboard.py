#!/usr/bin/env python3
"""NADAR — Live Terminal Dashboard"""

import asyncio
from datetime import datetime
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.text import Text
from rich import box
from core.scoring import SEVERITY_COLOR, SEVERITY_EMOJI

console = Console()

BANNER = """
███╗   ██╗ █████╗ ██████╗  █████╗ ██████╗ 
████╗  ██║██╔══██╗██╔══██╗██╔══██╗██╔══██╗
██╔██╗ ██║███████║██║  ██║███████║██████╔╝
██║╚██╗██║██╔══██║██║  ██║██╔══██║██╔══██╗
██║ ╚████║██║  ██║██████╔╝██║  ██║██║  ██║
╚═╝  ╚═══╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
      Cyber Threat Intelligence v1.0
"""


class Dashboard:
    def __init__(self, scanner, config):
        self.scanner = scanner
        self.config = config

    def _build_table(self):
        table = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan", border_style="dim", expand=True)
        table.add_column("Time", style="dim", width=10)
        table.add_column("Severity", width=12)
        table.add_column("Source", width=16)
        table.add_column("Asset", width=32)
        table.add_column("Title")
        for f in self.scanner.findings[-30:]:
            fd = f if isinstance(f, dict) else f.dict()
            sev = fd.get("severity", "LOW")
            ts = str(fd.get("detected_at", ""))[:19].split("T")[-1]
            table.add_row(
                ts,
                Text(f"{SEVERITY_EMOJI.get(sev,'')} {sev}", style=SEVERITY_COLOR.get(sev,"white")),
                fd.get("source", ""),
                fd.get("asset", "")[:40],
                fd.get("title", "")[:60],
            )
        return table

    def _build_stats(self):
        counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for f in self.scanner.findings:
            fd = f if isinstance(f, dict) else f.dict()
            s = fd.get("severity","LOW")
            counts[s] = counts.get(s, 0) + 1
        elapsed = (datetime.utcnow() - self.scanner.start_time).seconds if self.scanner.start_time else 0
        done = sum(1 for v in self.scanner.source_status.values() if v.startswith("done"))
        total = len(self.scanner.source_status) or 1
        stats = (
            f"[bold]Target:[/bold] {self.config.get('target')}  "
            f"[bold]Elapsed:[/bold] {elapsed}s  "
            f"[bold]Sources:[/bold] {done}/{total}\n"
            f"[red]● CRITICAL {counts['CRITICAL']}[/red]  "
            f"[yellow]● HIGH {counts['HIGH']}[/yellow]  "
            f"[cyan]● MEDIUM {counts['MEDIUM']}[/cyan]  "
            f"[green]● LOW {counts['LOW']}[/green]  "
            f"[bold]TOTAL: {len(self.scanner.findings)}[/bold]"
        )
        return Panel(stats, title="[bold cyan]NADAR v1.0[/bold cyan]", border_style="cyan")

    async def run(self):
        console.print(Text(BANNER, style="bold cyan"))
        scan_task = asyncio.create_task(self.scanner.run_all())
        with Live(console=console, refresh_per_second=2) as live:
            while not scan_task.done():
                layout = Layout()
                layout.split_column(Layout(self._build_stats(), size=5), Layout(self._build_table()))
                live.update(layout)
                await asyncio.sleep(0.5)
        console.print(self._build_stats())
        console.print(self._build_table())
        console.print(f"[bold green]\n[+] Done! {len(self.scanner.findings)} findings.[/bold green]")
