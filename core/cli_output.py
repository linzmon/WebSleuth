"""
core/cli_output.py
Structured, readable CLI output for WebSleuth findings.

Uses `rich` for colour and tables when it's installed (recommended:
pip install rich). Falls back to clean plain-text output if `rich`
is not available, so the tool never crashes for lack of it.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from core.finding import Finding, SEVERITY_ORDER

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    RICH = True
except ImportError:
    RICH = False

SEVERITY_STYLE = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "bold yellow",
    "Low": "bold cyan",
    "Info": "dim white",
}
SEVERITY_TAG = {  # used in the plain-text fallback
    "Critical": "[CRIT]",
    "High": "[HIGH]",
    "Medium": "[MED ]",
    "Low": "[LOW ]",
    "Info": "[INFO]",
}


class Reporter:
    def __init__(self, target: str):
        self.target = target
        self.findings: list[Finding] = []
        self.started = datetime.now()
        self.console = Console() if RICH else None

    # ---------- banner / stages / live messages ----------
    def banner(self) -> None:
        if RICH:
            title = Text("WebSleuth", style="bold cyan")
            title.append("  web pentesting framework", style="dim")
            body = Text.assemble(
                ("Target : ", "bold"), f"{self.target}\n",
                ("Started: ", "bold"), self.started.strftime("%Y-%m-%d %H:%M:%S"),
            )
            self.console.print(Panel(body, title=title, border_style="cyan", expand=False))
        else:
            print("=" * 60)
            print(" WebSleuth - web pentesting framework")
            print(f" Target : {self.target}")
            print(f" Started: {self.started.strftime('%Y-%m-%d %H:%M:%S')}")
            print("=" * 60)

    def stage(self, name: str) -> None:
        if RICH:
            self.console.rule(f"[bold cyan]{name}")
        else:
            print(f"\n--- {name} ---")

    def info(self, msg: str) -> None:
        self._line("*", "cyan", msg)

    def ok(self, msg: str) -> None:
        self._line("+", "green", msg)

    def warn(self, msg: str) -> None:
        self._line("!", "yellow", msg)

    def error(self, msg: str) -> None:
        self._line("x", "red", msg)

    def _line(self, symbol: str, colour: str, msg: str) -> None:
        if RICH:
            self.console.print(f"[{colour}][{symbol}][/{colour}] {msg}")
        else:
            print(f"[{symbol}] {msg}")

    # ---------- findings ----------
    def add(self, finding: Finding) -> None:
        self.findings.append(finding)
        loc = finding.url + (f"  (param: {finding.parameter})" if finding.parameter else "")
        if RICH:
            style = SEVERITY_STYLE.get(finding.severity, "white")
            self.console.print(
                Text.assemble(
                    (f" {finding.severity.upper()} ", style), "  ",
                    (finding.title, "bold"), "  ", (loc, "dim"),
                )
            )
        else:
            tag = SEVERITY_TAG.get(finding.severity, "[    ]")
            print(f"{tag} {finding.title}  -  {loc}")

    def technologies(self, techs: dict) -> None:
        if RICH:
            table = Table(title="Detected Technologies", box=box.SIMPLE_HEAD, title_justify="left")
            table.add_column("Technology", style="bold")
            table.add_column("Version")
            for name, version in techs.items():
                table.add_row(name, version or "unknown")
            self.console.print(table)
        else:
            print("\nDetected Technologies:")
            for name, version in techs.items():
                print(f"  - {name}: {version or 'unknown'}")

    def directories(self, found: list) -> None:
        """found: list of (path, status_code, size_in_bytes)"""
        if RICH:
            table = Table(title="Discovered Paths", box=box.SIMPLE_HEAD, title_justify="left")
            table.add_column("Path", overflow="fold")
            table.add_column("Status", justify="right")
            table.add_column("Size", justify="right")
            for path, status, size in found:
                colour = "green" if status < 300 else "yellow" if status < 400 else "red"
                table.add_row(path, f"[{colour}]{status}[/{colour}]", str(size) if size is not None else "-")
            self.console.print(table)
        else:
            print("\nDiscovered Paths:")
            for path, status, size in found:
                print(f"  {status:<4} {path}  ({size if size is not None else '-'} bytes)")

    # ---------- final report ----------
    def _sorted(self) -> list:
        return sorted(self.findings, key=lambda f: f.sort_key())

    def summary(self) -> None:
        counts = Counter(f.severity for f in self.findings)
        elapsed = (datetime.now() - self.started).total_seconds()

        if RICH:
            self.console.print()
            self.console.rule("[bold]Scan Summary")
            table = Table(box=box.ROUNDED)
            table.add_column("Severity")
            table.add_column("Count", justify="right")
            for sev in SEVERITY_ORDER:
                table.add_row(Text(sev, style=SEVERITY_STYLE[sev]), str(counts.get(sev, 0)))
            table.add_section()
            table.add_row("[bold]Total[/bold]", f"[bold]{len(self.findings)}[/bold]")
            self.console.print(table)
            self.console.print(f"[dim]Completed in {elapsed:.1f}s[/dim]\n")
        else:
            print("\n=== Scan Summary ===")
            for sev in SEVERITY_ORDER:
                print(f"  {sev:<10}: {counts.get(sev, 0)}")
            print(f"  {'Total':<10}: {len(self.findings)}")
            print(f"Completed in {elapsed:.1f}s\n")

    def details(self) -> None:
        if not self.findings:
            self.ok("No findings. Target looks clean for the checks that were run.")
            return

        ordered = self._sorted()

        if RICH:
            overview = Table(title="Findings Overview", box=box.SIMPLE_HEAD, title_justify="left")
            overview.add_column("#", justify="right")
            overview.add_column("Severity")
            overview.add_column("Title", overflow="fold")
            overview.add_column("Location", overflow="fold")
            overview.add_column("Module")
            for i, f in enumerate(ordered, 1):
                overview.add_row(
                    str(i),
                    Text(f.severity, style=SEVERITY_STYLE.get(f.severity, "white")),
                    f.title,
                    f.url + (f" [{f.parameter}]" if f.parameter else ""),
                    f.module,
                )
            self.console.print(overview)

            for i, f in enumerate(ordered, 1):
                lines = Text()

                def row(label, value):
                    if value:
                        lines.append(f"{label:<15}", style="bold")
                        lines.append(f"{value}\n")

                row("URL", f.url)
                row("Parameter", f.parameter)
                row("Module", f.module)
                row("CWE", f.cwe)
                row("OWASP", f.owasp)
                row("Description", f.description)
                row("Evidence", f.evidence)
                row("Fix", f.recommendation)

                colour = SEVERITY_STYLE.get(f.severity, "white").split()[-1]
                self.console.print(
                    Panel(lines, title=f"[{i}] {f.title}", subtitle=f.severity,
                          border_style=colour, expand=True)
                )
        else:
            print("\n=== Findings ===")
            for i, f in enumerate(ordered, 1):
                print(f"\n[{i}] {f.title}  ({f.severity})")
                print(f"    URL        : {f.url}")
                if f.parameter:
                    print(f"    Parameter  : {f.parameter}")
                print(f"    Module     : {f.module}")
                if f.cwe:
                    print(f"    CWE        : {f.cwe}")
                if f.owasp:
                    print(f"    OWASP      : {f.owasp}")
                if f.description:
                    print(f"    Description: {f.description}")
                if f.evidence:
                    print(f"    Evidence   : {f.evidence}")
                if f.recommendation:
                    print(f"    Fix        : {f.recommendation}")

    def remediation(self) -> None:
        """A deduplicated, severity-ordered fix list - the actionable part
        of the report, separate from the raw per-instance findings above."""
        recs = [f for f in self._sorted() if f.recommendation]
        if not recs:
            return

        seen = set()
        rows = []
        for f in recs:
            key = (f.title, f.recommendation)
            if key in seen:
                continue
            seen.add(key)
            rows.append(f)

        if RICH:
            self.console.print()
            self.console.rule("[bold]Remediation Plan")
            table = Table(box=box.SIMPLE_HEAD)
            table.add_column("Severity")
            table.add_column("Issue", overflow="fold")
            table.add_column("Recommended Fix", overflow="fold")
            for f in rows:
                table.add_row(
                    Text(f.severity, style=SEVERITY_STYLE.get(f.severity, "white")),
                    f.title, f.recommendation,
                )
            self.console.print(table)
        else:
            print("\n=== Remediation Plan ===")
            for f in rows:
                print(f"  [{f.severity}] {f.title}")
                print(f"      Fix: {f.recommendation}")

    def finish(self, report_path: str | None = None) -> None:
        self.summary()
        self.details()
        self.remediation()
        if report_path:
            self.ok(f"Full report saved to {report_path}")
