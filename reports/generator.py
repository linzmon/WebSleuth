"""
reports/generator.py
Renders the findings list to a standalone HTML report, and
optionally converts it to PDF if weasyprint is installed.
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import datetime

from jinja2 import Environment, FileSystemLoader

from core.finding import SEVERITY_ORDER

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")


def generate_html(target: str, findings: list, technologies: dict,
                   directories: list, output_path: str) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=True)
    template = env.get_template("report.html.j2")

    ordered = sorted(findings, key=lambda f: f.sort_key())
    counts = Counter(f.severity for f in findings)

    seen = set()
    remediation = []
    for f in ordered:
        if not f.recommendation:
            continue
        key = (f.title, f.recommendation)
        if key in seen:
            continue
        seen.add(key)
        remediation.append(f)

    html = template.render(
        target=target,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        findings=ordered,
        severity_order=SEVERITY_ORDER,
        counts=counts,
        total=len(findings),
        technologies=technologies,
        directories=directories,
        remediation=remediation,
    )

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return output_path


def generate_pdf(html_path: str, pdf_path: str) -> str | None:
    try:
        from weasyprint import HTML
    except ImportError:
        return None
    HTML(filename=html_path).write_pdf(pdf_path)
    return pdf_path
