from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from modules.recon import reconnaissance
from modules.crawler import crawl_website
from modules.headers import analyze_security_headers
from modules.cookies import analyze_cookies
from modules.tls_analysis import analyze_tls
from modules.vulnerability import scan_vulnerabilities
from modules.risk import calculate_risk
from reports.report import generate_reports


console = Console()

MAX_PAGES = 10
CRAWL_DELAY = 1


def display_section(title, data):

    table = Table(
        title=title,
        box=box.ROUNDED,
        header_style="bold cyan"
    )

    table.add_column("Property", style="bold")
    table.add_column("Result", overflow="fold")

    for key, value in data.items():

        if isinstance(value, dict):
            continue

        table.add_row(str(key), str(value))

    console.print(table)


def display_header_analysis(results):

    table = Table(
        title="SECURITY HEADER ANALYSIS",
        box=box.ROUNDED,
        header_style="bold cyan"
    )

    table.add_column("Header", style="bold")
    table.add_column("Status")
    table.add_column("Severity")
    table.add_column("Details", overflow="fold")

    for header, details in results.items():

        status = details.get("status", "Unknown")
        severity = details.get("severity", "-")

        if status == "Present":
            status_display = "[green]Present[/green]"
            description = details.get("value", "-")

        elif status == "Not Applicable":
            status_display = "[dim]Not Applicable[/dim]"
            description = details.get("recommendation", "-")

        elif status == "Missing":
            status_display = "[yellow]Missing[/yellow]"
            description = details.get("recommendation", "-")

        else:
            status_display = "[red]Misconfigured[/red]"
            description = details.get("recommendation", "-")

        table.add_row(
            header,
            status_display,
            severity,
            description
        )

    console.print(table)


def display_cookie_analysis(results):

    for cookie in results:

        console.print(
            f"\n[bold cyan]Cookie: "
            f"{cookie['cookie_name']}[/bold cyan]"
        )

        for attribute, value in cookie["attributes"].items():
            console.print(f"  {attribute}: {value}")

        if cookie["findings"]:

            for finding in cookie["findings"]:

                console.print(
                    f"  [yellow][{finding['severity']}] "
                    f"{finding['issue']}[/yellow]"
                )

                console.print(
                    f"  Recommendation: "
                    f"{finding['recommendation']}"
                )

        else:
            console.print(
                "[green]No findings detected.[/green]"
            )


def display_crawler_results(result):

    console.print(
        "\n[bold cyan]CRAWLER SUMMARY[/bold cyan]"
    )

    if result.get("error"):
        console.print(
            f"[red]Crawler error: {result['error']}[/red]"
        )
        return

    summary = {
        "Pages crawled": result.get("pages_crawled", 0),
        "Discovered URLs": len(
            result.get("discovered_urls", [])
        ),
        "Blocked URLs": len(
            result.get("blocked_urls", [])
        ),
        "Robots.txt status": result.get(
            "robots_txt", {}
        ).get("status", "Unknown"),
        "Query parameters": result.get(
            "parameter_inventory", {}
        )
    }

    display_section("CRAWLER RESULTS", summary)

    for page in result.get("results", []):

        console.print(
            f"\n[bold]Page:[/bold] "
            f"{page.get('url', 'Unknown')}"
        )

        console.print(
            f"  HTTP status: "
            f"{page.get('status_code', 'Unknown')}"
        )

        console.print(
            f"  Forms: {len(page.get('forms', []))}"
        )

        console.print(
            f"  JavaScript endpoints: "
            f"{len(page.get('javascript_endpoints', []))}"
        )

    if result.get("blocked_urls"):

        console.print("\n[yellow]Blocked URLs:[/yellow]")

        for item in result["blocked_urls"]:
            console.print(
                f"  {item.get('url')} — "
                f"{item.get('reason')}"
            )


def display_vulnerability_findings(findings):

    table = Table(
        title="VULNERABILITY ASSESSMENT FINDINGS",
        box=box.ROUNDED,
        header_style="bold cyan"
    )

    table.add_column("#", justify="right")
    table.add_column("Finding", style="bold")
    table.add_column("Category")
    table.add_column("Severity")
    table.add_column("Evidence", overflow="fold")

    for index, finding in enumerate(findings, start=1):

        severity = finding.get("severity", "Unknown")

        if severity in ("Critical", "High"):
            severity_display = f"[red]{severity}[/red]"

        elif severity == "Medium":
            severity_display = f"[yellow]{severity}[/yellow]"

        else:
            severity_display = f"[cyan]{severity}[/cyan]"

        table.add_row(
            str(index),
            finding.get("title", "Unknown"),
            finding.get("category", "Unknown"),
            severity_display,
            str(finding.get("evidence", "-"))
        )

    if not findings:
        console.print(
            "[green]No findings detected.[/green]"
        )

    else:
        console.print(table)

        for index, finding in enumerate(findings, start=1):

            console.print(
                f"\n[bold]{index}. "
                f"{finding['title']}[/bold]"
            )

            console.print(f"  {finding['description']}")

            console.print(
                f"  Recommendation: "
                f"{finding['recommendation']}"
            )


def display_risk_assessment(result):

    counts = result["severity_counts"]

    summary = {
        "Target": result["target"],
        "Total findings": result["total_findings"],
        "Custom risk score": result["risk_score"],
        "Overall risk level": result["risk_level"],
        "Scoring method": result["scoring_method"],
        "Critical": counts["Critical"],
        "High": counts["High"],
        "Medium": counts["Medium"],
        "Low": counts["Low"],
        "Informational": counts["Informational"]
    }

    display_section(
        "OVERALL RISK ASSESSMENT",
        summary
    )


def main():

    console.print(
        Panel(
            "[bold cyan]WebSleuth[/bold cyan]\n"
            "[white]Web Application Security Assessment Framework[/white]",
            border_style="cyan"
        )
    )

    target = input(
        "Enter authorised target URL: "
    ).strip()

    parsed = urlparse(target)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        console.print(
            "[bold red]Invalid HTTP/HTTPS target URL.[/bold red]"
        )
        return

    # 1. HTTP Reconnaissance

    console.print(
        "\n[bold yellow]1. Starting HTTP reconnaissance...[/bold yellow]"
    )

    recon_result = reconnaissance(target)

    if recon_result.get("error"):

        console.print(
            f"[bold red]Reconnaissance failed: "
            f"{recon_result['error']}[/bold red]"
        )
        return

    display_section(
        "HTTP RECONNAISSANCE",
        recon_result
    )

    # 2. Website Crawling

    console.print(
        "\n[bold yellow]2. Starting website crawling...[/bold yellow]"
    )

    crawler_result = crawl_website(
        target,
        max_pages=MAX_PAGES,
        delay=CRAWL_DELAY
    )

    display_crawler_results(crawler_result)

    # 3. Security Header Analysis

    console.print(
        "\n[bold yellow]3. Analysing security headers...[/bold yellow]"
    )

    response_headers = recon_result.get("headers", {})

    header_results = analyze_security_headers(
        response_headers,
        scheme=parsed.scheme
    )

    display_header_analysis(header_results)

    # 4. Cookie Security Analysis

    console.print(
        "\n[bold yellow]4. Analysing cookies...[/bold yellow]"
    )

    response_cookies = recon_result.get("cookies", [])

    cookie_results = analyze_cookies(response_cookies)

    if cookie_results:
        display_cookie_analysis(cookie_results)

    else:
        console.print(
            "[yellow]No Set-Cookie headers received.[/yellow]"
        )

    # 5. TLS Analysis

    if parsed.scheme == "https":

        console.print(
            "\n[bold yellow]5. Starting TLS analysis...[/bold yellow]"
        )

        try:
            tls_result = analyze_tls(
                parsed.hostname,
                parsed.port or 443
            )

            tls_summary = {
                key: value
                for key, value in tls_result.items()
                if key != "certificate"
            }

            display_section(
                "TLS CONNECTION",
                tls_summary
            )

            certificate = tls_result.get("certificate")

            if certificate:
                display_section(
                    "X.509 CERTIFICATE",
                    certificate
                )

        except Exception as error:
            console.print(
                f"[yellow]TLS analysis could not complete: "
                f"{error}[/yellow]"
            )

    else:
        console.print(
            "\n[yellow]TLS analysis skipped: HTTP target.[/yellow]"
        )

    # 6. Passive Vulnerability Assessment

    console.print(
        "\n[bold yellow]6. Running passive vulnerability checks...[/bold yellow]"
    )

    vulnerability_result = scan_vulnerabilities(
        target=target,
        recon_result=recon_result,
        crawler_result=crawler_result,
        header_results=header_results,
        cookie_results=cookie_results
    )

    display_vulnerability_findings(
        vulnerability_result["findings"]
    )

    # 7. Risk Assessment

    console.print(
        "\n[bold yellow]7. Calculating risk assessment...[/bold yellow]"
    )

    risk_result = calculate_risk(vulnerability_result)

    display_risk_assessment(risk_result)

    # 8. Report Generation

    console.print(
        "\n[bold yellow]8. Generating assessment reports...[/bold yellow]"
    )

    try:
        report_files = generate_reports(risk_result)

        console.print(
            Panel(
                "[green]Assessment reports generated successfully.[/green]\n\n"
                f"JSON: {report_files['json']}\n"
                f"HTML: {report_files['html']}",
                title="REPORT GENERATION",
                border_style="green"
            )
        )

    except (OSError, ValueError, TypeError) as error:

        console.print(
            f"[red]Report generation failed: {error}[/red]"
        )

    console.print(
        "\n[bold green]WebSleuth assessment completed.[/bold green]"
    )


if __name__ == "__main__":
    main()
