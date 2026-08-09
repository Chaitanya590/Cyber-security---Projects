#!/usr/bin/env python3

"""
Linux Privilege Escalation Security Auditor
===========================================

A local Linux security enumeration tool designed to identify
configuration weaknesses that may contribute to privilege
escalation risks.

Author  : Cybersecurity Security Assessment Tool
Version : 3.0.0

Features
--------
- System information
- User and group enumeration
- Sudo configuration
- SUID / SGID binaries
- Linux capabilities
- Cron configuration
- Writable directories
- Sensitive file permissions
- Running processes
- Listening network services
- Environment variables
- Risk scoring
- Remediation recommendations
- JSON reporting

NOTE:
This tool performs security enumeration only.
It does NOT exploit vulnerabilities or attempt privilege escalation.
"""

import argparse
import json
import os
import platform
import pwd
import grp
import shutil
import stat
import subprocess
import time
from datetime import datetime

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
)
from rich.table import Table


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

VERSION = "3.0.0"

console = Console()

findings = []

scan_start = None
scan_end = None


# ============================================================
# SEVERITY CONFIGURATION
# ============================================================

SEVERITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "bold bright_red",
    "MEDIUM": "bold yellow",
    "LOW": "bold blue",
    "INFO": "bold cyan",
    "SAFE": "bold green",
}

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "ℹ️",
    "SAFE": "🟢",
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
    "INFO": 0,
    "SAFE": 0,
}


# ============================================================
# REMEDIATION DATABASE
# ============================================================

REMEDIATIONS = {
    "Sudo": (
        "Review sudo rules and remove unnecessary privileges. "
        "Avoid unrestricted NOPASSWD access."
    ),

    "SUID": (
        "Review whether the SUID permission is required. "
        "Remove unnecessary SUID permissions."
    ),

    "SGID": (
        "Review SGID binaries and remove the permission "
        "where it is not required."
    ),

    "Capabilities": (
        "Review assigned Linux capabilities and remove "
        "unnecessary capabilities."
    ),

    "Cron": (
        "Review scheduled tasks and ensure scripts are owned "
        "by trusted users and are not writable by unprivileged users."
    ),

    "Writable Directory": (
        "Restrict write permissions and ensure sensitive "
        "directories are not writable by unnecessary users."
    ),

    "Sensitive File": (
        "Review ownership and permissions of sensitive files "
        "and restrict modification privileges."
    ),

    "Network": (
        "Review exposed services and disable unnecessary "
        "network listeners."
    ),

    "User Privileges": (
        "Review group membership and remove unnecessary "
        "administrative privileges."
    ),
}


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def clear_screen():
    """Clear terminal screen."""
    console.clear()


def section(title):
    """Display a professional section header."""
    console.print()

    console.print(
        Panel(
            f"[bold cyan]{title}[/bold cyan]",
            border_style="cyan",
        )
    )


def severity_text(severity):
    """Return formatted severity text."""
    icon = SEVERITY_ICONS.get(severity, "•")
    style = SEVERITY_STYLES.get(severity, "white")

    return f"{icon} [{style}]{severity}[/{style}]"


def add_finding(
    severity,
    category,
    finding,
    details,
    recommendation=None,
):
    """Register a security finding."""

    if recommendation is None:
        recommendation = REMEDIATIONS.get(
            category,
            "Review the finding and apply appropriate security controls.",
        )

    findings.append(
        {
            "severity": severity,
            "category": category,
            "finding": finding,
            "details": details,
            "recommendation": recommendation,
        }
    )


def command_exists(command):
    """Check whether a command exists."""
    return shutil.which(command) is not None


def run_command(command, timeout=15):
    """
    Safely execute a local enumeration command.

    Returns stdout on success and an empty string on failure.
    """

    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        return result.stdout.strip()

    except subprocess.TimeoutExpired:
        return "Command timed out"

    except Exception:
        return ""


def format_permissions(path):
    """Return octal permissions for a file."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        return oct(mode)
    except (OSError, PermissionError):
        return "Unknown"


# ============================================================
# BANNER
# ============================================================

def banner():
    """Display application banner."""

    clear_screen()

    console.print(
        Panel.fit(
            """
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║             LINUX SECURITY ASSESSMENT SUITE                 ║
║                                                              ║
║                 PRIVILEGE AUDITOR v3.0                       ║
║                                                              ║
║        ENUMERATE  •  ASSESS  •  PRIORITIZE  •  REPORT       ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
            """,
            title="[bold cyan]CYBERSECURITY TOOL[/bold cyan]",
            border_style="cyan",
        )
    )

    console.print(
        "\n[dim]Local Linux privilege escalation security enumeration[/dim]"
    )

    console.print(
        "[dim]Enumeration only — exploitation is not performed.[/dim]\n"
    )


# ============================================================
# SYSTEM INFORMATION
# ============================================================

def system_info():
    """Collect operating system information."""

    section("01  |  SYSTEM INFORMATION")

    table = Table(
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    table.add_column("Property")
    table.add_column("Value")

    properties = {
        "Hostname": platform.node(),
        "Operating System": platform.system(),
        "Distribution": platform.platform(),
        "Kernel": platform.release(),
        "Architecture": platform.machine(),
        "Python": platform.python_version(),
    }

    for key, value in properties.items():
        table.add_row(key, str(value))

    console.print(table)

    add_finding(
        "SAFE",
        "System",
        "System information collected",
        f"{platform.system()} {platform.release()}",
    )


# ============================================================
# CURRENT USER
# ============================================================

def current_user():
    """Enumerate current user and group membership."""

    section("02  |  USER & GROUP INFORMATION")

    try:
        uid = os.getuid()
        gid = os.getgid()

        user = pwd.getpwuid(uid)
        username = user.pw_name

        groups = []

        for group in grp.getgrall():
            if username in group.gr_mem:
                groups.append(group.gr_name)

        # Include primary group
        try:
            primary_group = grp.getgrgid(gid).gr_name

            if primary_group not in groups:
                groups.append(primary_group)

        except KeyError:
            pass

        table = Table(
            box=box.ROUNDED,
            header_style="bold cyan",
        )

        table.add_column("Property")
        table.add_column("Value")

        table.add_row("Username", username)
        table.add_row("UID", str(uid))
        table.add_row("GID", str(gid))
        table.add_row(
            "Groups",
            ", ".join(groups) if groups else "None",
        )

        console.print(table)

        privileged_groups = {
            "sudo",
            "wheel",
            "adm",
            "docker",
            "lxd",
        }

        detected = privileged_groups.intersection(groups)

        if detected:

            add_finding(
                "HIGH",
                "User Privileges",
                "User belongs to potentially privileged group(s)",
                ", ".join(sorted(detected)),
            )

            console.print(
                "\n[bold yellow]⚠ Potentially privileged groups detected:[/bold yellow] "
                + ", ".join(sorted(detected))
            )

        else:

            add_finding(
                "SAFE",
                "User Privileges",
                "No commonly privileged groups detected",
                ", ".join(groups) if groups else "None",
            )

    except Exception as error:

        console.print(
            f"[red]User enumeration failed: {error}[/red]"
        )


# ============================================================
# SUDO
# ============================================================

def sudo_check():
    """Check sudo permissions."""

    section("03  |  SUDO CONFIGURATION")

    if not command_exists("sudo"):

        console.print(
            "[yellow]⚠ sudo command is not available.[/yellow]"
        )

        add_finding(
            "INFO",
            "Sudo",
            "Sudo command unavailable",
            "Unable to enumerate sudo permissions.",
        )

        return

    output = run_command(
        "sudo -n -l 2>/dev/null"
    )

    if not output:

        console.print(
            "[green]✓ No passwordless sudo permissions were detected.[/green]"
        )

        add_finding(
            "SAFE",
            "Sudo",
            "No accessible sudo permissions detected",
            "sudo -n -l returned no accessible rules.",
        )

        return

    console.print(
        Panel(
            output,
            title="[bold]SUDO RULES[/bold]",
            border_style="yellow",
        )
    )

    if "NOPASSWD" in output:

        add_finding(
            "HIGH",
            "Sudo",
            "NOPASSWD sudo rule detected",
            output,
        )

    else:

        add_finding(
            "MEDIUM",
            "Sudo",
            "Sudo permissions detected",
            output,
        )


# ============================================================
# SUID
# ============================================================

def suid_check():
    """Enumerate SUID binaries."""

    section("04  |  SUID BINARIES")

    console.print(
        "[cyan]Scanning filesystem for SUID binaries...[/cyan]"
    )

    command = (
        "find / "
        "-xdev "
        "-perm -4000 "
        "-type f "
        "-exec ls -ld {} \\; "
        "2>/dev/null"
    )

    output = run_command(command, timeout=30)

    if not output:

        console.print(
            "[green]✓ No SUID binaries discovered.[/green]"
        )

        add_finding(
            "SAFE",
            "SUID",
            "No SUID binaries discovered",
            "",
        )

        return

    lines = output.splitlines()

    table = Table(
        box=box.SIMPLE,
        header_style="bold cyan",
    )

    table.add_column("SUID Binary")

    for line in lines[:100]:
        table.add_row(line)

    console.print(table)

    add_finding(
        "MEDIUM",
        "SUID",
        f"{len(lines)} SUID binary entries discovered",
        "Review binaries for unnecessary privileged execution.",
    )


# ============================================================
# SGID
# ============================================================

def sgid_check():
    """Enumerate SGID binaries."""

    section("05  |  SGID BINARIES")

    console.print(
        "[cyan]Scanning filesystem for SGID binaries...[/cyan]"
    )

    command = (
        "find / "
        "-xdev "
        "-perm -2000 "
        "-type f "
        "-exec ls -ld {} \\; "
        "2>/dev/null"
    )

    output = run_command(command, timeout=30)

    if not output:

        console.print(
            "[green]✓ No SGID binaries discovered.[/green]"
        )

        add_finding(
            "SAFE",
            "SGID",
            "No SGID binaries discovered",
            "",
        )

        return

    lines = output.splitlines()

    table = Table(
        box=box.SIMPLE,
        header_style="bold cyan",
    )

    table.add_column("SGID Binary")

    for line in lines[:100]:
        table.add_row(line)

    console.print(table)

    add_finding(
        "LOW",
        "SGID",
        f"{len(lines)} SGID binary entries discovered",
        "Review SGID permissions for unnecessary privilege.",
    )


# ============================================================
# LINUX CAPABILITIES
# ============================================================

def capabilities_check():
    """Enumerate Linux file capabilities."""

    section("06  |  LINUX CAPABILITIES")

    getcap = shutil.which("getcap")

    if not getcap:

        console.print(
            "[yellow]⚠ getcap utility is not installed.[/yellow]"
        )

        add_finding(
            "INFO",
            "Capabilities",
            "Capability enumeration unavailable",
            "Install libcap utilities for complete assessment.",
        )

        return

    console.print(
        "[cyan]Scanning Linux file capabilities...[/cyan]"
    )

    output = run_command(
        "getcap -r / 2>/dev/null",
        timeout=30,
    )

    if not output:

        console.print(
            "[green]✓ No file capabilities discovered.[/green]"
        )

        add_finding(
            "SAFE",
            "Capabilities",
            "No file capabilities discovered",
            "",
        )

        return

    console.print(
        Panel(
            output,
            title="[bold]FILE CAPABILITIES[/bold]",
            border_style="yellow",
        )
    )

    add_finding(
        "MEDIUM",
        "Capabilities",
        "Linux file capabilities detected",
        output,
    )


# ============================================================
# CRON
# ============================================================

def cron_check():
    """Inspect common cron locations."""

    section("07  |  SCHEDULED TASKS")

    locations = [
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
    ]

    table = Table(
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    table.add_column("Location")
    table.add_column("Status")

    discovered = False

    for location in locations:

        if not os.path.exists(location):
            continue

        discovered = True

        if os.path.isfile(location):

            permissions = format_permissions(location)

            table.add_row(
                location,
                f"File | {permissions}",
            )

        else:

            try:

                entries = os.listdir(location)

                table.add_row(
                    location,
                    f"{len(entries)} entries",
                )

            except PermissionError:

                table.add_row(
                    location,
                    "Permission denied",
                )

    console.print(table)

    if discovered:

        add_finding(
            "LOW",
            "Cron",
            "Cron configuration discovered",
            "Review scheduled tasks and their script permissions.",
        )

    else:

        add_finding(
            "SAFE",
            "Cron",
            "No common cron configuration discovered",
            "",
        )


# ============================================================
# WRITABLE DIRECTORIES
# ============================================================

def writable_paths():
    """Check common writable directories."""

    section("08  |  WRITABLE DIRECTORIES")

    paths = [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/opt",
        "/usr/local/bin",
        "/usr/local/sbin",
    ]

    table = Table(
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    table.add_column("Directory")
    table.add_column("Exists")
    table.add_column("Writable")
    table.add_column("Permissions")

    writable_count = 0

    for path in paths:

        if not os.path.exists(path):
            continue

        writable = os.access(path, os.W_OK)
        permissions = format_permissions(path)

        if writable:

            writable_count += 1

            table.add_row(
                path,
                "YES",
                "[red]YES[/red]",
                permissions,
            )

        else:

            table.add_row(
                path,
                "YES",
                "[green]NO[/green]",
                permissions,
            )

    console.print(table)

    if writable_count:

        add_finding(
            "LOW",
            "Writable Directory",
            f"{writable_count} monitored directories are writable",
            "Review ownership and write permissions.",
        )

    else:

        add_finding(
            "SAFE",
            "Writable Directory",
            "No monitored writable directories detected",
            "",
        )


# ============================================================
# SENSITIVE FILES
# ============================================================

def sensitive_files():
    """Check permissions on sensitive system files."""

    section("09  |  SENSITIVE FILE PERMISSIONS")

    files = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/hosts",
        "/etc/group",
    ]

    table = Table(
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    table.add_column("File")
    table.add_column("Permissions")
    table.add_column("Writable")

    critical_count = 0

    for file_path in files:

        if not os.path.exists(file_path):
            continue

        try:

            permissions = format_permissions(file_path)
            writable = os.access(file_path, os.W_OK)

            if writable:

                critical_count += 1

                table.add_row(
                    file_path,
                    permissions,
                    "[red]YES[/red]",
                )

                add_finding(
                    "CRITICAL",
                    "Sensitive File",
                    f"{file_path} is writable",
                    (
                        "A sensitive system configuration file "
                        "is writable by the current process."
                    ),
                )

            else:

                table.add_row(
                    file_path,
                    permissions,
                    "[green]NO[/green]",
                )

        except PermissionError:

            table.add_row(
                file_path,
                "Unknown",
                "Permission denied",
            )

    console.print(table)

    if critical_count == 0:

        add_finding(
            "SAFE",
            "Sensitive File",
            "No monitored sensitive files are writable",
            "",
        )


# ============================================================
# RUNNING PROCESSES
# ============================================================

def running_processes():
    """Enumerate high CPU processes."""

    section("10  |  RUNNING PROCESSES")

    output = run_command(
        "ps aux --sort=-%cpu | head -20"
    )

    if output:

        console.print(
            Panel(
                output,
                title="[bold]TOP RUNNING PROCESSES[/bold]",
                border_style="cyan",
            )
        )

        add_finding(
            "INFO",
            "Processes",
            "Running processes enumerated",
            "Top CPU-consuming processes displayed.",
        )

    else:

        console.print(
            "[yellow]Unable to enumerate processes.[/yellow]"
        )


# ============================================================
# LISTENING PORTS
# ============================================================

def listening_ports():
    """Enumerate listening network services."""

    section("11  |  NETWORK SERVICES")

    if command_exists("ss"):

        output = run_command(
            "ss -tulpn 2>/dev/null"
        )

    elif command_exists("netstat"):

        output = run_command(
            "netstat -tulpn 2>/dev/null"
        )

    else:

        output = ""

    if output:

        console.print(
            Panel(
                output,
                title="[bold]LISTENING SERVICES[/bold]",
                border_style="cyan",
            )
        )

        add_finding(
            "LOW",
            "Network",
            "Listening network services discovered",
            "Review exposed services and disable unnecessary listeners.",
        )

    else:

        console.print(
            "[green]✓ No listening services detected or enumeration unavailable.[/green]"
        )

        add_finding(
            "INFO",
            "Network",
            "Network listener enumeration completed",
            "No listener information was returned.",
        )


# ============================================================
# ENVIRONMENT VARIABLES
# ============================================================

def environment():
    """Display security-relevant environment variables."""

    section("12  |  ENVIRONMENT VARIABLES")

    variables = [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "PWD",
        "LANG",
    ]

    table = Table(
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    table.add_column("Variable")
    table.add_column("Value")

    for variable in variables:

        value = os.environ.get(
            variable,
            "Not set",
        )

        table.add_row(
            variable,
            value,
        )

    console.print(table)

    add_finding(
        "INFO",
        "Environment",
        "Environment variables enumerated",
        "Security-relevant variables displayed.",
    )


# ============================================================
# ROOT USER CHECK
# ============================================================

def root_check():
    """Check whether the current process is running as root."""

    section("13  |  PRIVILEGE CONTEXT")

    uid = os.getuid()

    if uid == 0:

        console.print(
            "[bold red]⚠ Current process is running with UID 0 (root).[/bold red]"
        )

        add_finding(
            "INFO",
            "User Privileges",
            "Current process has root privileges",
            "The scanner is already running with administrative privileges.",
        )

    else:

        console.print(
            f"[green]✓ Current UID: {uid} — non-root context.[/green]"
        )


# ============================================================
# RISK CALCULATION
# ============================================================

def calculate_risk():
    """Calculate overall risk score."""

    score = 0

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
        "SAFE": 0,
    }

    for finding in findings:

        severity = finding["severity"]

        counts[severity] += 1

        score += SEVERITY_WEIGHTS.get(
            severity,
            0,
        )

    return score, counts


def risk_status(counts):
    """Determine overall risk status."""

    if counts["CRITICAL"] > 0:
        return "CRITICAL RISK", "red"

    if counts["HIGH"] > 0:
        return "HIGH RISK", "bright_red"

    if counts["MEDIUM"] > 0:
        return "MEDIUM RISK", "yellow"

    if counts["LOW"] > 0:
        return "LOW RISK", "blue"

    return "NO SIGNIFICANT FINDINGS", "green"


# ============================================================
# FINAL REPORT
# ============================================================

def final_report():
    """Display final security assessment."""

    section("FINAL SECURITY ASSESSMENT")

    score, counts = calculate_risk()

    status, status_color = risk_status(counts)

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    summary = Table(
        title="Risk Summary",
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    summary.add_column("Severity")
    summary.add_column("Count", justify="center")

    for severity in [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO",
        "SAFE",
    ]:

        summary.add_row(
            severity_text(severity),
            str(counts[severity]),
        )

    console.print(summary)

    console.print()

    # --------------------------------------------------------
    # Score
    # --------------------------------------------------------

    console.print(
        Panel(
            f"[bold]Risk Score:[/bold] {score}\n"
            f"[bold]Overall Status:[/bold] "
            f"[{status_color}]{status}[/{status_color}]",
            title="[bold cyan]SECURITY RATING[/bold cyan]",
            border_style="cyan",
        )
    )

    # --------------------------------------------------------
    # Findings
    # --------------------------------------------------------

    console.print()

    details = Table(
        title="Security Findings",
        box=box.ROUNDED,
        header_style="bold cyan",
    )

    details.add_column("Severity", width=15)
    details.add_column("Category", width=20)
    details.add_column("Finding", width=35)
    details.add_column("Recommendation")

    for finding in findings:

        details.add_row(
            severity_text(finding["severity"]),
            finding["category"],
            finding["finding"],
            finding["recommendation"],
        )

    console.print(details)

    # --------------------------------------------------------
    # Scan statistics
    # --------------------------------------------------------

    duration = 0

    if scan_start and scan_end:
        duration = scan_end - scan_start

    console.print()

    console.print(
        Panel(
            f"Total Findings : {len(findings)}\n"
            f"Risk Score     : {score}\n"
            f"Scan Duration  : {duration:.2f} seconds\n"
            f"Scanner Version: {VERSION}",
            title="[bold cyan]SCAN STATISTICS[/bold cyan]",
            border_style="cyan",
        )
    )


# ============================================================
# JSON REPORT
# ============================================================

def save_json_report(filename):
    """Save findings to JSON."""

    score, counts = calculate_risk()
    status, _ = risk_status(counts)

    report = {
        "tool": "Linux Privilege Escalation Security Auditor",
        "version": VERSION,
        "timestamp": datetime.now().isoformat(),
        "hostname": platform.node(),
        "username": pwd.getpwuid(os.getuid()).pw_name,
        "risk_score": score,
        "overall_status": status,
        "severity_counts": counts,
        "findings": findings,
    }

    try:

        with open(
            filename,
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(
                report,
                file,
                indent=4,
            )

        console.print(
            f"\n[green]✓ JSON report saved:[/green] {filename}"
        )

    except OSError as error:

        console.print(
            f"[red]✗ Failed to save report: {error}[/red]"
        )


# ============================================================
# SCAN ENGINE
# ============================================================

def run_check(name, function):

    with Progress(
        SpinnerColumn(),
        TextColumn(
            f"[cyan]Running {name}...[/cyan]"
        ),
        transient=True,
    ) as progress:

        task = progress.add_task(
            name,
            total=None,
        )

        try:

            function()

        except Exception as error:

            console.print(
                f"[red]Module error in {name}: {error}[/red]"
            )

            add_finding(
                "INFO",
                "Scanner",
                f"{name} module encountered an error",
                str(error),
            )

        finally:

            progress.remove_task(task)


def scan(full_scan=True):
    """Execute security assessment."""

    global scan_start
    global scan_end

    scan_start = time.time()

    banner()

    console.print(
        Panel(
            "[bold white]Initializing local security assessment...[/bold white]\n\n"
            "The scanner will enumerate the system for "
            "potential privilege-escalation indicators.",
            title="[bold cyan]SCAN INITIALIZATION[/bold cyan]",
            border_style="green",
        )
    )

    checks = [
        ("System Information", system_info),
        ("User & Groups", current_user),
        ("Privilege Context", root_check),
        ("Sudo Configuration", sudo_check),
        ("SUID Binaries", suid_check),
        ("SGID Binaries", sgid_check),
        ("Linux Capabilities", capabilities_check),
        ("Scheduled Tasks", cron_check),
        ("Writable Directories", writable_paths),
        ("Sensitive File Permissions", sensitive_files),
        ("Running Processes", running_processes),
        ("Network Services", listening_ports),
        ("Environment Variables", environment),
    ]

    if not full_scan:

        checks = [
            ("System Information", system_info),
            ("User & Groups", current_user),
            ("Privilege Context", root_check),
            ("Sudo Configuration", sudo_check),
            ("SUID Binaries", suid_check),
            ("Linux Capabilities", capabilities_check),
            ("Sensitive File Permissions", sensitive_files),
        ]

    for name, function in checks:

        run_check(
            name,
            function,
        )

    scan_end = time.time()

    final_report()


# ============================================================
# COMMAND LINE INTERFACE
# ============================================================

def parse_arguments():
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description=(
            "Linux Privilege Escalation Security Auditor "
            "- local enumeration tool"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:

  Full assessment:
      sudo python3 auditor.py

  Quick assessment:
      python3 auditor.py --quick

  Generate JSON report:
      python3 auditor.py --json report.json

  Quick scan with JSON output:
      python3 auditor.py --quick --json report.json

This tool performs enumeration only.
No exploitation or privilege escalation is performed.
        """,
    )

    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run a reduced security assessment",
    )

    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Save assessment results as JSON",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"Linux Privilege Auditor {VERSION}",
    )

    return parser.parse_args()


# ============================================================
# MAIN
# ============================================================

def main():

    args = parse_arguments()

    try:

        scan(
            full_scan=not args.quick
        )

        if args.json:

            save_json_report(
                args.json
            )

    except KeyboardInterrupt:

        console.print(
            "\n\n[yellow]⚠ Scan interrupted by user.[/yellow]"
        )

    except PermissionError:

        console.print(
            "\n[red]✗ Permission denied while accessing system resources.[/red]"
        )

    except Exception as error:

        console.print(
            f"\n[red]✗ Fatal error: {error}[/red]"
        )


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()