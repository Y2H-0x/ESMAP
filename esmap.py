#!/usr/bin/env python3
"""Interactive CLI for scanning the local loopback interface with Nmap."""
from __future__ import annotations
import re
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

console = Console()


def prompt_ports() -> str:
    console.print("\n[bold cyan]Port Selection:[/bold cyan]")
    console.print("[1] All ports (-p-)")
    console.print("[2] Default top 1000 ports")
    console.print("[3] Custom ports / ranges (e.g. 80,443 or 1-1024)")

    choice = Prompt.ask("Choose ports", choices=["1", "2", "3"], default="2")
    if choice == "1":
        return "-p-"
    if choice == "3":
        custom = Prompt.ask("Enter ports/ranges").strip()
        return f"-p {custom}" if custom else ""
    return ""


def prompt_scan_options() -> str:
    console.print("\n[bold cyan]Nmap Flags & NSE Scripts:[/bold cyan]")
    console.print("Enter any Nmap options or scripts freely (e.g. -sSV -T4, --script http-title)")
    console.print("Press Enter to skip extra flags.")
    return Prompt.ask("Flags / Scripts", default="").strip()


def build_nmap_arguments() -> str:
    ports_arg = prompt_ports()
    extra_arg = prompt_scan_options()
    parts = [part for part in (extra_arg, ports_arg) if part]
    return " ".join(parts)


from shlex import join as shell_join

import nmap
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ezmap_app.reports import save_report
from ezmap_app.scanner import (
	DEFAULT_SCAN_ARGUMENTS,
	build_report,
	normalize_scan_arguments,
	normalize_target,
	run_scan,
)


console = Console()


def show_banner() -> None:
	"""Display the tool title and ethical notice before interaction begins."""
	banner = Text("ESMAP  |  LOCAL NMAP CONSOLE", style="bold cyan", justify="center")
	console.print(Panel(banner, border_style="cyan", padding=(1, 2)))


def prompt_target() -> str:
	"""Always ask for a target and accept only a loopback address or URL."""
	while True:
		raw_target = input("Target (localhost or loopback IP/URL): ")
		try:
			return normalize_target(raw_target)
		except ValueError as error:
			console.print(f"[yellow]{error} Try again.[/yellow]")


def choose_scan_options() -> list[str]:
	"""Read and validate scan options, using the standard scan when left blank."""
	console.print("\n[bold]Nmap options[/bold]")
	console.print("Enter supported flags, or press Enter for the standard scan.")
	console.print(f"[dim]Default: {' '.join(DEFAULT_SCAN_ARGUMENTS)}[/dim]")
	console.print("[dim]Examples: -sSV -T4 -p 80,443 | -sCV -p- | --top-ports 556[/dim]")
	while True:
		raw_options = input("Nmap options [Enter for default]: ")
		try:
			return normalize_scan_arguments(raw_options)
		except ValueError as error:
			console.print(f"[yellow]{error} Try again.[/yellow]")


def choose_timing() -> str:
	"""Choose a timing template from T1 to T5, defaulting to T3 on Enter."""
	console.print("\nTiming: T1 slowest, T2 slow, T3 balanced, T4 fast, T5 fastest")
	while True:
		choice = input("Timing template [T1-T5, default T3]: ").strip().upper() or "T3"
		if choice in {"T1", "T2", "T3", "T4", "T5"}:
			return f"-{choice}"
		console.print("[yellow]Enter a value from T1 to T5.[/yellow]")


def confirm_scan(command: str) -> str:
	"""Display the final command and prompt to run, reconfigure, or cancel."""
	console.print(Panel(command, title="Command preview", border_style="blue"))
	while True:
		choice = input("[R] Run, [C] Reconfigure, [Q] Quit: ").strip().lower()
		if choice in {"r", "c", "q"}:
			return choice
		console.print("[yellow]Choose R, C, or Q.[/yellow]")


def show_report(report: dict[str, object]) -> None:
	"""Display host status, port counts, services, and script results."""
	counts = report.get("counts", {})
	if not isinstance(counts, dict):
		counts = {}
	summary = Text()
	summary.append("Target: ", style="bold")
	summary.append(f"{report.get('target', 'unknown')}\n")
	summary.append("Host status: ", style="bold")
	summary.append(f"{report.get('host_status', 'unknown')}\n")
	summary.append("Scan duration: ", style="bold")
	summary.append(f"{report.get('duration_seconds', 0)} seconds\n")
	summary.append("Open: ", style="bold")
	summary.append(f"{counts.get('open', 0)}  ", style="green")
	summary.append("Filtered: ", style="bold")
	summary.append(f"{counts.get('filtered', 0)}  ", style="yellow")
	summary.append("Closed: ", style="bold")
	summary.append(str(counts.get("closed", 0)), style="red")
	console.print(Panel(summary, title="Scan summary", border_style="cyan"))

	table = Table(title="Port details")
	table.add_column("Port/Protocol", style="cyan")
	table.add_column("State")
	table.add_column("Service", style="green")
	table.add_column("Product & Version")
	table.add_column("NSE script output", max_width=48)
	ports = report.get("ports", [])
	if isinstance(ports, list):
		for port in ports:
			if not isinstance(port, dict):
				continue
			state = str(port.get("state", "unknown"))
			state_style = "green" if state == "open" else "yellow" if "filtered" in state else "red" if state == "closed" else "white"
			table.add_row(
				Text(f"{port.get('port', '?')}/{port.get('protocol', '?')}", style="cyan"),
				Text(state, style=state_style),
				Text(str(port.get("service", "-"))),
				Text(str(port.get("product_version", "-"))),
				Text(str(port.get("scripts", "-"))),
			)
	console.print(table)
	host_scripts = report.get("host_scripts", "")
	if host_scripts:
		console.print(Panel(Text(str(host_scripts)), title="Host-level NSE scripts", border_style="magenta"))


def offer_export(report: dict[str, object]) -> None:
	"""Ask whether to export the report as a TXT or JSON file."""
	while True:
		choice = input("Save this report? [y/n]: ").strip().lower()
		if choice in {"n", "no"}:
			return
		if choice in {"y", "yes"}:
			break
		console.print("[yellow]Enter y or n.[/yellow]")

	while True:
		file_format = input("Format [1=TXT, 2=JSON]: ").strip()
		if file_format in {"1", "2"}:
			extension = "txt" if file_format == "1" else "json"
			try:
				path = save_report(report, extension)
				console.print(f"[green]Report saved to {path}[/green]")
			except OSError as error:
				console.print(f"[red]Could not save report: {error}[/red]")
			return
		console.print("[yellow]Choose 1 or 2.[/yellow]")


def run_interactive_scan() -> bool:
	"""Run one target and options selection, preview, and scan cycle."""
	target = prompt_target()
	while True:
		arguments = choose_scan_options()
		command = shell_join(["nmap", *arguments, target])
		decision = confirm_scan(command)
		if decision == "q":
			return False
		if decision == "c":
			continue

		try:
			with console.status("Scanning validated target...", spinner="dots"):
				scan_result, duration = run_scan(arguments, target)
			report = build_report(scan_result, target, command, duration)
			show_report(report)
			offer_export(report)
		except nmap.PortScannerError as error:
			console.print(f"[red]Could not run Nmap: {error}[/red]")
			console.print("Check that Nmap is installed. Some scan options may require elevated privileges.")
		except Exception as error:
			console.print(f"[red]Unexpected error: {error}[/red]")
		return True


def main() -> None:
	"""Run the interactive interface and handle interrupts or end-of-input."""
	show_banner()
	try:
		while run_interactive_scan():
			answer = input("Run another local scan? [y/n]: ").strip().lower()
			if answer not in {"y", "yes"}:
				break
	except KeyboardInterrupt:
		console.print("\n[yellow]Stopped by user.[/yellow]")
	except EOFError:
		console.print("\n[yellow]Input ended; exiting safely.[/yellow]")
	console.print("[dim]Goodbye.[/dim]")


if __name__ == "__main__":
	main()
