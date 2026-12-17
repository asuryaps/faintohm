import argparse
import json
import socket
import sys
import time
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from faintohm._core import scan_ports, sniff_packets

console = Console()


def parse_ports(port_spec: str) -> list[int]:
    ports: set[int] = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"invalid port: {p}")
            ports.add(p)
    return sorted(ports)


def get_default_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def run_scan(target: str, port_spec: str, timeout: int, concurrency: int, as_json: bool = False):
    ports = parse_ports(port_spec)
    t0 = time.perf_counter()
    results = scan_ports(target, ports, timeout, concurrency)
    elapsed = time.perf_counter() - t0

    payload = {
        "target": target,
        "scanned": len(ports),
        "elapsed_sec": round(elapsed, 3),
        "open_ports": [
            {"port": p, "service": svc, "banner": b} for p, svc, b in results
        ],
    }

    if as_json:
        print(json.dumps(payload, indent=2))
        return payload

    console.print(
        f"\n[bold cyan]faintohm[/bold cyan] :: target=[white]{target}[/white] "
        f"ports={len(ports)} time={elapsed:.2f}s"
    )

    if not results:
        console.print("[yellow]no open ports found[/yellow]")
        return payload

    table = Table(show_header=True, header_style="bold")
    table.add_column("PORT", style="green", width=10)
    table.add_column("STATE", width=8)
    table.add_column("SERVICE", style="cyan", width=14)
    table.add_column("BANNER", style="dim")

    for port, service, banner in results:
        table.add_row(f"{port}/tcp", "open", service, banner or "-")

    console.print(table)
    return payload


def run_sniff(bind_ip: str | None, duration: int, count: int, as_json: bool = False):
    ip = bind_ip or get_default_ip()
    console.print(
        f"\n[bold cyan]faintohm[/bold cyan] :: sniffing on [white]{ip}[/white] "
        f"(duration={duration}s, limit={count})"
    )

    packets = sniff_packets(ip, duration, count)
    payload = [
        {
            "proto": proto,
            "src": f"{sip}:{sp}" if sp else sip,
            "dst": f"{dip}:{dp}" if dp else dip,
            "bytes": size,
            "preview": prev,
        }
        for proto, sip, sp, dip, dp, prev, size in packets
    ]

    if as_json:
        print(json.dumps(payload, indent=2))
        return payload

    if not packets:
        console.print("[yellow]no packets captured in window[/yellow]")
        return payload

    table = Table(show_header=True, header_style="bold")
    table.add_column("PROTO", style="magenta", width=7)
    table.add_column("SOURCE", style="green", width=22)
    table.add_column("DESTINATION", style="cyan", width=22)
    table.add_column("LEN", justify="right", width=6)
    table.add_column("PAYLOAD", style="dim")

    for proto, sip, sp, dip, dp, prev, size in packets:
        src = f"{sip}:{sp}" if sp else sip
        dst = f"{dip}:{dp}" if dp else dip
        table.add_row(proto, src, dst, str(size), prev)

    console.print(table)
    return payload


def cmd_scan(args: argparse.Namespace) -> None:
    try:
        run_scan(args.target, args.ports, args.timeout, args.concurrency, args.json)
    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        sys.exit(1)
    except RuntimeError as exc:
        console.print(f"[red]scan failed:[/red] {exc}")
        sys.exit(1)


def cmd_sniff(args: argparse.Namespace) -> None:
    try:
        run_sniff(args.bind_ip, args.duration, args.count, args.json)
    except PermissionError as exc:
        console.print(f"[red]permission denied:[/red] {exc}")
        sys.exit(1)
    except RuntimeError as exc:
        console.print(f"[red]sniff failed:[/red] {exc}")
        sys.exit(1)


def interactive_menu() -> None:
    last_result = None

    while True:
        console.print()
        console.print(
            Panel.fit(
                "[bold cyan]faintohm[/bold cyan]  [dim]v0.1.0[/dim]\n"
                "[dim]Async port scanner & live packet inspector[/dim]\n\n"
                "  [bold green][1][/bold green] Quick Port Scan [dim](1-1024)[/dim]\n"
                "  [bold green][2][/bold green] Custom / Full Port Scan\n"
                "  [bold green][3][/bold green] Live Packet Sniffer [dim](root/admin)[/dim]\n"
                "  [bold green][4][/bold green] Export Last Result to JSON\n"
                "  [bold red][0][/bold red] Exit",
                border_style="cyan",
                padding=(1, 3),
            )
        )

        choice = Prompt.ask(
            "[bold cyan]Select option[/bold cyan]",
            choices=["1", "2", "3", "4", "0"],
            default="1",
        )

        if choice == "0":
            break

        if choice == "1":
            target = Prompt.ask("Target IP / hostname", default="127.0.0.1")
            try:
                last_result = run_scan(target, "1-1024", 600, 256)
            except (ValueError, RuntimeError) as exc:
                console.print(f"[red]scan failed:[/red] {exc}")

        elif choice == "2":
            target = Prompt.ask("Target IP / hostname", default="127.0.0.1")
            ports = Prompt.ask("Ports (e.g. 22,80,443 or 1-65535)", default="1-65535")
            timeout = int(Prompt.ask("Timeout (ms)", default="400"))
            concurrency = int(Prompt.ask("Concurrency", default="512"))
            try:
                last_result = run_scan(target, ports, timeout, concurrency)
            except (ValueError, RuntimeError) as exc:
                console.print(f"[red]scan failed:[/red] {exc}")

        elif choice == "3":
            default_ip = get_default_ip()
            bind_ip = Prompt.ask("Bind IPv4", default=default_ip)
            duration = int(Prompt.ask("Duration (seconds)", default="10"))
            count = int(Prompt.ask("Max packets", default="40"))
            try:
                last_result = run_sniff(bind_ip, duration, count)
            except PermissionError as exc:
                console.print(f"[red]permission denied:[/red] {exc}")
            except RuntimeError as exc:
                console.print(f"[red]sniff failed:[/red] {exc}")

        elif choice == "4":
            if last_result is None:
                console.print("[yellow]no scan or sniff result yet[/yellow]")
                continue
            out_path = Prompt.ask("Output file", default="faintohm_result.json")
            try:
                Path(out_path).write_text(json.dumps(last_result, indent=2), encoding="utf-8")
                console.print(f"[green]saved to[/green] {out_path}")
            except OSError as exc:
                console.print(f"[red]failed to save:[/red] {exc}")


def main() -> None:
    if len(sys.argv) == 1:
        try:
            interactive_menu()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]exiting[/dim]")
        return

    parser = argparse.ArgumentParser(
        prog="faintohm",
        description="Low-footprint async port scanner and packet inspector",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Async TCP port scan with banner grabbing")
    p_scan.add_argument("target", help="Target IP or hostname")
    p_scan.add_argument("-p", "--ports", default="1-1024", help="Port range (e.g. 22,80,443 or 1-65535)")
    p_scan.add_argument("-t", "--timeout", type=int, default=600, help="Connect timeout in ms (default: 600)")
    p_scan.add_argument("-c", "--concurrency", type=int, default=256, help="Max concurrent sockets (default: 256)")
    p_scan.add_argument("--json", action="store_true", help="Output raw JSON")
    p_scan.set_defaults(func=cmd_scan)

    p_sniff = sub.add_parser("sniff", help="Capture live IPv4 packets")
    p_sniff.add_argument("-b", "--bind-ip", default=None, help="Local interface IPv4 to bind")
    p_sniff.add_argument("-d", "--duration", type=int, default=10, help="Capture duration in seconds")
    p_sniff.add_argument("-n", "--count", type=int, default=40, help="Max packets to capture")
    p_sniff.add_argument("--json", action="store_true", help="Output raw JSON")
    p_sniff.set_defaults(func=cmd_sniff)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
