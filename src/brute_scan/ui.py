"""Terminal UI with a graceful fallback.

When ``rich`` is importable the live dashboard uses panels, a progress
bar and coloured counters. Without rich, a plain-ANSI reporter prints
one status line per refresh and never crashes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

try:  # rich is optional; the tool degrades to ANSI output.
    from rich.console import Console
    from rich.console import Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
    from rich.table import Table
    from rich import box
    RICH = True
except Exception:  # pragma: no cover - exercised only without rich
    RICH = False


@dataclass
class Stats:
    """Live counters shared between the engine and the UI."""

    total: int = 0
    success: int = 0
    fail: int = 0
    unknown: int = 0
    errors: int = 0
    started_at: float = field(default_factory=time.time)
    recent: list = field(default_factory=list)  # completion timestamps

    @property
    def done(self) -> int:
        return self.success + self.fail + self.unknown + self.errors

    @property
    def elapsed(self) -> float:
        return max(0.0, time.time() - self.started_at)

    @property
    def rate(self) -> float:
        now = time.time()
        self.recent = [t for t in self.recent if now - t <= 10.0]
        window = min(10.0, max(1.0, self.elapsed))
        return len(self.recent) / window

    @property
    def eta(self) -> Optional[float]:
        r = self.rate
        left = self.total - self.done
        if r <= 0 or left <= 0:
            return None
        return left / r

    def tick(self) -> None:
        self.recent.append(time.time())


def _fmt_eta(seconds: Optional[float]) -> str:
    if seconds is None:
        return "--:--"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}h{m:02d}m{s:02d}s" if h else f"{m:02d}m{s:02d}s"


class Reporter:
    """Protocol: start(), update(stats), stop(summary)."""

    def start(self) -> None: ...
    def update(self, stats: Stats) -> None: ...
    def stop(self, stats: Stats) -> None: ...


class PlainReporter(Reporter):
    """Zero-dependency ANSI fallback (works on every terminal)."""

    def __init__(self, every: float = 1.0):
        self.every = every
        self._last = 0.0

    def start(self) -> None:
        print("brute-scan starting (plain UI)...")

    def update(self, stats: Stats) -> None:
        now = time.time()
        if now - self._last < self.every:
            return
        self._last = now
        pct = 100.0 * stats.done / stats.total if stats.total else 0.0
        print(
            f"[{pct:5.1f}%] {stats.done}/{stats.total} "
            f"| {stats.rate:6.1f}/s | ETA {_fmt_eta(stats.eta)} "
            f"| OK {stats.success} FAIL {stats.fail} "
            f"UNK {stats.unknown} ERR {stats.errors}",
            flush=True,
        )

    def stop(self, stats: Stats) -> None:
        print(
            f"DONE {stats.done}/{stats.total} in {stats.elapsed:.1f}s | "
            f"OK {stats.success} FAIL {stats.fail} "
            f"UNK {stats.unknown} ERR {stats.errors}",
            flush=True,
        )


if RICH:
    from rich.progress_bar import ProgressBar as _RichBar

    class RichReporter(Reporter):
        """Live rich dashboard: panels, progress bar, coloured tiles."""

        def __init__(self):
            self.console = Console()
            self.live: Optional[Live] = None

        def _render(self, stats: Stats):
            pct = stats.done / stats.total if stats.total else 0.0
            table = Table(expand=True, box=box.SIMPLE_HEAD)
            table.add_column("metric", style="bold")
            table.add_column("value")
            table.add_row("Combos", f"{stats.done:,} / {stats.total:,}")
            table.add_row("Tries/sec", f"{stats.rate:,.1f}")
            table.add_row("ETA", _fmt_eta(stats.eta))
            table.add_row("Elapsed", _fmt_eta(stats.elapsed))
            table.add_row("SUCCESS", f"[green]{stats.success:,}[/green]")
            table.add_row("FAIL", f"[red]{stats.fail:,}[/red]")
            table.add_row("UNKNOWN", f"[yellow]{stats.unknown:,}[/yellow]")
            table.add_row("ERRORS", f"[magenta]{stats.errors:,}[/magenta]")

            bar = _RichBar(total=100, completed=pct * 100,
                           width=self.console.width - 12, pulse=False)
            grid = Table.grid(expand=True)
            grid.add_column()
            grid.add_column(justify="right", no_wrap=True)
            grid.add_row(bar, f"{pct * 100:5.1f}%")
            return Group(
                Panel(table, title="[bold cyan]brute-scan live dashboard[/bold cyan]",
                      border_style="cyan"),
                grid,
            )

        def start(self) -> None:
            self.live = Live(self._render(Stats()), console=self.console,
                             refresh_per_second=4, transient=False)
            self.live.start()

        def update(self, stats: Stats) -> None:
            if self.live is not None:
                self.live.update(self._render(stats))

        def stop(self, stats: Stats) -> None:
            if self.live is not None:
                self.live.update(self._render(stats))
                self.live.stop()
            self.console.print(
                f"[bold]FINAL[/bold] {stats.done:,}/{stats.total:,} "
                f"in {stats.elapsed:.1f}s | "
                f"[green]OK {stats.success}[/green] "
                f"[red]FAIL {stats.fail}[/red] "
                f"[yellow]UNK {stats.unknown}[/yellow] "
                f"[magenta]ERR {stats.errors}[/magenta]"
            )


def make_reporter(use_rich: bool = True) -> Reporter:
    """Pick RichReporter when available and requested, else plain ANSI."""
    if use_rich and RICH:
        return RichReporter()
    return PlainReporter()
