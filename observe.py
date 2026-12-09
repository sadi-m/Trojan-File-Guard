#!/usr/bin/env python3
"""Read-only local observation of a Linux process and user autostart entries."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import os
import sys
import time
from typing import Optional


def parse_proc_stat(text):
    head, tail = text.rsplit(")", 1)
    pid, name = head.split(" (", 1)
    fields = tail.split()
    try:
        cpu_ticks = int(fields[11]) + int(fields[12])
    except (ValueError, IndexError):
        cpu_ticks = None
    return int(pid), (int(fields[1]), int(fields[19]), name, fields[0], cpu_ticks)


def processes(proc_root=Path("/proc")):
    result = {}
    for path in proc_root.iterdir():
        if not path.name.isascii() or not path.name.isdecimal():
            continue
        try:
            pid, record = parse_proc_stat((path / "stat").read_text(errors="replace"))
        except (OSError, ValueError, IndexError):
            continue
        if record[3] not in {"Z", "X", "x"}:
            result[pid] = record
    return result


def descendants(table, root):
    children = {}
    for pid, (parent, birth, _, _, _) in table.items():
        if parent in table and table[parent][1] <= birth and parent != pid:
            children.setdefault(parent, []).append(pid)
    seen = {root}
    pending = [root]
    while pending:
        parent = pending.pop()
        for pid in children.get(parent, ()):
            if pid in seen:
                continue
            seen.add(pid)
            pending.append(pid)
            _, birth, name, _, _ = table[pid]
            yield (pid, birth), parent, name


def startup_snapshot(directory):
    if directory.resolve() != directory:
        raise ValueError("The XDG autostart directory uses a symbolic link.")
    result = {}
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if not entry.name.endswith(".desktop") or entry.is_dir(follow_symlinks=False):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                result[entry.name] = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    except FileNotFoundError:
        pass
    return result


def changes(previous, current):
    for name in sorted(previous.keys() | current.keys()):
        if name not in previous:
            yield "added", name
        elif name not in current:
            yield "removed", name
        elif previous[name] != current[name]:
            yield "changed", name


@dataclass(frozen=True)
class CpuReading:
    total: Optional[float] = None
    time: float = 0.0
    streak: int = 0
    last_warning: float = float("-inf")
    unavailable: bool = False


def measure_cpu(previous, total, now):
    if total is None or (previous.total is not None and (total < previous.total or now <= previous.time)):
        return CpuReading(time=now, last_warning=previous.last_warning, unavailable=True), None
    if previous.total is None:
        return CpuReading(total, now, last_warning=previous.last_warning), None
    percent = 100 * (total - previous.total) / (now - previous.time)
    streak = previous.streak + 1 if percent >= 80 else 0
    warn = streak >= 3 and now - previous.last_warning >= 60
    reading = CpuReading(total, now, streak, now if warn else previous.last_warning)
    return reading, percent if warn else None


def cpu_reading(previous, pid, record, now, ticks_per_second):
    ticks = record[4]
    total = ticks / ticks_per_second if ticks is not None and ticks_per_second else None
    reading, warning_percent = measure_cpu(previous, total, now)
    if reading.unavailable and not previous.unavailable:
        print(f"CPU usage is unavailable for PID {pid}.", flush=True)
    if warning_percent is not None:
        print(f"High CPU usage detected for PID {pid} ({warning_percent:.0f}% of one logical CPU in the latest interval). "
              "Review this process in your system monitor before deciding whether to stop it. "
              "This is a performance warning.", flush=True)
    return reading


def observe(pid, interval, directory):
    table = processes()
    if pid not in table:
        raise ValueError("The selected process is unavailable or has already exited.")
    root_birth = table[pid][1]
    seen = {identity for identity, _, _ in descendants(table, pid)}
    previous = None
    warned = False
    try:
        ticks = os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError):
        ticks = 0
    ticks = max(0, ticks)
    first_time = time.monotonic()
    root_identity = (pid, root_birth)

    print(f"Observing PID {pid} and user XDG autostart. Press Ctrl+C to stop.", flush=True)
    print("Autostart changes are reported independently of the selected process.", flush=True)
    cpu = {identity: cpu_reading(CpuReading(), identity[0], table[identity[0]], first_time, ticks)
           for identity in seen | {root_identity}}
    while True:
        try:
            current = startup_snapshot(directory)
        except (OSError, ValueError, RuntimeError):
            if not warned:
                print("XDG autostart is unavailable. Changes during this gap may be missed.", flush=True)
                warned = True
        else:
            if previous is not None:
                for action, name in changes(previous, current):
                    print(f"XDG autostart {action}: {name!r}. Review because entries can affect login.", flush=True)
            previous = current
            warned = False

        time.sleep(interval)
        if root_birth is None:
            continue
        table = processes()
        if pid not in table or table[pid][1] != root_birth:
            root_birth = None
            cpu.clear()
            print("Selected process exited or became unavailable. Continuing to observe autostart only.", flush=True)
            continue
        now = time.monotonic()
        current_children = set()
        for identity, parent, name in descendants(table, pid):
            current_children.add(identity)
            if identity not in seen:
                print(f"Observed descendant PID {identity[0]} (parent {parent}): {name!r}. "
                      "Review unexpected processes; spawning a helper can be normal.", flush=True)
        # Bound memory to the visible process tree. A process that leaves and later
        # re-enters the sampled tree may be reported again.
        seen = current_children
        cpu = {identity: cpu_reading(cpu.get(identity, CpuReading()), identity[0], table[identity[0]], now, ticks)
               for identity in seen | {root_identity}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True, help="PID of a running program")
    parser.add_argument("--interval", type=float, default=2, help="polling interval in seconds (0.25 to 60)")
    args = parser.parse_args(argv)
    if args.pid <= 0 or not 0.25 <= args.interval <= 60:
        parser.error("Select a positive PID and an interval from 0.25 to 60 seconds.")
    if not sys.platform.startswith("linux"):
        parser.error("This entry point requires Linux. On Windows, use Observe.ps1.")
    configured = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    config = configured if configured.is_absolute() else Path.home() / ".config"
    try:
        observe(args.pid, args.interval, config / "autostart")
    except KeyboardInterrupt:
        print("\nStopped", flush=True)
        return 130
    except (OSError, ValueError) as error:
        print(f"Could not observe: {str(error)!r}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
