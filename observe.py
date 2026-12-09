#!/usr/bin/env python3
"""Наблюдение за процессом Linux и автозапуском пользователя в режиме чтения."""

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
        raise ValueError("Путь к папке автозапуска XDG содержит символическую ссылку.")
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
        print(f"Данные о загрузке процессора для PID {pid} недоступны.", flush=True)
    if warning_percent is not None:
        print(f"Высокая загрузка процессора у PID {pid} ({warning_percent:.0f}% одного логического ядра за последний интервал). "
              "Проверьте процесс в системном мониторе. "
              "Это предупреждение о производительности.", flush=True)
    return reading


def observe(pid, interval, directory):
    table = processes()
    if pid not in table:
        raise ValueError("Выбранный процесс недоступен или уже завершился.")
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
    actions = {"added": "запись добавлена", "changed": "запись изменена", "removed": "запись удалена"}

    print(f"Наблюдаем за PID {pid} и автозапуском XDG. Для остановки нажмите Ctrl+C.", flush=True)
    print("Изменения автозапуска показываются отдельно от активности выбранного процесса.", flush=True)
    cpu = {identity: cpu_reading(CpuReading(), identity[0], table[identity[0]], first_time, ticks)
           for identity in seen | {root_identity}}
    while True:
        try:
            current = startup_snapshot(directory)
        except (OSError, ValueError, RuntimeError):
            if not warned:
                print("Папка автозапуска XDG недоступна. Изменения за это время могут быть пропущены.", flush=True)
                warned = True
        else:
            if previous is not None:
                for action, name in changes(previous, current):
                    print(f"Автозапуск XDG — {actions[action]}: {name!r}. Запись может влиять на запуск программ при входе в систему.", flush=True)
            previous = current
            warned = False

        time.sleep(interval)
        if root_birth is None:
            continue
        table = processes()
        if pid not in table or table[pid][1] != root_birth:
            root_birth = None
            cpu.clear()
            print("Выбранный процесс завершился или стал недоступен. Продолжаем наблюдение за автозапуском.", flush=True)
            continue
        now = time.monotonic()
        current_children = set()
        for identity, parent, name in descendants(table, pid):
            current_children.add(identity)
            if identity not in seen:
                print(f"Замечен дочерний процесс PID {identity[0]} (родительский PID {parent}): {name!r}. "
                      "Проверьте незнакомые процессы. Программы могут запускать вспомогательные процессы.", flush=True)
        # Bound memory to the visible process tree. A process that leaves and later
        # re-enters the sampled tree may be reported again.
        seen = current_children
        cpu = {identity: cpu_reading(cpu.get(identity, CpuReading()), identity[0], table[identity[0]], now, ticks)
               for identity in seen | {root_identity}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True, help="PID запущенной программы")
    parser.add_argument("--interval", type=float, default=2, help="интервал опроса в секундах (от 0,25 до 60)")
    args = parser.parse_args(argv)
    if args.pid <= 0 or not 0.25 <= args.interval <= 60:
        parser.error("Укажите положительный PID и интервал от 0,25 до 60 секунд.")
    if not sys.platform.startswith("linux"):
        parser.error("Для этой команды требуется Linux. В Windows запустите Observe.ps1.")
    configured = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    config = configured if configured.is_absolute() else Path.home() / ".config"
    try:
        observe(args.pid, args.interval, config / "autostart")
    except KeyboardInterrupt:
        print("\nНаблюдение остановлено", flush=True)
        return 130
    except (OSError, ValueError) as error:
        print(f"Не удалось начать или продолжить наблюдение: {str(error)!r}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
