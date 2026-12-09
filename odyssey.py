#!/usr/bin/env python3
"""Odyssey Saadi's Linux command line interface for ClamAV."""

import argparse
from datetime import datetime, timedelta
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time


DATABASE_MAX_AGE = 7
MAX_FILE_BYTES = 100 * 1024 * 1024
TEMP_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download", ".filepart"}
LABELS = {0: "Scanned, no detections", 1: "Threat detected", 2: "Could not verify"}
ENGINE_ENV = dict(os.environ, LC_ALL="C")


def engine_status(engine):
    response = subprocess.run(
        [engine, "--version"], capture_output=True, text=True, errors="replace",
        env=ENGINE_ENV, timeout=15, check=True,
    )
    version = response.stdout.strip()
    fields = version.split("/", 2)
    if len(fields) != 3 or not fields[0].startswith("ClamAV ") or not fields[1].isdigit():
        raise ValueError(f"No usable signature database information: {version!r}")
    updated = datetime.strptime(fields[2], "%a %b %d %H:%M:%S %Y")
    age = datetime.now() - updated
    print(version)
    if age < -timedelta(days=1) or age >= timedelta(days=DATABASE_MAX_AGE):
        raise ValueError("Signature date is inconsistent or the database is out of date.")
    print(f"Signature database is less than {DATABASE_MAX_AGE} days old.")


def classify(code, output, errors):
    signatures = re.findall(r"^stdin: (\S+) FOUND$", output, re.MULTILINE)
    coverage_alerts = ("Heuristics.Limits.", "Heuristics.Encrypted.", "Heuristics.Broken.")
    if code == 1 and any(not name.startswith(coverage_alerts) for name in signatures):
        return 1, ", ".join(signatures)
    if (code == 0 and not errors.strip() and "stdin: OK" in output.splitlines()
            and re.search(r"^Scanned files:[ \t]+[1-9]\d*[ \t]*$", output, re.MULTILINE)
            and not re.search(r"error|warning|skipped", output, re.IGNORECASE)):
        return 0, ""
    return 2, (errors.strip() or output.strip() or f"ClamAV exit code {code}")[:2000]


def stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def checked_path(value, match_type):
    path = Path(os.path.abspath(value))
    if path.resolve(strict=True) != path or not match_type(path.lstat().st_mode):
        raise ValueError(f"Select a regular path without symbolic links: {str(path)!r}")
    return path


def scan_file(engine, path, expected=None):
    try:
        path = checked_path(path, stat.S_ISREG)
        # A nonblocking, no-follow open avoids hanging on a file replaced by a FIFO.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_FILE_BYTES:
                return 2, "File is empty, oversized, or no longer a regular file."
            if expected is not None and stamp(before) != expected:
                return 2, "File changed before scanning."
            response = subprocess.run(
                [engine, f"--fail-if-cvd-older-than={DATABASE_MAX_AGE}", "--official-db-only=yes",
                 "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--max-filesize=100M",
                 "--stdout", "-"],
                stdin=source, capture_output=True, text=True, errors="replace",
                env=ENGINE_ENV, timeout=180, check=False,
            )
            result = classify(response.returncode, response.stdout, response.stderr)
            if result[0] != 1 and (stamp(os.fstat(source.fileno())) != stamp(before)
                                   or stamp(path.lstat()) != stamp(before)):
                return 2, "File changed during scanning."
            return result
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return 2, str(error)


def report(path, result):
    code, detail = result
    print(f"{LABELS[code]} - {str(path)!r}", flush=True)
    if detail:
        print(ascii(detail), flush=True)
    if code == 0:
        print("Open only if you trust the source. A scan cannot guarantee safety.", flush=True)
    else:
        print("Do not open this file until you know why it was flagged or could not be scanned.", flush=True)
    return code


def direct_files(directory):
    checked_path(directory, stat.S_ISDIR)
    for path in directory.iterdir():
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            yield path, stamp(info)


def watch(engine, directories, include_existing):
    observed = {}
    unavailable = set()
    initial = True
    print("Watching: " + ", ".join(map(str, directories)), flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    while True:
        seen = set()
        for directory in directories:
            try:
                for path, version in direct_files(directory):
                    if path.suffix.lower() in TEMP_SUFFIXES:
                        continue
                    seen.add(path)
                    now = time.monotonic()
                    previous, ready, reported = observed.get(path, (None, 0, False))
                    if version != previous:
                        baseline = initial and not include_existing
                        observed[path] = (version, float("inf") if baseline else now + 5, baseline)
                    elif now >= ready:
                        if not reported:
                            print(f"Checking: {str(path)!r}", flush=True)
                        result = scan_file(engine, path, version)
                        if not reported or result[0] != 2:
                            report(path, result)
                        retry_at = time.monotonic() + 60 if result[0] == 2 else float("inf")
                        observed[path] = (version, retry_at, True)
                unavailable.discard(directory)
            except (OSError, ValueError) as error:
                if directory not in unavailable:
                    print(f"Folder unavailable: {str(directory)!r}: {str(error)!r}", file=sys.stderr)
                unavailable.add(directory)
                seen.update(path for path in observed if path.parent == directory)
        for path in observed.keys() - seen:
            if not observed[path][2]:
                report(path, (2, "File disappeared before scanning."))
            del observed[path]
        initial = False
        time.sleep(2)


def choose_folders():
    print("Computer protection against trojans")
    art = Path(__file__).with_name("assets") / "terminal-banner.txt"
    print(art.read_text(encoding="ascii").rstrip() if shutil.get_terminal_size().columns >= 50 else "ODYSSEY")
    print("Odyssey Saadi | sadi-m")
    folders = []
    while True:
        value = input("Folder path (Enter to start, default ~/Downloads): ").strip()
        if not value:
            return folders
        folders.append(Path(value).expanduser())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Odyssey Saadi - Computer protection against trojans")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("status", help="show ClamAV and signature database status")
    scan = commands.add_parser("scan", help="scan a file or the regular files directly in a directory")
    scan.add_argument("path", type=Path)
    watcher = commands.add_parser("watch", help="watch the immediate contents of selected directories")
    watcher.add_argument("directories", type=Path, nargs="*")
    watcher.add_argument("--include-existing", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            if not (sys.stdout.isatty() and sys.stdin.isatty()):
                parser.print_help()
                return 0
            args.command = "watch"
            args.directories = choose_folders()
            args.include_existing = False
        if not sys.platform.startswith("linux"):
            raise ValueError("This entry point requires Linux. On Windows, use Start.cmd or Guard.ps1.")
        engine = shutil.which("clamscan")
        if not engine:
            raise ValueError("Install ClamAV through your distribution and initialise its signature database.")
        if args.command == "status":
            engine_status(engine)
            return 0
        if args.command == "watch":
            folders = args.directories or [Path.home() / "Downloads"]
            directories = tuple(dict.fromkeys(checked_path(path, stat.S_ISDIR) for path in folders))
            watch(engine, directories, args.include_existing)
        elif args.path.is_dir():
            results = set()
            for path, version in direct_files(checked_path(args.path, stat.S_ISDIR)):
                print(f"Checking: {str(path)!r}", flush=True)
                results.add(report(path, scan_file(engine, path, version)))
            if not results:
                return report(args.path, (2, "No regular files to scan directly in this directory."))
            return 1 if 1 in results else max(results)
        else:
            print(f"Checking: {str(args.path)!r}", flush=True)
            return report(args.path, scan_file(engine, args.path))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Could not verify: {str(error)!r}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
