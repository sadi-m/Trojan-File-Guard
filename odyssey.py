#!/usr/bin/env python3
"""Odyssey Saadi's Linux command line interface for ClamAV."""

import argparse
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


DATABASE_MAX_AGE = 7
MAX_FILE_BYTES = 100 * 1024 * 1024
TEMP_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download", ".filepart"}
LABELS = {0: "Проверено без обнаружений", 1: "Обнаружена угроза", 2: "Не удалось проверить"}
ENGINE_ENV = dict(os.environ, LC_ALL="C")
STATE_LIMIT = 8192
STATE_TTL = 7 * 86400


def engine_status(engine):
    response = subprocess.run(
        [engine, "--version"], capture_output=True, text=True, errors="replace",
        env=ENGINE_ENV, timeout=15, check=True,
    )
    version = response.stdout.strip()
    fields = version.split("/", 2)
    if len(fields) != 3 or not fields[0].startswith("ClamAV ") or not fields[1].isdigit():
        raise ValueError(f"Нет данных о пригодной базе сигнатур: {version!r}")
    updated = datetime.strptime(fields[2], "%a %b %d %H:%M:%S %Y")
    age = datetime.now() - updated
    print(version)
    if age < -timedelta(days=1) or age >= timedelta(days=DATABASE_MAX_AGE):
        raise ValueError("Дата обновления базы некорректна или сигнатуры устарели.")
    print(f"База сигнатур обновлялась менее {DATABASE_MAX_AGE} дней назад.")


def classify(code, output, errors):
    signatures = re.findall(r"^stdin: (\S+) FOUND$", output, re.MULTILINE)
    coverage_alerts = ("Heuristics.Limits.", "Heuristics.Encrypted.", "Heuristics.Broken.")
    if code == 1 and not errors.strip():
        detections = [name for name in signatures if not name.startswith(coverage_alerts)]
        if detections:
            names = (name for name in detections if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", name))
            return 1, ", ".join(list(dict.fromkeys(names))[:3])
    if (code == 0 and not errors.strip() and "stdin: OK" in output.splitlines()
            and re.search(r"^Scanned files:[ \t]+[1-9]\d*[ \t]*$", output, re.MULTILINE)
            and not re.search(r"error|warning|skipped", output, re.IGNORECASE)):
        return 0, ""
    for prefix, reason in zip(coverage_alerts, (
        "ClamAV достиг лимита проверки. Запросите у источника копию, которую движок сможет проверить.",
        "ClamAV обнаружил зашифрованное содержимое. Запросите у источника доступную для проверки копию.",
        "ClamAV обнаружил повреждённое или нечитаемое содержимое. Запросите исправную копию и проверьте её.",
    )):
        if any(name.startswith(prefix) for name in signatures):
            return 2, reason
    diagnostic = errors + "\n" + output
    if re.search(r"(?im)(?:^\s*|:\s*)(?:permission denied|access denied)[.]?\s*$", diagnostic):
        return 2, "ClamAV сообщил об ошибке доступа. Проверьте права на чтение файла и повторите проверку."
    if re.search(r"(?im)^\s*(?:ERROR:\s*)?(?:virus database\b|signature database\b|CVD\b|no supported database\b|"
                 r"(?:can't|cannot|failed to) load .*\b(?:database|signatures?|CVD)\b|LibClamAV Error:.*\bcl_load\b)",
                 diagnostic):
        return 2, "ClamAV не смог использовать базу сигнатур. Проверьте её командой status и обновите базу через FreshClam."
    return 2, f"ClamAV не подтвердил полную проверку (код {code}). Причина не установлена. Проверьте состояние ClamAV и повторите проверку."


def stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def version_key(path, version):
    digest = hashlib.sha256(os.fsencode(path))
    digest.update(b"\0" + ascii(version).encode("ascii"))
    return digest.hexdigest()


def state_path():
    root = Path(os.environ.get("XDG_STATE_HOME") or "")
    return (root if root.is_absolute() else Path.home() / ".local" / "state") / "odyssey-saadi" / "processed-v1.json"


def recent_entries(entries):
    cutoff = int(time.time()) - STATE_TTL
    valid = ((key, value) for key, value in entries.items()
             if re.fullmatch(r"[a-f0-9]{64}", key) and type(value) is int and cutoff <= value <= cutoff + STATE_TTL)
    return dict(sorted(valid, key=lambda pair: pair[1], reverse=True)[:STATE_LIMIT])


def load_state(path):
    try:
        with path.open(encoding="utf-8") as source:
            data = json.loads(source.read(1024 * 1024))
        return recent_entries(data) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, entries):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as target:
        temporary = Path(target.name)
        try:
            json.dump(recent_entries(entries), target, separators=(",", ":"))
            target.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def checked_path(value, match_type):
    path = Path(os.path.abspath(value))
    if path.resolve(strict=True) != path or not match_type(path.lstat().st_mode):
        raise ValueError(f"Укажите обычный файл или папку без символических ссылок: {str(path)!r}")
    return path


def scan_file(engine, path, expected=None):
    try:
        path = checked_path(path, stat.S_ISREG)
        # A nonblocking, no-follow open avoids hanging on a file replaced by a FIFO.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                return 2, "По этому пути больше нет обычного файла. Выберите актуальный файл и повторите проверку."
            if before.st_size == 0:
                return 2, "Файл пуст. Если он загружается, дождитесь завершения загрузки и проверьте его снова."
            if before.st_size > MAX_FILE_BYTES:
                return 2, "Файл превышает лимит Odyssey для ClamAV (100 МиБ). Оставьте его закрытым до проверки средством, которое поддерживает такой размер."
            if expected is not None and stamp(before) != expected:
                return 2, "Файл изменился перед проверкой. Дождитесь окончания записи и проверьте новую версию."
            try:
                response = subprocess.run(
                    [engine, f"--fail-if-cvd-older-than={DATABASE_MAX_AGE}", "--official-db-only=yes",
                     "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--max-filesize=100M",
                     "--stdout", "-"],
                    stdin=source, capture_output=True, text=True, errors="replace",
                    env=ENGINE_ENV, timeout=180, check=False,
                )
            except (FileNotFoundError, PermissionError):
                return 2, "Не удалось запустить ClamAV. Проверьте его установку и права на запуск."
            result = classify(response.returncode, response.stdout, response.stderr)
            if (stamp(os.fstat(source.fileno())) != stamp(before)
                    or stamp(checked_path(path, stat.S_ISREG).lstat()) != stamp(before)):
                return 2, "Файл изменился во время проверки. Дождитесь завершения записи и проверьте актуальную версию."
            return result
    except FileNotFoundError:
        return 2, "Файл исчез до завершения проверки. Если он появится снова, проверьте его заново."
    except PermissionError:
        return 2, "Текущих прав недостаточно для чтения файла. Проверьте права доступа и повторите попытку."
    except subprocess.TimeoutExpired:
        return 2, "ClamAV не завершил проверку за три минуты. Повторите проверку, когда система освободится."
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return 2, "Проверку завершить не удалось. Причина не установлена. Проверьте доступность файла и состояние ClamAV, затем повторите попытку."


def play_threat_sound(terminal=None, pause=time.sleep):
    if os.environ.get("ODYSSEY_NO_SOUND") == "1":
        return
    terminal = sys.stderr if terminal is None else terminal
    try:
        if not terminal.isatty():
            return
        for tone in range(3):
            if tone:
                pause(0.16)
            terminal.write("\a")
            terminal.flush()
    except (OSError, ValueError):
        # A closed or unavailable terminal must not affect the scan result.
        pass


def report(path, result):
    code, detail = result
    print(f"{LABELS[code]} - {str(path)!r}", flush=True)
    if code == 0:
        print("Открывайте файл, только если доверяете источнику. Проверка не гарантирует безопасность.", flush=True)
    elif code == 1:
        print(f"Имя угрозы: {detail}" if detail else "Имя угрозы недоступно для этого файла.", flush=True)
        print("Не открывайте файл. Проверьте предупреждение ClamAV или обратитесь к администратору.", flush=True)
        play_threat_sound()
    else:
        if detail:
            print(repr(detail)[1:-1], flush=True)
        print("Оставьте файл закрытым до повторной проверки.", flush=True)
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
    cache_path = state_path()
    processed = load_state(cache_path)
    cache_warned = False
    print("Наблюдаем за папками: " + ", ".join(map(str, directories)), flush=True)
    print("Чтобы остановить наблюдение, нажмите Ctrl+C.", flush=True)
    while True:
        seen = set()
        for directory in directories:
            try:
                files = list(direct_files(directory))
                partial_targets = {path.with_suffix("") for path, _ in files if path.suffix.lower() in TEMP_SUFFIXES}
                for path, version in files:
                    if path.suffix.lower() in TEMP_SUFFIXES:
                        continue
                    seen.add(path)
                    if path in partial_targets:
                        observed.pop(path, None)
                        continue
                    now = time.monotonic()
                    previous, ready, reported = observed.get(path, (None, 0, False))
                    if version != previous:
                        key = version_key(path, version)
                        covered = not include_existing and processed.get(key, 0) >= int(time.time()) - STATE_TTL
                        observed[path] = (version, float("inf") if covered else now + 5, covered)
                    elif now >= ready:
                        if not reported:
                            print(f"Проверяем: {str(path)!r}", flush=True)
                        result = scan_file(engine, path, version)
                        if result[0] in (0, 1):
                            try:
                                current = stamp(checked_path(path, stat.S_ISREG).lstat())
                            except (OSError, ValueError, RuntimeError):
                                current = None
                            if current != version:
                                result = (2, "Файл изменился или исчез до вывода результата. Дождитесь завершения записи и проверьте актуальную версию.")
                        if not reported or result[0] != 2:
                            report(path, result)
                        retry_at = time.monotonic() + 60 if result[0] == 2 else float("inf")
                        observed[path] = (version, retry_at, True)
                        if result[0] in (0, 1):
                            processed[version_key(path, version)] = int(time.time())
                            if len(processed) > STATE_LIMIT:
                                processed = recent_entries(processed)
                            try:
                                save_state(cache_path, processed)
                            except OSError:
                                if not cache_warned:
                                    print("Не удалось сохранить состояние наблюдения. После перезапуска Odyssey может проверить файлы повторно.", file=sys.stderr)
                                    cache_warned = True
                unavailable.discard(directory)
            except (OSError, ValueError, RuntimeError):
                if directory not in unavailable:
                    print(f"Папка недоступна: {str(directory)!r}. Проверьте путь и права на чтение.", file=sys.stderr)
                unavailable.add(directory)
                seen.update(path for path in observed if path.parent == directory)
        for path in observed.keys() - seen:
            if not observed[path][2]:
                report(path, (2, "Файл исчез до начала проверки. Если он появится снова, проверьте его заново."))
            del observed[path]
        time.sleep(2)


def choose_folders():
    print("Защита компьютера от троянов")
    art = Path(__file__).with_name("assets") / "terminal-banner.txt"
    print(art.read_text(encoding="ascii").rstrip() if shutil.get_terminal_size().columns >= 50 else "ODYSSEY")
    print("Odyssey Saadi | sadi-m")
    folders = []
    while True:
        value = input("Путь к дополнительной папке (Enter без пути — начать наблюдение): ").strip()
        if not value:
            return folders
        folders.append(Path(value).expanduser())


def downloads_folder():
    home = Path.home()
    root = Path(os.environ.get("XDG_CONFIG_HOME") or "")
    config = (root if root.is_absolute() else home / ".config") / "user-dirs.dirs"
    try:
        with config.open(encoding="utf-8") as source:
            lines = source.read(65536).splitlines()
    except (OSError, ValueError):
        return home / "Downloads"
    for line in reversed(lines):
        match = re.fullmatch(r'XDG_DOWNLOAD_DIR="((?:[^"\\]|\\.)*)"', line.strip())
        if match:
            raw = match.group(1)
            if raw.startswith("$HOME/"):
                raw = str(home) + raw[5:]
            configured = Path(os.path.normpath(re.sub(r'\\(["\\`$])', r"\1", raw)))
            if configured.is_absolute() and configured != home:
                return configured
            break
    return home / "Downloads"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Odyssey Saadi — защита компьютера от троянов")
    commands = parser.add_subparsers(dest="command", title="Команды")
    commands.add_parser("status", help="показать состояние ClamAV и базы сигнатур")
    scan = commands.add_parser("scan", help="проверить файл или файлы в указанной папке")
    scan.add_argument("path", type=Path, metavar="ПУТЬ", help="файл или папка для проверки")
    watcher = commands.add_parser("watch", help="наблюдать за файлами в выбранных папках")
    watcher.add_argument("directories", type=Path, nargs="*", metavar="ПАПКА", help="дополнительные папки")
    watcher.add_argument("--include-existing", action="store_true", help="повторно проверить уже проверенные файлы")
    watcher.add_argument("--without-downloads", action="store_true", help="наблюдать только за указанными папками")
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            if not (sys.stdout.isatty() and sys.stdin.isatty()):
                parser.print_help()
                return 0
            args.command = "watch"
            args.directories = choose_folders()
            args.include_existing = False
            args.without_downloads = False
        if not sys.platform.startswith("linux"):
            raise ValueError("Для этой команды требуется Linux. В Windows запустите Start.cmd или Guard.ps1.")
        engine = shutil.which("clamscan")
        if not engine:
            raise ValueError("Установите ClamAV через менеджер пакетов вашей системы и загрузите базу сигнатур.")
        if args.command == "status":
            engine_status(engine)
            return 0
        if args.command == "watch":
            folders = list(args.directories)
            if not args.without_downloads:
                folders.insert(0, downloads_folder())
            if not folders:
                raise ValueError("При использовании --without-downloads укажите хотя бы одну папку.")
            directories = tuple(dict.fromkeys(Path(os.path.abspath(path)) for path in folders))
            watch(engine, directories, args.include_existing)
        elif args.path.is_dir():
            results = set()
            for path, version in direct_files(checked_path(args.path, stat.S_ISDIR)):
                print(f"Проверяем: {str(path)!r}", flush=True)
                results.add(report(path, scan_file(engine, path, version)))
            if not results:
                return report(args.path, (2, "В папке нет обычных файлов для проверки. Выберите файл или другую папку."))
            return 1 if 1 in results else max(results)
        else:
            print(f"Проверяем: {str(args.path)!r}", flush=True)
            return report(args.path, scan_file(engine, args.path))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Не удалось проверить: {str(error)!r}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nНаблюдение остановлено", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
