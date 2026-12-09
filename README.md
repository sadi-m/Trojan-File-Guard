# Odyssey

![Odyssey Saadi — Computer protection against trojans](assets/banner.png)

**Computer protection against trojans.** Odyssey Saadi watches selected folders and sends new or changed files, including photos, to Microsoft Defender on Windows or ClamAV on Linux. It reports what the engine found and when it could not verify a file. Real-time system protection on Windows remains the responsibility of Microsoft Defender.

Project maintainer **sadi-m**.

[Инструкция на русском](#инструкция-на-русском)

## What's new

File scan results now show a threat name when the engine links it to the file under review. Unverified results explain the known reason and suggest a safe next step. Odyssey filters engine output rather than displaying raw logs or unrelated paths.

Odyssey plays three short tones on confirmed file detections in watch and one-off scan modes. The alert is on by default and can be disabled for the current terminal session.

The Windows and Linux menus, scan results, and process observer now use Russian by default. Command names, flags and exit codes are unchanged.

Watch mode now checks completed files that arrived while Odyssey was stopped. It remembers recently reported versions locally, checks the file version again before reporting, and explains common reasons a scan could not be verified.

The optional [process observer](#observe-a-running-program) reports new descendants of a selected PID, sustained CPU usage and changes in selected startup locations. Windows smoke tests use a regular child process and read the actual startup sources. Linux CI tests use a regular child process and a temporary XDG directory. These observations highlight activity to review and do not establish which process made a startup change.

## Windows

1. Download the ZIP from **Code → Download ZIP** and extract it. Windows PowerShell 5.1 and Microsoft Defender Antivirus are required. If the trusted archive was marked as downloaded, open its properties, select **Unblock** if present, and then extract it.
2. Double-click `Start.cmd` or run it from a terminal. Press Enter to choose **Наблюдать за загрузками** (Watch incoming files). Enter each additional folder path on a separate line, then press Enter on a blank line to start watching Downloads and the folders you added.
3. Keep the terminal open. Press **Ctrl+C** or close the window to stop. Delete the extracted folder to remove Odyssey.

`Start.cmd` applies `RemoteSigned` to its own PowerShell process. If organization policy blocks the script, that policy still applies. Start without elevation. If Defender refuses a scan for lack of permissions, open Windows PowerShell as an administrator and repeat that operation. Odyssey never elevates itself.

Run these commands from the extracted folder in Windows PowerShell. If needed, start that shell with `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned`.

| Command | Action |
|---|---|
| ` .\Guard.ps1 -Mode Watch ` | Watch Downloads. |
| ` .\Guard.ps1 -Mode Watch -AdditionalFolders 'D:\Photos','C:\Exchange' ` | Watch Downloads and the two selected folders. |
| ` .\Guard.ps1 -Mode Watch -WithoutDownloads -AdditionalFolders 'D:\Photos' -IncludeExisting ` | Watch only the selected folder and recheck existing files even if recently reported. |
| ` .\Guard.ps1 -Mode File -Path 'D:\Photos\image.jpg' ` | Scan one file. |
| ` .\Guard.ps1 -Mode Status ` | Show Defender mode, service, real-time protection, and signature freshness. |
| ` .\Guard.ps1 -Mode Quick ` or ` .\Guard.ps1 -Mode Full ` | Run Defender's built-in quick or full system scan. |

## Linux

Install Python 3.8 or later and ClamAV through your distribution's package manager. Initialize the official signature database through your distribution's FreshClam service or documented update procedure. Odyssey uses the installed tools and the privileges of the current user.

Run `python3 odyssey.py` in a terminal. Enter additional folders as prompted or press Enter immediately to watch only Downloads. Odyssey uses the XDG Downloads location when available and otherwise uses `~/Downloads`. Press **Ctrl+C** to stop.

```sh
python3 odyssey.py status
python3 odyssey.py scan "$HOME/Downloads/image.jpg"
python3 odyssey.py scan "$HOME/Downloads"
python3 odyssey.py watch "$HOME/Pictures"
python3 odyssey.py watch --without-downloads --include-existing "$HOME/Pictures"
```

Status displays the engine and signature database versions and checks the database date. A scan rejects an outdated database and uses ClamAV's official signatures. The configured database age limit is seven days. The file size limit is 100 MiB. Encrypted files and scan limits can prevent verification. The Linux entry point uses exit code **0** for no detections, **1** for a detection and **2** for an unverified result or operational error. A directory scan reports each file, with detections taking precedence in the aggregate exit code.

## Observe a running program

Find the program's PID while it is running and explicitly start a separate read-only session. Replace `1234` with that PID.

```powershell
.\Observe.ps1 -TargetPid 1234
```

```sh
python3 observe.py --pid 1234
```

- **Process activity.** The observer samples visible process ancestry every two seconds by default and reports newly observed descendants. It checks creation times to guard against PID reuse. If the selected process exits or becomes unavailable, process and CPU observation ends. Startup observation continues until you press **Ctrl+C**.
- **CPU alerts.** The observer measures processor time for the selected process and each visible descendant individually. CPU percentage equals the change in processor time divided by the elapsed wall time, multiplied by 100. Consuming one full logical CPU is 100%, so a multithreaded process can exceed 100%. A process must reach at least 80% in three consecutive intervals before a performance warning. Repeats occur at most once per minute for the sampled process. An unavailable counter is reported separately. High usage can be normal during installation or updates.
- **Startup changes.** Windows compares the current-user and machine `Run` and `RunOnce` registry keys and the user and common Startup folders. Linux compares metadata of user `.desktop` files under `$XDG_CONFIG_HOME/autostart`, with `~/.config/autostart` as the default. Entries in these locations can affect what starts at login. Odyssey reports the location and entry name, without logging command lines or registry value data.

The first sample establishes a baseline. The observer can miss short-lived processes, changes reversed between samples and inaccessible entries. Startup reports are separate from process reports and provide no evidence that the selected process made the change. The observer does not restart or terminate processes, change startup entries or send reports. Snapshots are kept in memory during the session.

## Coverage and results

- **Scanned, no detections.** The engine reported no detections for the file it scanned. Open it only if you trust the source.
- **Threat detected.** The engine explicitly reported a detection. Odyssey displays up to three distinct, validated names associated with the file by the engine, or says that a name is unavailable. Leave the file unopened while you investigate.
- **Could not verify.** Odyssey explains the next step when the reason is known, such as a timeout, permissions error or unavailable signatures. If the engine response is unfamiliar, Odyssey reports the reason as unknown and suggests checking the engine status before retrying. Leave the file unopened until verification succeeds.

On Windows, the alert uses the system console tone. On Linux, it sends a bell to the terminal on standard error when it is a terminal. Some terminals mute the bell or show a visual alert instead. Scan failures, clean results, CPU warnings and system scans without a confirmed new detection produce no Odyssey tone. To mute it, set `$env:ODYSSEY_NO_SOUND = '1'` in PowerShell before starting Odyssey, or prefix the Linux command with `ODYSSEY_NO_SOUND=1`.

Watch mode polls the immediate contents of the chosen folders, including files already present at launch. It skips common temporary download extensions, postpones final filenames with a matching partial-download sibling, and waits at least five seconds without observed changes before submitting a file. Once a temporary file is renamed to its final path, the final file is considered for scanning. Windows holds the file open without sharing write or delete access while Defender scans. Linux checks the opened file and its path before and after ClamAV scans. Both check the observed version again before reporting a detection or no detections. If it changed or disappeared, Odyssey discards that result. The next observed version can be scanned separately.

The local watch state stores up to 8,192 digests of file paths and version metadata, with report times for up to seven days. It stores no plaintext filenames, file contents, or scan transcripts. State is under `%LOCALAPPDATA%\Odyssey Saadi` on Windows and `$XDG_STATE_HOME/odyssey-saadi` (default `~/.local/state/odyssey-saadi`) on Linux. Unverified results are retried and are not saved as completed scans. A renamed file can be checked again at its new path. Run with `-IncludeExisting` or `--include-existing` to recheck recently reported versions.

A paused download with a final filename can look unchanged. Files removed before the next poll or before the watcher restarts cannot be scanned. Version checks compare filesystem metadata and do not provide continuous monitoring or a byte-for-byte guarantee. Watch mode excludes symbolic links. Windows also excludes network drives and reparse points, including cloud placeholders. Linux directory scans cover regular files directly in the selected directory. A result applies to what the engine examined. It cannot certify coverage of every embedded or encrypted item.

Odyssey submits photos, documents, executables and Java files such as `.jar`, `.class` and `.java` to the engine without launching the JVM. Detection and archive inspection depend on the engine and its limits.

Odyssey starts only when you run it. It does not open files in their associated apps, execute them, upload them, delete them or change security settings. Defender's existing cloud submission and remediation settings continue to apply. Windows file scans request `-DisableRemediation`. System scans use Defender's normal remediation policy.

## Defender diagnostics

Code 0 from `MpCmdRun` can mean either no detections or successful remediation. Code 2 can mean a detection that needs attention or a scan error. For a file, Odyssey requires explicit output to report no detections. It treats unfamiliar or localized output as unverified. Microsoft documents that the file-scan mode used here reports detections through command output and does not write detection entries for that scan. [Microsoft Defender command reference](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)

For system scans, check **Windows Security → Virus & threat protection → Protection history** or the Defender Operational event log. Events 1000, 1001 and 1002 record scan start, completion and stop. Event 1116 records detections when the mode writes detection events. [Microsoft Defender event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

## Tests

On Windows, run ` .\tests\Test-Guard.ps1 ` for mocked result tests or add `-Live` to scan a harmless temporary text file with Defender. For Linux logic, run `python3 -m unittest discover -s tests`. To verify an installed Linux engine, run `status` and scan a harmless text file with current ClamAV signatures. [ClamAV scanner manual](https://manpages.debian.org/unstable/clamav/clamscan.1.en.html)

Run ` .\tests\Test-Observe.ps1 -Live ` on Windows for ancestry, CPU and startup baseline tests. On Linux, the Python test suite exercises `/proc`, synthetic CPU counters and changes in a temporary XDG directory.

## Инструкция на русском

**Windows.** Распакуйте архив и откройте `Start.cmd`. Нажмите Enter, чтобы выбрать «Наблюдать за загрузками». Укажите пути к дополнительным папкам по одному на строку. Нажмите Enter на пустой строке, чтобы начать наблюдение за «Загрузками» и добавленными папками. В меню также доступны состояние Defender, быстрая и полная проверка.

**Linux.** Установите ClamAV через менеджер пакетов вашей системы и обновите базу сигнатур. Запустите `python3 odyssey.py` в терминале. Введите дополнительные папки или нажмите Enter сразу, чтобы наблюдать только за «Загрузками». Для разовой проверки используйте `python3 odyssey.py scan ПУТЬ`.

**Наблюдение за процессом.** В Windows запустите ` .\Observe.ps1 -TargetPid 1234 `, в Linux — `python3 observe.py --pid 1234`. Подставьте PID программы вместо `1234`. Odyssey показывает дочерние процессы, предупреждает о длительной загрузке процессора и отдельно сообщает об изменениях автозагрузки.

Нажмите **Ctrl+C**, чтобы остановить наблюдение. «Проверено без обнаружений» означает, что движок не обнаружил угроз в проверенном содержимом. Открывайте файл, только если доверяете источнику. При обнаружении угрозы или ошибке проверки оставьте файл закрытым до выяснения причины.

При подтверждённом обнаружении угрозы в файле Odyssey подаёт три коротких звуковых сигнала. В Linux слышимость зависит от настройки звонка терминала. Чтобы отключить звук, перед запуском задайте в PowerShell `$env:ODYSSEY_NO_SOUND = '1'` или запустите в Linux `ODYSSEY_NO_SOUND=1 python3 odyssey.py`.

Odyssey показывает имя угрозы, если движок связал его с проверяемым файлом. Иначе программа сообщит, что имя недоступно. При ошибке проверки Odyssey покажет известную причину и подскажет следующий шаг. Незнакомый ответ движка отображается как ошибка с неустановленной причиной.
