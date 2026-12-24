# soc-sysmon-lab

**Обнаружение цепочки закрепления вредоносного ПО средствами Sysmon и аудита Windows.**

Учебный проект по SOC-аналитике: на стенде Windows 11 (VirtualBox) симулирован полный цикл атаки —
дроппер → закрепление через планировщик задач → C2-соединение — и проведено расследование
по журналам Windows как SOC-аналитиком: от сбора улик до таймлайна и отчёта с привязкой к MITRE ATT&CK.

> ⚠️ Материал предназначен исключительно для учебных целей. Все действия выполнялись
> на изолированной виртуальной машине, «C2-адрес» 192.0.2.100 — зарезервированный TEST-NET-1 (RFC 5737),
> реальная сеть не задействована.

## Состав репозитория

| Файл | Описание |
|---|---|
| `lab_sim.ps1` | Скрипт симуляции атаки: дроппер (`%APPDATA%\sysupdate.dll`), создание задачи планировщика `SysUpdateCheck`, TCP-соединение с имитатором C2 |
| `TIMELINE.md` | Таймлайн инцидента с точными метками, деталями события 4698 и привязкой к MITRE ATT&CK |
| `logs_extract.txt` | Выжимка журналов Sysmon по подтверждённым событиям сессии |
| `lab_report.docx` | Итоговый отчёт: методика, таймлайн, трудности, выводы и рекомендации по детектированию |

## Стенд

- Гостевая ОС: Windows 11 (VirtualBox, NAT)
- Тelemetry: **Sysmon** (конфигурация с логированием событий ID 1, 3, 11) + штатный аудит безопасности Windows
- Инструменты анализа: PowerShell (Get-WinEvent), `schtasks`, `auditpol`, `wevtutil`

## Сценарий атаки

1. **Дроппер** — запуск PowerShell-скрипта с обходом политики выполнения
   (`-ExecutionPolicy Bypass`), создание файла `sysupdate.dll` в `%APPDATA%`.
2. **Закрепление** — регистрация задачи `SysUpdateCheck` в Планировщике заданий
   (`schtasks /Create`), событие 4698 в журнале Security.
3. **Исполнение** — ручной запуск задачи (`schtasks /Run`), процесс `Start-Sleep` от имени задачи.
4. **C2** — TCP-соединение powershell.exe с 192.0.2.100:4444.

## Таймлайн инцидента (локальное время)

| Время | Событие | Источник |
|---|---|---|
| 10:51:51 | Запуск `lab_sim.ps1` (обход ExecutionPolicy) | Sysmon ID 1 |
| 10:51:52–57 | Артефакты `__PSScriptPolicyTest` в %TEMP% | Sysmon ID 11 |
| 10:51:58 | C2-соединение с 192.0.2.100:4444 (powershell.exe) | Sysmon ID 3 ×2 |
| 10:52:43 | Ручной запуск задачи `SysUpdateCheck` | Sysmon ID 1 |
| 11:10:19 | Пересоздание задачи: `schtasks /Delete` + `/Create` | Sysmon ID 1 |
| 11:10:19 | Событие 4698 «Создана задача» + XML в `System32\Tasks` | Security 4698, Sysmon ID 11 |
| 11:23:33 | Реставрация `sysupdate.dll` в ходе расследования | Sysmon ID 11 |

## Привязка к MITRE ATT&CK

| Техника | Описание | Наблюдение |
|---|---|---|
| T1059.001 | PowerShell | Запуск скрипта с `-ExecutionPolicy Bypass` — индикатор компрометации в CommandLine (Sysmon ID 1) |
| T1053.005 | Планировщик задач | Создание задачи событие 4698 (Security), XML-файл в `System32\Tasks` (Sysmon ID 11) |
| T1071 | Application Layer Protocol (C2) | Исходящее соединение powershell.exe на 192.0.2.100:4444 (Sysmon ID 3) |

## Как воспроизвести

1. Установите Sysmon и убедитесь, что событие 4698 доступно:
   ```cmd
   auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable
   auditpol /get /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}"
   ```
2. Очистите журналы и увеличьте лимит Sysmon, чтобы ничего не затёрлось:
   ```powershell
   wevtutil cl "Microsoft-Windows-Sysmon/Operational"
   wevtutil cl Security
   wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:268435456
   ```
3. Запустите симуляцию **от администратора**:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab_sim.ps1
   ```
4. Запустите задачу и соберите улики:
   ```powershell
   schtasks /Run /TN "SysUpdateCheck"
   ```
5. Проверьте события: Security 4698; Sysmon ID 1 (процессы), 11 (файлы), 3 (сеть) —
   команды выборок приведены в отчёте и TIMELINE.md.

## Ключевые выводы

- Событие 4698 пишется **только в момент создания** задачи: если аудит включён позже — событие утеряно безвозвратно. Аудит нужно проверять до начала расследования.
- Политика выполнения PowerShell (`ExecutionPolicy`) — не защита: обходится одним флагом. Запуск с `Bypass` в CommandLine — самостоятельный сигнал тревоги.
- Корреляция «Bypass в CommandLine (Sysmon ID 1) + 4698 (Security)» — практичное правило детектирования закрепления через планировщик.
- Журнал Sysmon по умолчанию мал: за время исследования его легко переполнить и потерять ранние события. Лимит стоит увеличить заранее.
- Sysmon пишет UtcTime, а Security — локальное время: при корреляции разницу нужно учитывать.

## Навыки

Sysmon, Windows Event Log, PowerShell, schtasks, auditpol, wevtutil, MITRE ATT&CK, digital forensics, incident response
