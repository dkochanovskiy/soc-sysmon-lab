# TIMELINE.md — Инцидент SysUpdateCheck (учебная лаба, ВМ WIN11)

Инцидент: подозрительная цепочка «дроппер → закрепление → C2» на хосте WIN11
(пользователь user). Все события 24.12.2026, время локальное.

Примечание: Sysmon пишет UtcTime (совпадает с локальным временем ВМ при UTC),
журнал Security — локальное время. Время в таблице приведено по TimeCreated.

## Хронология

| Время      | Событие | Источник |
|------------|---------|----------|
| 10:51:51 | Запуск lab_sim.ps1: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab_sim.ps1 (обход политики выполнения сценариев) | Sysmon ID 1 |
| 10:51:52–57 | Артефакты PowerShell: __PSScriptPolicyTest_*.ps1 в %TEMP% (побочный след запуска с -ExecutionPolicy Bypass) | Sysmon ID 11 |
| 10:51:58 | Исходящее соединение с 192.0.2.100 (порт 4444), процесс powershell.exe — два события (случайное и тестовое соединение к слушателю) | Sysmon ID 3 |
| 10:52:43 | Ручной запуск задачи SysUpdateCheck (schtasks /Run) | Sysmon ID 1 |
| 11:10:19 | Пересоздание задачи: schtasks /Delete + schtasks /Create /TN "SysUpdateCheck" /SC ONCE /ST 23:59 | Sysmon ID 1 |
| 11:10:19 | Событие 4698 «Создана задача, выполняемая по расписанию»: \SysUpdateCheck, субъект WIN11\denis | Security 4698 |
| 11:10:19 | Создан XML задачи: C:\Windows\System32\Tasks\SysUpdateCheck | Sysmon ID 11 |
| 11:23:33 | Пересоздание C:\Users\user\AppData\Roaming\sysupdate.dll — действие аналитика для фиксации события (первое создание файла до очистки журнала затёрлось при переполнении) | Sysmon ID 11 |

## Событие 4698 (детали)

- Имя задачи: \SysUpdateCheck
- Автор: WIN11\user
- Время регистрации: 24.12.2026 11:10:19
- Команда задачи: powershell.exe -NoProfile -Command Start-Sleep -Seconds 3

## Соответствие MITRE ATT&CK

| Техника | Наблюдение |
|---------|-----------|
| T1059.001 (PowerShell) | powershell.exe -ExecutionPolicy Bypass -File lab_sim.ps1; артефакты __PSScriptPolicyTest в %TEMP% |
| T1053.005 (Scheduled Task) | schtasks /Create задачи SysUpdateCheck; событие 4698; XML в System32\Tasks |
| T1071 (Application Layer Protocol / C2) | Соединение powershell.exe к 192.0.2.100:4444 (Sysmon ID 3) |

## Наблюдения и инциденты в ходе расследования

1. Журнал Microsoft-Windows-Sysmon/Operational переполнялся за ночь — ранние
   события (первое создание sysupdate.dll, первый ID 3) затёрлись. Размер журнала
   увеличен до 256 МБ (wevtutil sl ... /ms:268435456).
2. Аудит «Другие события доступа к объектам» ({0CCE9227-69AE-11D9-BED3-505054503030})
   включён ПОСЛЕ первой регистрации задачи — 4698 за неё не создался. Событие получено
   после пересоздания задачи при включённом аудите. Вывод: аудит нужно включать ДО
   проверки, 4698 пишется только в момент создания задачи.
3. sysupdate.dll создан повторно вручную 11:23:33 для фиксации ID 11; это задокументировано
   как действие расследования (реставрация артефакта).
4. Запуск скрипта был заблокирован политикой выполнения сценариев; обойдён через
   -ExecutionPolicy Bypass (разовая, для текущего запуска).

## Команды сбора улик (воспроизведение)

- Sysmon ID 1: Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} | Where-Object { $_.Message -match 'lab_sim|schtasks|sysupdate' }
- Sysmon ID 11: Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11} | Select-Object TimeCreated, TargetFilename
- Sysmon ID 3: Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3} | Where-Object { $_.Message -match '192\.0\.2\.100' }
- Security 4698: Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698}
- Экспорт: Get-WinEvent ... | Out-File "$env:USERPROFILE\Desktop\logs_extract.txt" -Encoding utf8
