# lab_sim.ps1 — симуляция цепочки атаки для учебной лабы SOC
# Цепочка: дроппер -> закрепление через планировщик -> C2-канал
# Запуск: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab_sim.ps1
# Требуется окно администратора.

$ErrorActionPreference = 'Stop'
Write-Host "=== LAB SIM: start ===" -ForegroundColor Cyan

# 1/3. Дроппер: создание файла в %APPDATA%
$payload = "$env:APPDATA\sysupdate.dll"
Set-Content -Path $payload -Value "SIMULATED PAYLOAD - LAB ENVIRONMENT ONLY" -Encoding ascii
Write-Host "[1/3] Dropper: создан $payload"

# 2/3. Закрепление: задача планировщика SysUpdateCheck
schtasks /Create /TN "SysUpdateCheck" /SC ONCE /ST 23:59 /F /TR "powershell.exe -NoProfile -Command Start-Sleep -Seconds 3"
Write-Host "[2/3] Persistence: задача SysUpdateCheck создана"

# 3/3. C2-канал: слушатель на 192.0.2.100:4444 и исходящее соединение к нему
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.0.2.100 -PrefixLength 32 -SkipAsSource $true | Out-Null
$job = Start-Job { $l = [System.Net.Sockets.TcpListener]::new(4444); $l.Start(); $c = $l.AcceptTcpClient(); $c.Close(); $l.Stop() }
Start-Sleep -Seconds 2
Test-NetConnection 192.0.2.100 -Port 4444 | Out-Null
Write-Host "[3/3] C2: соединение с 192.0.2.100:4444 выполнено"

# Уборка: снимаем адрес с интерфейса, чтобы не ломать NAT-сеть
Remove-NetIPAddress -IPAddress 192.0.2.100 -Confirm:$false -ErrorAction SilentlyContinue
Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
Write-Host "=== LAB SIM: done ===" -ForegroundColor Cyan
