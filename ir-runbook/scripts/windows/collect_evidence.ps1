<#
.SYNOPSIS
    IR - Windows Volatile Evidence Collection
.DESCRIPTION
    Collects forensic artifacts from a live Windows system before isolation.
    Follows NIST SP 800-86 order of volatility.
.PARAMETER OutputPath
    Directory to save evidence
.PARAMETER IncidentID
    Incident ticket number
.EXAMPLE
    .\collect_evidence.ps1 -OutputPath "C:\IR\" -IncidentID "INC-001"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputPath,
    [Parameter(Mandatory=$true)][string]$IncidentID
)
$ErrorActionPreference = "Continue"
$timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$hostname    = $env:COMPUTERNAME
$evidenceDir = Join-Path $OutputPath "${IncidentID}_${hostname}_${timestamp}"
$logFile     = Join-Path $evidenceDir "collection_log.txt"
New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null

function Write-Log { param([string]$m,[string]$l="INFO"); $e="[$(Get-Date -f 'HH:mm:ss')] [$l] $m"; Write-Host $e; Add-Content $logFile $e }
function Save-Output { param([string]$fn,[ScriptBlock]$cmd); $f=Join-Path $evidenceDir $fn; try { & $cmd | Out-File $f -Enc UTF8; Write-Log "Collected: $fn" } catch { Write-Log "FAILED: $fn" "WARN" } }

Write-Log "================================================"
Write-Log "IR EVIDENCE COLLECTION STARTED"
Write-Log "Incident  : $IncidentID"
Write-Log "Host      : $hostname"
Write-Log "Analyst   : $env:USERNAME"
Write-Log "================================================"

# 1. System info
Save-Output "01_system_info.txt" { Get-WmiObject Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime | Format-List }

# 2. Network state (most volatile)
Write-Log "--- Network connections ---"
Save-Output "02_netstat.txt"           { netstat -anob 2>$null }
Save-Output "03_established.txt"       { Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).Name}} | Format-Table -Auto }
Save-Output "04_listening.txt"         { Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).Name}} | Format-Table -Auto }
Save-Output "05_dns_cache.txt"         { Get-DnsClientCache | Format-Table -Auto }
Save-Output "06_arp_route.txt"         { arp -a; route print }

# 3. Processes
Write-Log "--- Running processes ---"
Save-Output "07_processes.txt"         { Get-Process | Select-Object Id,ProcessName,CPU,StartTime,Path | Format-Table -Auto }
Save-Output "08_process_cmdlines.txt"  { Get-WmiObject Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | Format-Table -Auto }

# 4. Users
Write-Log "--- User sessions ---"
Save-Output "09_logged_in_users.txt"   { query user 2>$null }

# 5. Persistence
Write-Log "--- Persistence / autoruns ---"
Save-Output "10_services.txt"          { Get-Service | Format-Table -Auto }
Save-Output "11_scheduled_tasks.txt"   { Get-ScheduledTask | Select-Object TaskName,State,@{N='Actions';E={($_.Actions|%{$_.Execute})-join';'}} | Format-Table -Auto }
Save-Output "12_registry_autoruns.txt" {
    $keys = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
    foreach($k in $keys){ "--- $k ---"; Get-ItemProperty $k -EA SilentlyContinue | Format-List }
}

# 6. Recent files
Write-Log "--- Recent file activity ---"
Save-Output "13_recent_files.txt"      { Get-ChildItem C:\Users -Recurse -EA SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-24) -and !$_.PSIsContainer } | Select-Object FullName,LastWriteTime | Sort-Object LastWriteTime -Desc | Select-Object -First 200 | Format-Table -Auto }
Save-Output "14_temp_files.txt"        { Get-ChildItem $env:TEMP,"C:\Windows\Temp" -EA SilentlyContinue | Format-Table -Auto }

# 7. Event logs
Write-Log "--- Event log exports ---"
foreach($log in @("Security","System","Application")){
    $num = @{Security=15;System=16;Application=17}[$log]
    $f = Join-Path $evidenceDir "${num}_${log}.evtx"
    wevtutil epl $log $f 2>$null
    Write-Log "Collected: ${num}_${log}.evtx"
}

# 8. Hash manifest
Write-Log "--- Generating hash manifest ---"
$hf = Join-Path $evidenceDir "00_hashes.txt"
"IR Hash Manifest | Incident: $IncidentID | $(Get-Date)" | Out-File $hf
Get-ChildItem $evidenceDir -File | Where-Object { $_.Name -ne "00_hashes.txt" } | ForEach-Object {
    "$(( Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.Name)" | Add-Content $hf
}

Write-Log "================================================"
Write-Log "COLLECTION COMPLETE: $evidenceDir"
Write-Log "NEXT: Run isolate_host.ps1"
Write-Log "================================================"
