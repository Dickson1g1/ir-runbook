<#
.SYNOPSIS
    IR - Windows Host Network Isolation
.DESCRIPTION
    Blocks ALL network traffic via Windows Firewall except from the analyst management IP.
    Does NOT power off the machine - preserves volatile evidence.
.PARAMETER ManagementIP
    Analyst IP that retains full access after isolation
.PARAMETER IncidentID
    Incident ticket number
.PARAMETER Undo
    Switch to remove all isolation rules and restore network access
.EXAMPLE
    .\isolate_host.ps1 -ManagementIP "10.0.0.100" -IncidentID "INC-001"
    .\isolate_host.ps1 -Undo
#>
[CmdletBinding()]
param(
    [string]$ManagementIP,
    [string]$IncidentID = "UNKNOWN",
    [switch]$Undo
)

$PREFIX  = "IR_ISOLATION"
$logPath = "C:\IR\isolation_${IncidentID}.log"
New-Item -ItemType Directory -Path "C:\IR" -Force | Out-Null
function Log { param([string]$m); $e="[$(Get-Date -f 'HH:mm:ss')] $m"; Write-Host $e; Add-Content $logPath $e }

if ($Undo) {
    Log "REMOVING ISOLATION RULES..."
    Get-NetFirewallRule -DisplayName "${PREFIX}*" -EA SilentlyContinue | Remove-NetFirewallRule
    netsh advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound | Out-Null
    Log "All IR isolation rules removed. Verify with security lead before reconnecting."
    exit 0
}

if (-not $ManagementIP) { Write-Host "ERROR: -ManagementIP required. Usage: .\isolate_host.ps1 -ManagementIP '10.x.x.x' -IncidentID 'INC-001'"; exit 1 }

Log "================================================"
Log "HOST ISOLATION INITIATED"
Log "Incident      : $IncidentID"
Log "Management IP : $ManagementIP"
Log "Host          : $env:COMPUTERNAME"
Log "Analyst       : $env:USERNAME"
Log "================================================"
Log "ALL TRAFFIC WILL BE BLOCKED EXCEPT $ManagementIP"
Log "Proceeding in 10 seconds - Ctrl+C to abort..."
Start-Sleep 10

# Remove existing isolation rules
Get-NetFirewallRule -DisplayName "${PREFIX}*" -EA SilentlyContinue | Remove-NetFirewallRule

# Management exception FIRST (before blocking anything)
New-NetFirewallRule -DisplayName "${PREFIX}_ALLOW_MGMT_IN"  -Direction Inbound  -Action Allow -RemoteAddress $ManagementIP -Profile Any -Enabled True | Out-Null
New-NetFirewallRule -DisplayName "${PREFIX}_ALLOW_MGMT_OUT" -Direction Outbound -Action Allow -RemoteAddress $ManagementIP -Profile Any -Enabled True | Out-Null
Log "Management exception created for $ManagementIP"

# Block everything else
New-NetFirewallRule -DisplayName "${PREFIX}_BLOCK_ALL_IN"  -Direction Inbound  -Action Block -RemoteAddress Any -Profile Any -Enabled True | Out-Null
New-NetFirewallRule -DisplayName "${PREFIX}_BLOCK_ALL_OUT" -Direction Outbound -Action Block -RemoteAddress Any -Profile Any -Enabled True | Out-Null
netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound | Out-Null

Log "================================================"
Log "ISOLATION COMPLETE"
Log "$env:COMPUTERNAME is isolated. Only $ManagementIP has access."
Log "TO UNDO: .\isolate_host.ps1 -Undo"
Log "DO NOT undo without security lead approval."
Log "================================================"
