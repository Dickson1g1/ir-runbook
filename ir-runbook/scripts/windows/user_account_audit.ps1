<#
.SYNOPSIS
    IR - User Account Audit
.DESCRIPTION
    Audits a user account for compromise indicators: group memberships,
    recent logins, failed logins, recent account changes.
.PARAMETER Username
    Username to audit, or "ALL" for all accounts
.PARAMETER IncidentID
    Incident ticket number
.EXAMPLE
    .\user_account_audit.ps1 -Username "jsmith" -IncidentID "INC-001"
    .\user_account_audit.ps1 -Username "ALL" -IncidentID "INC-002"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Username,
    [Parameter(Mandatory=$true)][string]$IncidentID
)

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outFile   = "C:\IR\${IncidentID}_account_audit_${timestamp}.txt"
New-Item -ItemType Directory -Path "C:\IR" -Force | Out-Null
function Log { param([string]$m); Write-Host $m; Add-Content $outFile $m }

Log "================================================"
Log "USER ACCOUNT AUDIT"
Log "Incident  : $IncidentID"
Log "Username  : $Username"
Log "Analyst   : $env:USERNAME"
Log "Time      : $(Get-Date)"
Log "================================================"

$users = if ($Username -eq "ALL") { Get-LocalUser } else { Get-LocalUser -Name $Username -EA SilentlyContinue }
if (-not $users) { Log "ERROR: User '$Username' not found."; exit 1 }

foreach ($user in $users) {
    Log ""
    Log "--- ACCOUNT: $($user.Name) ---"
    Log "Enabled           : $($user.Enabled)"
    Log "Last logon        : $($user.LastLogon)"
    Log "Password last set : $($user.PasswordLastSet)"
    Log "Account created   : $($user.AccountCreated)"
    Log "Description       : $($user.Description)"

    Log ""
    Log "  Group memberships:"
    Get-LocalGroup | ForEach-Object {
        $grp = $_
        $members = Get-LocalGroupMember $grp -EA SilentlyContinue
        if ($members.Name -match $user.Name) {
            $flag = if ($grp.Name -match "Admin|Domain|Backup|Remote") { " *** PRIVILEGED ***" } else { "" }
            Log "    [MEMBER] $($grp.Name)$flag"
        }
    }

    Log ""
    Log "  Recent successful logins (last 7 days):"
    Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime=(Get-Date).AddDays(-7)} -EA SilentlyContinue |
        Where-Object { $_.Properties[5].Value -eq $user.Name } | Select-Object -First 20 |
        ForEach-Object { Log "    $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  IP=$($_.Properties[18].Value)  LogonType=$($_.Properties[8].Value)" }

    Log ""
    Log "  Recent failed logins (last 7 days):"
    Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-7)} -EA SilentlyContinue |
        Where-Object { $_.Properties[5].Value -eq $user.Name } | Select-Object -First 10 |
        ForEach-Object { Log "    $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  IP=$($_.Properties[19].Value)  FAILED" }
}

Log ""
Log "--- RECENTLY CREATED ACCOUNTS (last 7 days) ---"
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720;StartTime=(Get-Date).AddDays(-7)} -EA SilentlyContinue |
    ForEach-Object { Log "  $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  New account: $($_.Properties[0].Value)  By: $($_.Properties[4].Value)" }

Log ""
Log "--- PRIVILEGED GROUP CHANGES (last 7 days) ---"
Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4728,4732,4756);StartTime=(Get-Date).AddDays(-7)} -EA SilentlyContinue |
    ForEach-Object { Log "  $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  EventID=$($_.Id)  Member=$($_.Properties[0].Value)  Group=$($_.Properties[2].Value)  By=$($_.Properties[6].Value)" }

Log ""
Log "================================================"
Log "AUDIT COMPLETE: $outFile"
Log "================================================"
