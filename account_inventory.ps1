<#
  account_inventory.ps1
  CyberArk account cleanup - inventory + last real usage per account
  v3: per-account timeout on activity calls; optional platform skip list
#>
param(
  [string]$PVWA            = "https://pvwa.acme.lab",
  [string]$AuthType        = "LDAP",          # CyberArk / LDAP / RADIUS
  [string]$UserName        = "vaultadmin01",
  [string]$OutDir          = "C:\Temp",
  [int]   $ActivityTimeout = 60,              # seconds per account
  [string[]]$SkipActivityPlatforms = @()      # e.g. @('WIN-LCL-LCD') to skip activity pull for these
)

Import-Module psPAS -ErrorAction Stop
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }

# ---- Logon ----
$cred = Get-Credential -UserName $UserName -Message "CyberArk logon ($AuthType)"
try {
  New-PASSession -BaseURI $PVWA -Credential $cred -type $AuthType -ErrorAction Stop
  Write-Host "Logged on to $PVWA as $UserName" -ForegroundColor Green
}
catch { Write-Host "Logon failed: $($_.Exception.Message)" -ForegroundColor Red; return }

# psPAS web session (carries the auth token) for direct calls with a timeout
$webSession = (Get-PASSession).WebSession
if (-not $webSession) { Write-Host "Could not get psPAS web session." -ForegroundColor Red; Close-PASSession; return }

# ---- Helpers ----
$epoch = [datetime]'1970-01-01T00:00:00Z'
function cvt($v){
  if ($null -eq $v -or $v -eq '') { return $null }
  if ($v -is [datetime]) { return $v }
  try { $epoch.AddSeconds([double]$v).ToLocalTime() } catch { $null }
}

function Get-ActivityWithTimeout($accountId){
  $uri  = "$($PVWA.TrimEnd('/'))/PasswordVault/api/Accounts/$accountId/Activities"
  $resp = Invoke-RestMethod -Uri $uri -Method GET -WebSession $webSession -TimeoutSec $ActivityTimeout -ErrorAction Stop
  if ($resp.PSObject.Properties.Name -contains 'Activities') { return @($resp.Activities) }
  return @($resp)
}

$usageActions = 'Retrieve|Use Password|Show|Copy|PSM Connect|Connect'
$systemUsers  = '^(PasswordManager|PSMApp|PSMGw|PSMAppUsers)'

# ---- Pull accounts ----
try { $accounts = @(Get-PASAccount -ErrorAction Stop) }
catch { Write-Host "Account pull failed: $($_.Exception.Message)" -ForegroundColor Red; Close-PASSession; return }

$total = $accounts.Count; $i = 0
Write-Host "Accounts found: $total" -ForegroundColor Cyan
if ($total -eq 0) { Write-Host "No accounts returned - check permissions/session." -ForegroundColor Yellow; Close-PASSession; return }

# ---- Per-account activity ----
$results = foreach ($a in $accounts) {
  $i++
  Write-Progress -Activity "Pulling account activity" -Status "$i of $total" -PercentComplete (($i/$total)*100)
  Write-Host "[$i/$total] $($a.safeName) | $($a.name)"

  $acts = @(); $actStatus = 'OK'; $actErr = $null
  if ($SkipActivityPlatforms -contains $a.platformId) {
    $actStatus = 'Skipped (platform)'
  }
  else {
    try { $acts = Get-ActivityWithTimeout $a.id }
    catch {
      $actErr = $_.Exception.Message
      $actStatus = if ($actErr -match 'timed out|timeout') { 'TimedOut' } else { 'Error' }
      Write-Host "   Activity $actStatus : $actErr" -ForegroundColor Yellow
    }
  }

  $usage = $acts | Where-Object { $_.Action -match $usageActions -and $_.User -notmatch $systemUsers }
  $last  = $usage | Sort-Object { cvt $_.Date } -Descending | Select-Object -First 1
  $lastDate = cvt $last.Date

  [pscustomobject]@{
    AccountID       = $a.id
    Safe            = $a.safeName
    Platform        = $a.platformId
    UserName        = $a.userName
    Address         = $a.address
    Name            = $a.name
    LogonDomain     = $a.platformAccountProperties.LogonDomain
    CPMManaged      = $a.secretManagement.automaticManagementEnabled
    CPMStatus       = $a.secretManagement.status
    ManualReason    = $a.secretManagement.manualManagementReason
    Created         = cvt $a.createdTime
    LastModified    = cvt $a.secretManagement.lastModifiedTime
    LastVerified    = cvt $a.secretManagement.lastVerifiedTime
    LastReconciled  = cvt $a.secretManagement.lastReconciledTime
    LastUsed        = $lastDate
    LastUsedBy      = $last.User
    LastUsedAction  = $last.Action
    DaysSinceUse    = if ($lastDate) { [int]((Get-Date) - $lastDate).TotalDays } else { $null }
    UsageEvents     = @($usage).Count
    ActivityStatus  = $actStatus
    ActivityError   = $actErr
  }
}
Write-Progress -Activity "Pulling account activity" -Completed

$file = Join-Path $OutDir "Account_Cleanup_Data_$(Get-Date -f yyyyMMdd_HHmm).csv"
$results | Export-Csv $file -NoTypeInformation
Write-Host "Exported $($results.Count) rows to $file" -ForegroundColor Green
$results | Group-Object ActivityStatus | Select-Object Name, Count | Format-Table -AutoSize

Close-PASSession