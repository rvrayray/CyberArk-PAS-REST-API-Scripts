<#
  account_inventory.ps1  (v4 - large vault edition)
  Phase 1: safes -> accounts per safe (visible progress) -> inventory CSV
  Phase 2: per-account activity, appended row-by-row (resumable)
#>
param(
  [string]$PVWA            = "https://<J2-PVWA-FQDN>",   # with or without /PasswordVault
  [string]$AuthType        = "LDAP",
  [string]$UserName        = "",                          # blank = prompt
  [string]$OutDir          = "C:\Temp",
  [int]   $PageSize        = 1000,
  [int]   $ApiTimeout      = 120,                         # seconds, list calls
  [int]   $ActivityTimeout = 60,                          # seconds, per-account activity
  [string[]]$SkipActivityPlatforms = @(),                 # e.g. @('WIN-LCL-LCD')
  [string]$ResumeCsv,                                     # partial Account_Cleanup_Data csv to continue
  [switch]$InventoryOnly                                  # stop after Phase 1
)

Import-Module psPAS -ErrorAction Stop
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$stamp = Get-Date -f yyyyMMdd_HHmm

# ---------- Normalize URL ----------
$root = ($PVWA.TrimEnd('/')) -replace '(?i)/PasswordVault$',''
$api  = "$root/PasswordVault/api"

# ---------- Logon ----------
$cred = if ($UserName) { Get-Credential -UserName $UserName -Message "CyberArk logon ($AuthType)" }
        else           { Get-Credential -Message "CyberArk logon ($AuthType)" }
try {
  New-PASSession -BaseURI $root -Credential $cred -type $AuthType -ErrorAction Stop
  $script:ws = (Get-PASSession).WebSession
  Write-Host "Logged on to $root as $($cred.UserName)" -ForegroundColor Green
}
catch { Write-Host "Logon failed: $($_.Exception.Message)" -ForegroundColor Red; return }

function Reconnect {
  try {
    New-PASSession -BaseURI $root -Credential $cred -type $AuthType -ErrorAction Stop
    $script:ws = (Get-PASSession).WebSession
    Write-Host "   Session renewed" -ForegroundColor Yellow
    return $true
  } catch { Write-Host "   Re-logon failed: $($_.Exception.Message)" -ForegroundColor Red; return $false }
}

function Invoke-Api([string]$path, [int]$timeout = $ApiTimeout) {
  try { Invoke-RestMethod -Uri "$api/$path" -Method GET -WebSession $script:ws -TimeoutSec $timeout -ErrorAction Stop }
  catch {
    if ($_.Exception.Message -match '401|logged off|Unauthorized' -and (Reconnect)) {
      Invoke-RestMethod -Uri "$api/$path" -Method GET -WebSession $script:ws -TimeoutSec $timeout -ErrorAction Stop
    } else { throw }
  }
}

# ---------- Helpers ----------
$epoch = [datetime]'1970-01-01T00:00:00Z'
function cvt($v){
  if ($null -eq $v -or $v -eq '') { return $null }
  if ($v -is [datetime]) { return $v }
  try { $epoch.AddSeconds([double]$v).ToLocalTime() } catch { $null }
}
function Flatten($a) {
  [ordered]@{
    AccountID      = $a.id
    Safe           = $a.safeName
    Platform       = $a.platformId
    UserName       = $a.userName
    Address        = $a.address
    Name           = $a.name
    LogonDomain    = $a.platformAccountProperties.LogonDomain
    CPMManaged     = $a.secretManagement.automaticManagementEnabled
    CPMStatus      = $a.secretManagement.status
    ManualReason   = $a.secretManagement.manualManagementReason
    Created        = cvt $a.createdTime
    LastModified   = cvt $a.secretManagement.lastModifiedTime
    LastVerified   = cvt $a.secretManagement.lastVerifiedTime
    LastReconciled = cvt $a.secretManagement.lastReconciledTime
  }
}

# =====================================================================
# PHASE 1a - Safes
# =====================================================================
Write-Host "`nPHASE 1a: Listing safes..." -ForegroundColor Cyan
$safes = New-Object System.Collections.Generic.List[object]
$off = 0
try {
  do {
    $resp  = Invoke-Api "Safes?limit=$PageSize&offset=$off"
    $batch = @($resp.value)
    foreach ($b in $batch) { $safes.Add($b) }
    $off += $PageSize
    Write-Host "   Safes retrieved: $($safes.Count)"
  } while ($batch.Count -eq $PageSize)
}
catch { Write-Host "Safe listing failed: $($_.Exception.Message)" -ForegroundColor Red; Close-PASSession; return }
Write-Host "Total safes visible: $($safes.Count)" -ForegroundColor Green

# =====================================================================
# PHASE 1b - Accounts per safe
# =====================================================================
Write-Host "`nPHASE 1b: Pulling accounts safe by safe..." -ForegroundColor Cyan
$accounts   = New-Object System.Collections.Generic.List[object]
$safeErrors = New-Object System.Collections.Generic.List[object]
$s = 0
foreach ($safe in $safes) {
  $s++
  $sName  = $safe.safeName
  $before = $accounts.Count
  Write-Progress -Activity "Pulling accounts" -Status "Safe $s of $($safes.Count): $sName" -PercentComplete (($s/$safes.Count)*100)
  $filter = [uri]::EscapeDataString("safeName eq $sName")
  $off = 0
  try {
    do {
      $resp  = Invoke-Api "Accounts?filter=$filter&limit=$PageSize&offset=$off"
      $batch = @($resp.value)
      foreach ($b in $batch) { $accounts.Add($b) }
      $off += $PageSize
    } while ($batch.Count -eq $PageSize)
    Write-Host ("[{0}/{1}] {2} : {3} accts  (total {4})" -f $s, $safes.Count, $sName, ($accounts.Count - $before), $accounts.Count)
  }
  catch {
    $safeErrors.Add([pscustomobject]@{ Safe = $sName; Error = $_.Exception.Message })
    Write-Host "[$s/$($safes.Count)] $sName : ERROR $($_.Exception.Message)" -ForegroundColor Yellow
  }
}
Write-Progress -Activity "Pulling accounts" -Completed
Write-Host "Total accounts: $($accounts.Count)   Safe errors: $($safeErrors.Count)" -ForegroundColor Green

$invFile = Join-Path $OutDir "Account_Inventory_$stamp.csv"
$accounts | ForEach-Object { [pscustomobject](Flatten $_) } | Export-Csv $invFile -NoTypeInformation
Write-Host "Inventory saved: $invFile" -ForegroundColor Green
if ($safeErrors.Count) {
  $errFile = Join-Path $OutDir "Safe_Errors_$stamp.csv"
  $safeErrors | Export-Csv $errFile -NoTypeInformation
  Write-Host "Safe errors saved: $errFile" -ForegroundColor Yellow
}

if ($InventoryOnly) { Close-PASSession; Write-Host "InventoryOnly - stopping after Phase 1." -ForegroundColor Cyan; return }

# =====================================================================
# PHASE 2 - Activity per account (append + resumable)
# =====================================================================
$usageActions = 'Retrieve|Use Password|Show|Copy|PSM Connect|Connect'
$systemUsers  = '^(PasswordManager|PSMApp|PSMGw|PSMAppUsers)'

$outFile = if ($ResumeCsv) { $ResumeCsv } else { Join-Path $OutDir "Account_Cleanup_Data_$stamp.csv" }
$done = New-Object 'System.Collections.Generic.HashSet[string]'
if ($ResumeCsv -and (Test-Path $ResumeCsv)) {
  Import-Csv $ResumeCsv | ForEach-Object { [void]$done.Add($_.AccountID) }
  Write-Host "Resuming: $($done.Count) accounts already done in $ResumeCsv" -ForegroundColor Yellow
}

Write-Host "`nPHASE 2: Pulling activity -> $outFile" -ForegroundColor Cyan
$total = $accounts.Count; $i = 0; $processed = 0
$sw = [Diagnostics.Stopwatch]::StartNew()

foreach ($a in $accounts) {
  $i++
  if ($done.Contains("$($a.id)")) { continue }
  $processed++
  Write-Progress -Activity "Pulling account activity" -Status "$i of $total" -PercentComplete (($i/$total)*100)
  Write-Host "[$i/$total] $($a.safeName) | $($a.name)"

  $acts = @(); $actStatus = 'OK'; $actErr = $null
  if ($SkipActivityPlatforms -contains $a.platformId) { $actStatus = 'Skipped (platform)' }
  else {
    try {
      $resp = Invoke-Api "Accounts/$($a.id)/Activities" $ActivityTimeout
      $acts = if ($resp.PSObject.Properties.Name -contains 'Activities') { @($resp.Activities) } else { @($resp) }
    }
    catch {
      $actErr = $_.Exception.Message
      $actStatus = if ($actErr -match 'timed out|timeout') { 'TimedOut' } else { 'Error' }
      Write-Host "   Activity $actStatus : $actErr" -ForegroundColor Yellow
    }
  }

  $usage    = $acts | Where-Object { $_.Action -match $usageActions -and $_.User -notmatch $systemUsers }
  $last     = $usage | Sort-Object { cvt $_.Date } -Descending | Select-Object -First 1
  $lastDate = cvt $last.Date

  $row = Flatten $a
  $row.LastUsed       = $lastDate
  $row.LastUsedBy     = $last.User
  $row.LastUsedAction = $last.Action
  $row.DaysSinceUse   = if ($lastDate) { [int]((Get-Date) - $lastDate).TotalDays } else { $null }
  $row.UsageEvents    = @($usage).Count
  $row.ActivityStatus = $actStatus
  $row.ActivityError  = $actErr
  [pscustomobject]$row | Export-Csv $outFile -NoTypeInformation -Append

  if ($processed % 250 -eq 0) {
    $rate = $processed / $sw.Elapsed.TotalSeconds
    $remaining = ($total - $i) / [math]::Max($rate, 0.01)
    Write-Host ("   --- {0} done this run | {1:N1}/sec | ETA {2:N0} min ---" -f $processed, $rate, ($remaining/60)) -ForegroundColor Cyan
  }
}
Write-Progress -Activity "Pulling account activity" -Completed

Write-Host "`nDone. Output: $outFile" -ForegroundColor Green
Import-Csv $outFile | Group-Object ActivityStatus | Select-Object Name, Count | Format-Table -AutoSize
Close-PASSession