<#
  CyberArk_Account_Cleanup.ps1
  ONE script: inventory -> CPM status -> activity (retrievals + PSM) -> DNS -> classification -> Excel workbook
  Read-only against the Vault. Auto-resumes from checkpoint if interrupted (re-run the same command).
  Use -Fresh to ignore checkpoints and start over.
#>
param(
  [string]$PVWA            = "https://pvwa.acme.lab",        # with or without /PasswordVault
  [string]$AuthType        = "LDAP",
  [string]$UserName        = "vaultadmin01",
  [string]$OutDir          = "C:\Temp\AccountCleanup",
  [int]   $PageSize        = 1000,
  [int]   $ListTimeout     = 300,
  [int]   $ActivityTimeout = 60,
  [int]   $UnusedDays      = 180,
  [int]   $AppUnusedDays   = 365,
  [string[]]$SkipActivityPlatforms = @(),                     # e.g. @('WIN-LCL-LCD')
  [switch]$Fresh,
  [switch]$SkipDnsCheck,
  [string[]]$SystemSafes = @('VaultInternal','SharedAuth_Internal','PasswordManager','PasswordManager_Pending',
      'PVWAConfig','PVWAPrivateUserPrefs','PVWAPublicData','PVWAReports','PVWATicketingSystem','PVWAUserPrefs',
      'PSM','PSMSessions','PSMLiveSessions','PSMUniversalConnectors','PSMUnmanagedSessionAccounts','PSMNotifications',
      'PSMPConf','PSMPADBUserProfile','PSMPADBridgeConf','PSMPADBridgeCustom','AccountsFeed','AccountsFeedADAccounts',
      'AccountsFeedDiscoveryLogs','Notification Engine','System','TelemetryConfig','AppProviderCacheSafe'),
  [string]$ComponentUserPattern = '^(PasswordManager|PVWAAppUser|PVWAGWUser|PSMApp|PSMGw|PSMAppUsers)',
  [string]$LinkedNamePattern    = '(?i)reconcile|recon|\blogon\b|cpm-scan',
  [string]$AppPattern           = '(?i)Application|CCP|AAM|\bAPI\b',
  [string[]]$BuiltInUsers       = @('administrator','root','krbtgt','guest','defaultaccount')
)

# ======================================================================
# Setup
# ======================================================================
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$stamp   = Get-Date -f yyyyMMdd_HHmm
$invCkpt = Join-Path $OutDir 'Checkpoint_Inventory.csv'
$actCkpt = Join-Path $OutDir 'Checkpoint_Activity.csv'
$xlsx    = Join-Path $OutDir "CyberArk_Account_Cleanup_$stamp.xlsx"
Start-Transcript -Path (Join-Path $OutDir "RunLog_$stamp.txt") -Append | Out-Null

if ($Fresh) { Remove-Item $invCkpt, $actCkpt -ErrorAction SilentlyContinue; Write-Host "Fresh run - checkpoints cleared" -ForegroundColor Yellow }

Import-Module psPAS -ErrorAction Stop
$root = ($PVWA.TrimEnd('/')) -replace '(?i)/PasswordVault$',''
$api  = "$root/PasswordVault/api"

# ---------- Helpers ----------
$epoch = [datetime]'1970-01-01T00:00:00Z'
function cvt($v)    { if ($null -eq $v -or "$v" -eq '') { return $null }; if ($v -is [datetime]) { return $v }
                      try { $epoch.AddSeconds([double]$v).ToLocalTime() } catch { $null } }
function ToDate($v) { if ($null -eq $v -or "$v" -eq '') { return $null }; if ($v -is [datetime]) { return $v }
                      try { [datetime]$v } catch { $null } }
function ShortUser($u) { $s = "$u".ToLower(); $s = ($s -split '\\')[-1]; ($s -split '@')[0] }

# ---------- Logon / API ----------
$cred = Get-Credential -UserName $UserName -Message "CyberArk logon ($AuthType)"
function Connect-Vault {
  try {
    New-PASSession -BaseURI $root -Credential $cred -type $AuthType -ErrorAction Stop
    $script:ws = (Get-PASSession).WebSession
    return $true
  } catch { Write-Host "Logon failed: $($_.Exception.Message)" -ForegroundColor Red; return $false }
}
if (-not (Connect-Vault)) { Stop-Transcript | Out-Null; return }
Write-Host "Logged on to $root as $UserName" -ForegroundColor Green

function Invoke-Api([string]$path, [int]$timeout) {
  try { Invoke-RestMethod -Uri "$api/$path" -Method GET -WebSession $script:ws -TimeoutSec $timeout -ErrorAction Stop }
  catch {
    if ($_.Exception.Message -match '401|logged off|Unauthorized') {
      Write-Host "   Session expired - re-logging on" -ForegroundColor Yellow
      if (Connect-Vault) { return Invoke-RestMethod -Uri "$api/$path" -Method GET -WebSession $script:ws -TimeoutSec $timeout -ErrorAction Stop }
    }
    throw
  }
}

# ======================================================================
# STEP 1 - Inventory (accounts + CPM status)
# ======================================================================
function Flatten($a) {
  [pscustomobject][ordered]@{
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

if (Test-Path $invCkpt) {
  $inventory = @(Import-Csv $invCkpt)
  Write-Host "`nSTEP 1: Using saved inventory ($($inventory.Count) accounts)" -ForegroundColor Cyan
}
else {
  Write-Host "`nSTEP 1: Pulling accounts (paged)..." -ForegroundColor Cyan
  $raw = New-Object System.Collections.Generic.List[object]
  $off = 0; $page = 0
  try {
    do {
      $page++
      $resp  = Invoke-Api "Accounts?limit=$PageSize&offset=$off" $ListTimeout
      $batch = @($resp.value)
      foreach ($b in $batch) { $raw.Add($b) }
      $of = if ($resp.count) { " of $($resp.count)" } else { '' }
      Write-Host ("   Page {0}: +{1}  (total {2}{3})" -f $page, $batch.Count, $raw.Count, $of)
      $off += $PageSize
    } while ($batch.Count -eq $PageSize)
  }
  catch {
    Write-Host "Account pull failed on page $page : $($_.Exception.Message)" -ForegroundColor Red
    if ($_.ErrorDetails.Message) { Write-Host "Detail: $($_.ErrorDetails.Message)" -ForegroundColor Red }
    Close-PASSession; Stop-Transcript | Out-Null; return
  }
  $seen = @{}
  $inventory = foreach ($a in $raw) { if (-not $seen.ContainsKey("$($a.id)")) { $seen["$($a.id)"] = 1; Flatten $a } }
  $inventory = @($inventory)
  $inventory | Export-Csv $invCkpt -NoTypeInformation
  Write-Host "Inventory: $($inventory.Count) accounts (saved)" -ForegroundColor Green
}

# ======================================================================
# STEP 2 - Activity (retrievals + PSM connects), checkpointed
# ======================================================================
$usageActions = 'Retrieve|Use Password|Show|Copy|PSM Connect|Connect'
$systemUsers  = '^(PasswordManager|PSMApp|PSMGw|PSMAppUsers)'

$actMap = @{}
if (Test-Path $actCkpt) { Import-Csv $actCkpt | ForEach-Object { $actMap["$($_.AccountID)"] = $_ } }
$todo = @($inventory | Where-Object { -not $actMap.ContainsKey("$($_.AccountID)") -or $actMap["$($_.AccountID)"].ActivityStatus -eq 'Error' })
Write-Host "`nSTEP 2: Activity - $($actMap.Count) already done, $($todo.Count) to go" -ForegroundColor Cyan

$i = 0; $consec = 0; $aborted = $false
$sw = [Diagnostics.Stopwatch]::StartNew()
foreach ($r in $todo) {
  $i++
  Write-Progress -Activity "Activity lookup" -Status "$i of $($todo.Count)" -PercentComplete (($i/$todo.Count)*100)

  $acts = @(); $status = 'OK'; $err = $null
  if ($SkipActivityPlatforms -contains $r.Platform) { $status = 'Skipped (platform)' }
  else {
    try {
      $resp = Invoke-Api "Accounts/$($r.AccountID)/Activities" $ActivityTimeout
      $acts = if ($resp.PSObject.Properties.Name -contains 'Activities') { @($resp.Activities) } else { @($resp) }
      $consec = 0
    }
    catch {
      $err = $_.Exception.Message
      $status = if ($err -match 'timed out|timeout') { 'TimedOut' } else { 'Error' }
      if ($status -eq 'Error') { $consec++ }
      Write-Host "[$i/$($todo.Count)] $($r.Safe) | $($r.Name) -> $status : $err" -ForegroundColor Yellow
    }
  }

  $usage = $acts | Where-Object { $_.Action -match $usageActions -and $_.User -notmatch $systemUsers }
  $last  = $usage | Sort-Object { cvt $_.Date } -Descending | Select-Object -First 1

  $row = [pscustomobject][ordered]@{
    AccountID      = $r.AccountID
    LastUsed       = cvt $last.Date
    LastUsedBy     = $last.User
    LastUsedAction = $last.Action
    UsageEvents    = @($usage).Count
    ActivityStatus = $status
    ActivityError  = $err
  }
  $row | Export-Csv $actCkpt -NoTypeInformation -Append
  $actMap["$($r.AccountID)"] = $row

  if ($consec -eq 10) { Write-Host "   10 errors in a row - forcing re-logon" -ForegroundColor Yellow; [void](Connect-Vault) }
  if ($consec -ge 25) {
    Write-Host "`nSTOPPED: 25 errors in a row. Last error: $err" -ForegroundColor Red
    Write-Host "Progress is saved. Re-run the same command to resume." -ForegroundColor Red
    $aborted = $true; break
  }
  if ($i % 250 -eq 0) {
    $rate = $i / $sw.Elapsed.TotalSeconds
    Write-Host ("   --- {0}/{1} | {2:N1}/sec | ETA {3:N0} min ---" -f $i, $todo.Count, $rate, ((($todo.Count-$i)/[math]::Max($rate,0.01))/60)) -ForegroundColor Cyan
  }
}
Write-Progress -Activity "Activity lookup" -Completed
Close-PASSession
if ($aborted) { Stop-Transcript | Out-Null; return }

# ======================================================================
# STEP 3 - DNS (cached per host)
# ======================================================================
$dnsCache = @{}
function Get-TargetHost($addr) {
  if (-not $addr) { return $null }
  if ($addr -match '^https?://') { try { return ([uri]$addr).Host } catch { return $null } }
  if ($addr -match '^\d{1,3}(\.\d{1,3}){3}$') { return 'IP' }
  if ($addr -match '[/\s?=&]') { return $null }
  return $addr
}
if (-not $SkipDnsCheck) {
  $hosts = @($inventory | ForEach-Object { Get-TargetHost $_.Address } | Where-Object { $_ -and $_ -ne 'IP' } | Sort-Object -Unique)
  Write-Host "`nSTEP 3: DNS check on $($hosts.Count) unique hosts..." -ForegroundColor Cyan
  $h = 0
  foreach ($hn in $hosts) {
    $h++
    Write-Progress -Activity "DNS check" -Status "$h of $($hosts.Count): $hn" -PercentComplete (($h/$hosts.Count)*100)
    try { Resolve-DnsName -Name $hn -QuickTimeout -ErrorAction Stop | Out-Null; $dnsCache[$hn] = $true } catch { $dnsCache[$hn] = $false }
  }
  Write-Progress -Activity "DNS check" -Completed
}

# ======================================================================
# STEP 4 - Classification
# ======================================================================
Write-Host "`nSTEP 4: Classifying..." -ForegroundColor Cyan
$dupGroups = @{}; $g = 0
$inventory | Group-Object { ("$($_.UserName)|$($_.Address)").ToLower() } | Where-Object Count -gt 1 | ForEach-Object {
  $g++; foreach ($m in $_.Group) { $dupGroups["$($m.AccountID)"] = "D$g" }
}

$now = Get-Date
$final = foreach ($r in $inventory) {
  $act      = $actMap["$($r.AccountID)"]
  $lastUsed = ToDate $act.LastUsed
  $days     = if ($lastUsed) { [int]($now - $lastUsed).TotalDays } else { $null }
  $created  = ToDate $r.Created
  $ageDays  = if ($created) { [int]($now - $created).TotalDays } else { $null }
  $hostName = Get-TargetHost $r.Address
  $dnsOK    = if ($SkipDnsCheck -or -not $hostName -or $hostName -eq 'IP') { $null } else { $dnsCache[$hostName] }

  $isLinkedHeur  = ("$($r.UserName) $($r.Name) $($r.Platform) $($r.Safe)") -match $LinkedNamePattern
  $isAppUse      = ("$($act.LastUsedBy)" -like 'Prov_*')
  $isAppLike     = $isAppUse -or ("$($r.Platform) $($r.Name) $($r.Safe)" -match $AppPattern)
  $isBuiltIn     = $BuiltInUsers -contains (ShortUser $r.UserName)
  $dupGroup      = $dupGroups["$($r.AccountID)"]
  $nameCollision = $r.Name -match '\(\d+\)$'

  $flags = @()
  if ("$($r.CPMStatus)" -match 'fail') { $flags += "CPM failing$(if ($r.ManualReason) { " [$($r.ManualReason)]" })" }
  if ($r.Address -and $r.Address -notmatch '://' -and $r.Name -notlike "*$($r.Address)*") { $flags += 'Name/address mismatch' }
  if ($act -and $act.ActivityStatus -ne 'OK') { $flags += "Activity $($act.ActivityStatus)" }

  $cat = $null; $why = $null
  if     ($SystemSafes -contains $r.Safe)                    { $cat='Keep - System';            $why="System safe '$($r.Safe)'" }
  elseif ("$($act.LastUsedBy)" -match $ComponentUserPattern)  { $cat='Keep - System';            $why="Used by component '$($act.LastUsedBy)'" }
  elseif ($isLinkedHeur)                                      { $cat='Keep - Linked (probable)'; $why='Name/platform/safe indicates reconcile/logon - verify' }
  elseif ($dnsOK -eq $false)                                  { $cat='Candidate - Orphan';       $why="Host '$hostName' does not resolve in DNS" }
  elseif ($isBuiltIn)                                         { $cat='Keep - Built-in';          $why="Built-in account '$($r.UserName)' - excluded by criteria" }
  elseif ($dupGroup -or $nameCollision) {
      $cat='Candidate - Duplicate'
      $why= if ($dupGroup) { "Same user+address as group $dupGroup" } else { 'Name collision suffix (n)' }
      if ($null -ne $days -and $days -le $UnusedDays) { $why += " (has recent use: $days d)" }
  }
  elseif ($isAppUse -and $null -ne $days -and $days -le $AppUnusedDays) { $cat='Keep - Active (App)'; $why="CP usage $days d ago by $($act.LastUsedBy)" }
  elseif ($null -ne $days -and $days -le $UnusedDays)         { $cat='Keep - Active';            $why="Used $days d ago by $($act.LastUsedBy)" }
  elseif ($isAppLike) {
      $cat='Review - App account'
      $why= if ($null -ne $days) { "Last use $days d ago by $($act.LastUsedBy) - confirm with owner" } else { 'App-type account, no recorded use - confirm with owner (CP caching)' }
  }
  elseif ($null -ne $ageDays -and $ageDays -lt $UnusedDays)   { $cat='Keep - Too new to judge';  $why="Created $ageDays d ago (< $UnusedDays)" }
  elseif ($act -and $act.ActivityStatus -ne 'OK')             { $cat='Review - Activity unknown'; $why="Activity lookup $($act.ActivityStatus) - usage unknown" }
  elseif ("$($r.CPMManaged)" -eq 'False')                     { $cat='Review - Manual';          $why="CPM disabled ($($r.ManualReason)), no use within $UnusedDays d" }
  elseif ("$($r.CPMStatus)" -match 'fail')                    { $cat='Review - CPM failure';     $why="CPM failing, no use within $UnusedDays d - check error (user gone?)" }
  else                                                        { $cat='Candidate - Unused';       $why="No use within $UnusedDays d, account age $ageDays d" }

  [pscustomobject][ordered]@{
    Category       = $cat
    Reason         = $why
    Flags          = ($flags -join '; ')
    AccountID      = $r.AccountID
    Safe           = $r.Safe
    Platform       = $r.Platform
    UserName       = $r.UserName
    Address        = $r.Address
    Name           = $r.Name
    LogonDomain    = $r.LogonDomain
    CPMManaged     = $r.CPMManaged
    CPMStatus      = $r.CPMStatus
    ManualReason   = $r.ManualReason
    Created        = $created
    AgeDays        = $ageDays
    LastModified   = ToDate $r.LastModified
    LastVerified   = ToDate $r.LastVerified
    LastReconciled = ToDate $r.LastReconciled
    LastUsed       = $lastUsed
    DaysSinceUse   = $days
    LastUsedBy     = $act.LastUsedBy
    LastUsedAction = $act.LastUsedAction
    UsageEvents    = $act.UsageEvents
    ActivityStatus = $act.ActivityStatus
    DnsHost        = $hostName
    DnsResolves    = $dnsOK
    DuplicateGroup = $dupGroup
  }
}
$final = @($final | Sort-Object Category, Safe, Name)

# ======================================================================
# STEP 5 - Excel workbook
# ======================================================================
Write-Host "`nSTEP 5: Building workbook..." -ForegroundColor Cyan
if (-not (Get-Module -ListAvailable ImportExcel)) {
  try { Install-Module ImportExcel -Scope CurrentUser -Force -ErrorAction Stop } catch { }
}
$catSummary  = $final | Group-Object Category | Sort-Object Name | Select-Object @{n='Category';e={$_.Name}}, Count
$flagSummary = $final | Where-Object Flags | ForEach-Object { $_.Flags -split '; ' } |
               ForEach-Object { ($_ -replace '\s*\[.*\]$','') } | Group-Object | Sort-Object Count -Descending |
               Select-Object @{n='Flag';e={$_.Name}}, Count
$runInfo = @(
  [pscustomobject]@{ Item='Run date';          Value=(Get-Date).ToString('yyyy-MM-dd HH:mm') }
  [pscustomobject]@{ Item='PVWA';              Value=$root }
  [pscustomobject]@{ Item='Run as';            Value=$UserName }
  [pscustomobject]@{ Item='Total accounts';    Value=$final.Count }
  [pscustomobject]@{ Item='Unused threshold';  Value="$UnusedDays days (apps: $AppUnusedDays)" }
  [pscustomobject]@{ Item='Linked detection';  Value='Name/platform/safe pattern - verify "probable" rows' }
)

if (Get-Module -ListAvailable ImportExcel) {
  Import-Module ImportExcel
  if (Test-Path $xlsx) { Remove-Item $xlsx }
  $common = @{ Path=$xlsx; AutoSize=$true; AutoFilter=$true; FreezeTopRow=$true; BoldTopRow=$true }
  $runInfo     | Export-Excel @common -WorksheetName 'Summary' -StartRow 1
  $catSummary  | Export-Excel -Path $xlsx -WorksheetName 'Summary' -StartRow ($runInfo.Count + 3) -AutoSize -BoldTopRow
  $flagSummary | Export-Excel -Path $xlsx -WorksheetName 'Summary' -StartRow ($runInfo.Count + @($catSummary).Count + 6) -AutoSize -BoldTopRow
  $final                                                        | Export-Excel @common -WorksheetName 'All Accounts'
  $final | Where-Object { $_.Category -like 'Candidate*' }      | Export-Excel @common -WorksheetName 'Candidates'
  $final | Where-Object { $_.Category -like 'Review*' }         | Export-Excel @common -WorksheetName 'Review'
  $final | Where-Object { $_.Flags }                            | Export-Excel @common -WorksheetName 'Flagged'
  Write-Host "Workbook: $xlsx" -ForegroundColor Green
}
else {
  $csv = $xlsx -replace '\.xlsx$','.csv'
  $final | Export-Csv $csv -NoTypeInformation
  Write-Host "ImportExcel not available - wrote CSV instead: $csv" -ForegroundColor Yellow
}

Write-Host "`nCategory summary:" -ForegroundColor Cyan
$catSummary | Format-Table -AutoSize
Stop-Transcript | Out-Null