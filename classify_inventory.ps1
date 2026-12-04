<#
  classify_accounts.ps1
  CyberArk account cleanup - classify inventory into cleanup categories
  Input : latest Account_Cleanup_Data_*.csv from account_inventory.ps1
  Output: Account_Cleanup_Classified_<timestamp>.csv
#>
param(
  [string]$InputCsv,                                  # blank = newest Account_Cleanup_Data_*.csv in OutDir
  [string]$PVWA          = "https://pvwa.acme.lab",
  [string]$AuthType      = "LDAP",
  [string]$UserName      = "vaultadmin01",
  [string]$OutDir        = "C:\Temp",
  [int]   $UnusedDays    = 180,                       # human/general accounts
  [int]   $AppUnusedDays = 365,                       # app / Credential Provider accounts
  [int]   $ApiTimeout    = 60,
  [switch]$SkipLinkedLookup,                          # skip API linked-account check (heuristics only)
  [switch]$SkipDnsCheck,
  [string[]]$SystemSafes = @('VaultInternal','SharedAuth_Internal','PasswordManager','PasswordManager_Pending',
      'PVWAConfig','PVWAPrivateUserPrefs','PVWAPublicData','PVWAReports','PVWATicketingSystem','PVWAUserPrefs',
      'PSM','PSMSessions','PSMLiveSessions','PSMUniversalConnectors','PSMUnmanagedSessionAccounts','PSMNotifications',
      'PSMPConf','PSMPADBUserProfile','PSMPADBridgeConf','PSMPADBridgeCustom','AccountsFeed','AccountsFeedADAccounts',
      'AccountsFeedDiscoveryLogs','Notification Engine','System','TelemetryConfig','AppProviderCacheSafe'),
  [string]$ComponentUserPattern = '^(PasswordManager|PVWAAppUser|PVWAGWUser|PSMApp|PSMGw|PSMAppUsers)',
  [string]$LinkedNamePattern    = '(?i)reconcile|recon|\blogon\b|cpm-scan',
  [string]$AppPattern           = '(?i)Application|CCP|AAM|\bAPI\b',
  [string[]]$BuiltInUsers       = @('administrator','root','krbtgt')
)

# ---------- Input ----------
if (-not $InputCsv) {
  $InputCsv = Get-ChildItem $OutDir -Filter 'Account_Cleanup_Data_*.csv' |
              Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $InputCsv -or -not (Test-Path $InputCsv)) { Write-Host "No input CSV found in $OutDir" -ForegroundColor Red; return }
Write-Host "Input: $InputCsv" -ForegroundColor Cyan
$rows = @(Import-Csv $InputCsv)
Write-Host "Rows loaded: $($rows.Count)" -ForegroundColor Cyan

function First { foreach ($x in $args) { if ($null -ne $x -and "$x" -ne '') { return $x } }; return $null }
function ToInt($v) { if ($null -eq $v -or "$v" -eq '') { return $null }; try { [int]$v } catch { $null } }
function ToDate($v) { if ($null -eq $v -or "$v" -eq '') { return $null }; try { [datetime]$v } catch { $null } }

# ---------- Linked accounts (API) ----------
$linkedIds = @{}; $linkedKeys = @{}; $linkedLookupOK = 0; $linkedLookupFail = 0
if (-not $SkipLinkedLookup) {
  Import-Module psPAS -ErrorAction Stop
  $cred = Get-Credential -UserName $UserName -Message "CyberArk logon ($AuthType) - linked account check"
  try { New-PASSession -BaseURI $PVWA -Credential $cred -type $AuthType -ErrorAction Stop }
  catch { Write-Host "Logon failed: $($_.Exception.Message)" -ForegroundColor Red; return }
  $ws = (Get-PASSession).WebSession
  $base = $PVWA.TrimEnd('/')

  $i = 0
  foreach ($r in $rows) {
    $i++
    Write-Progress -Activity "Checking linked accounts" -Status "$i of $($rows.Count)" -PercentComplete (($i/$rows.Count)*100)
    $uri = "$base/PasswordVault/api/ExtendedAccounts/$($r.AccountID)/LinkedAccounts"
    try {
      $resp = Invoke-RestMethod -Uri $uri -Method GET -WebSession $ws -TimeoutSec $ApiTimeout -ErrorAction Stop
      $linkedLookupOK++
      $items = if ($resp.PSObject.Properties.Name -contains 'LinkedAccounts') { @($resp.LinkedAccounts) } else { @($resp) }
      foreach ($l in $items) {
        if (-not $l) { continue }
        $lid = First $l.id $l.accountId $l.AccountID
        if ($lid) { $linkedIds["$lid"] = $true }
        $ls = First $l.safeName $l.safe $l.SafeName
        $ln = First $l.name $l.accountName $l.Name
        if ($ls -and $ln) { $linkedKeys["$ls|$ln".ToLower()] = $true }
      }
    }
    catch { $linkedLookupFail++ }
  }
  Write-Progress -Activity "Checking linked accounts" -Completed
  Close-PASSession
  Write-Host "Linked lookup: $linkedLookupOK OK, $linkedLookupFail failed, $($linkedIds.Count + $linkedKeys.Count) linked refs found" -ForegroundColor Cyan
  if ($linkedLookupOK -eq 0) { Write-Host "Linked-account API not usable here - falling back to name/platform heuristics." -ForegroundColor Yellow }
}

# ---------- DNS ----------
$dnsCache = @{}
function Get-TargetHost($addr) {
  if (-not $addr) { return $null }
  if ($addr -match '^https?://') { try { return ([uri]$addr).Host } catch { return $null } }
  if ($addr -match '^\d{1,3}(\.\d{1,3}){3}$') { return 'IP' }
  if ($addr -match '[/\s?=&]') { return $null }   # mangled/URL-ish, can't test
  return $addr
}
function Test-Dns($h) {
  if (-not $h -or $h -eq 'IP') { return $null }
  if ($dnsCache.ContainsKey($h)) { return $dnsCache[$h] }
  $ok = $true
  try { Resolve-DnsName -Name $h -QuickTimeout -ErrorAction Stop | Out-Null } catch { $ok = $false }
  $dnsCache[$h] = $ok; return $ok
}

# ---------- Duplicates ----------
$dupGroups = @{}; $g = 0
$rows | Group-Object { ("$($_.UserName)|$($_.Address)").ToLower() } | Where-Object Count -gt 1 | ForEach-Object {
  $g++; foreach ($m in $_.Group) { $dupGroups[$m.AccountID] = "D$g" }
}

# ---------- Classify ----------
$now = Get-Date
$out = foreach ($r in $rows) {
  $days    = ToInt $r.DaysSinceUse
  $created = ToDate $r.Created
  $ageDays = if ($created) { [int]($now - $created).TotalDays } else { $null }
  $hostName = if ($SkipDnsCheck) { $null } else { Get-TargetHost $r.Address }
  $dnsOK    = if ($SkipDnsCheck) { $null } else { Test-Dns $hostName }

  $isLinked     = $linkedIds.ContainsKey("$($r.AccountID)") -or $linkedKeys.ContainsKey("$($r.Safe)|$($r.Name)".ToLower())
  $isLinkedHeur = ("$($r.UserName) $($r.Name) $($r.Platform) $($r.Safe)") -match $LinkedNamePattern
  $isApp        = ($r.LastUsedBy -like 'Prov_*') -or ("$($r.Platform) $($r.Name) $($r.Safe)" -match $AppPattern)
  $isBuiltIn    = $BuiltInUsers -contains ("$($r.UserName)".ToLower())
  $dupGroup     = $dupGroups[$r.AccountID]
  $nameCollision = $r.Name -match '\(\d+\)$'

  $cat = $null; $why = $null
  if     ($SystemSafes -contains $r.Safe)                     { $cat='Keep - System';            $why="System safe '$($r.Safe)'" }
  elseif ($r.LastUsedBy -match $ComponentUserPattern)          { $cat='Keep - System';            $why="Used by component '$($r.LastUsedBy)'" }
  elseif ($isLinked)                                           { $cat='Keep - Linked';            $why='Confirmed linked (logon/reconcile) account' }
  elseif ($isLinkedHeur)                                       { $cat='Keep - Linked (probable)'; $why='Name/platform indicates reconcile/logon - verify' }
  elseif ($dnsOK -eq $false)                                   { $cat='Candidate - Orphan';       $why="Host '$hostName' does not resolve in DNS" }
  elseif ($isBuiltIn)                                          { $cat='Keep - Built-in';          $why="Built-in account '$($r.UserName)' - excluded by criteria" }
  elseif ($dupGroup -or $nameCollision)                        { $cat='Candidate - Duplicate';    $why= if ($dupGroup) { "Same user+address as group $dupGroup" } else { 'Name collision suffix (n)' }
                                                                 if ($null -ne $days -and $days -le $UnusedDays) { $why += " (has recent use: $days d)" } }
  elseif ($isApp -and $null -ne $days -and $days -le $AppUnusedDays) { $cat='Keep - Active (App)'; $why="App usage $days d ago by $($r.LastUsedBy)" }
  elseif ($null -ne $days -and $days -le $UnusedDays)          { $cat='Keep - Active';            $why="Used $days d ago by $($r.LastUsedBy)" }
  elseif ($isApp)                                              { $cat='Review - App account';     $why="App account, no use within $AppUnusedDays d - confirm with owner (CP caching)" }
  elseif ($null -ne $ageDays -and $ageDays -lt $UnusedDays)    { $cat='Keep - Too new to judge';  $why="Created $ageDays d ago (< $UnusedDays)" }
  elseif ($r.CPMManaged -eq 'False')                           { $cat='Review - Manual';          $why="CPM disabled ($($r.ManualReason)), no use within $UnusedDays d" }
  elseif ($r.CPMStatus -match 'fail')                          { $cat='Review - CPM failure';     $why="CPM failing, no use within $UnusedDays d - check error (user gone?)" }
  else                                                         { $cat='Candidate - Unused';       $why="No use within $UnusedDays d, account age $ageDays d" }

  $r | Select-Object *,
    @{n='Category';      e={$cat}},
    @{n='Reason';        e={$why}},
    @{n='AgeDays';       e={$ageDays}},
    @{n='DnsHost';       e={$hostName}},
    @{n='DnsResolves';   e={$dnsOK}},
    @{n='LinkedConfirmed';e={$isLinked}},
    @{n='DuplicateGroup';e={$dupGroup}}
}

# ---------- Output ----------
$file = Join-Path $OutDir "Account_Cleanup_Classified_$(Get-Date -f yyyyMMdd_HHmm).csv"
$out | Sort-Object Category, Safe, Name | Export-Csv $file -NoTypeInformation
Write-Host "Exported $(@($out).Count) rows to $file" -ForegroundColor Green
$out | Group-Object Category | Sort-Object Name | Select-Object Name, Count | Format-Table -AutoSize