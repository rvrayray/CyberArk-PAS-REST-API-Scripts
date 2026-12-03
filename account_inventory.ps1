param(
  [string]$PVWA     = "https://pvwa.acme.lab",
  [string]$AuthType = "LDAP",          # CyberArk / LDAP / RADIUS
  [string]$OutDir   = "C:\Temp"
)

Import-Module psPAS
$cred = Get-Credential
New-PASSession -BaseURI $PVWA -Credential $cred -type $AuthType

# Handles epoch or datetime
$epoch = [datetime]'1970-01-01T00:00:00Z'
function cvt($v){
  if ($null -eq $v -or $v -eq '') { return $null }
  if ($v -is [datetime]) { return $v }
  try { $epoch.AddSeconds([double]$v).ToLocalTime() } catch { $null }
}

# Human/app usage actions; exclude CyberArk component users that retrieve internally
$usageActions = 'Retrieve|Use Password|Show|Copy|PSM Connect|Connect'
$systemUsers  = '^(PasswordManager|PSMApp|PSMGw|PSMAppUsers)'

$accounts = Get-PASAccount
$total = $accounts.Count; $i = 0
"Accounts found: $total"

$results = foreach ($a in $accounts) {
  $i++
  Write-Progress -Activity "Pulling account activity" -Status "$i of $total" -PercentComplete (($i/$total)*100)

  $acts = @(); $actErr = $null
  try { $acts = @(Get-PASAccountActivity -AccountID $a.id -ErrorAction Stop) }
  catch { $actErr = $_.Exception.Message }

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
    ActivityError   = $actErr
  }
}

$file = Join-Path $OutDir "Account_Cleanup_Data_$(Get-Date -f yyyyMMdd_HHmm).csv"
$results | Export-Csv $file -NoTypeInformation
"Exported $($results.Count) rows to $file"

Close-PASSession