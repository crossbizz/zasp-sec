[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Install','Detect','Uninstall')][string]$Action,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$AgentSHA256,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$SignerThumbprint,
 [ValidatePattern('^S-1-(5-21|12-1)(-[0-9]+){4}$')][string]$EmployeeSID,
 [ValidateSet('personal','managed','project')][string]$Scope='personal',
 [string]$EnrollmentOrigin,
 [ValidatePattern('^pid_[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')][string]$EnrollmentGroupID,
 [string]$PolicyPublicKey,
 [string]$MCPPolicyPublicKey,
 [string]$ProjectRoot
)
$ErrorActionPreference='Stop'
if (![Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { throw 'Deploy as LocalSystem.' }
if (![Environment]::Is64BitProcess) { throw 'Run the 64-bit system PowerShell host.' }
$root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Zasp Inventory Device'
$exe=Join-Path $root 'zasp-device-windows.exe'
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$bootstrap=Join-Path $root 'intune-enrollment.json'
function Assert-Plain([string]$Path) {
 if ((Test-Path -LiteralPath $Path) -and ((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'A managed path is a reparse point.' }
}
function Valid-Release([string]$Path) {
 if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
 Assert-Plain $Path
 $sig=Get-AuthenticodeSignature -LiteralPath $Path
 return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash -eq $AgentSHA256 -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Thumbprint -eq $SignerThumbprint
}
Assert-Plain $root
Assert-Plain $exe
Assert-Plain $bootstrap
if ($Action -eq 'Detect') {
 $scan=Get-ScheduledTask -TaskName 'Zasp Inventory User Scan' -ErrorAction SilentlyContinue
 $sync=Get-ScheduledTask -TaskName 'Zasp Inventory Device Sync' -ErrorAction SilentlyContinue
 $pending=(Test-Path -LiteralPath $bootstrap -PathType Leaf) -and !(Get-Content -Raw -LiteralPath $bootstrap | ConvertFrom-Json).assigned_sid
 $scanReady=if ($pending) { !$scan } else { $scan -and $scan.Triggers.Count -eq 1 -and $scan.Triggers[0].CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' -and !$scan.Triggers[0].Repetition.Interval }
 if ((Valid-Release $exe) -and $sync -and $scanReady -and (Test-Path -LiteralPath (Join-Path $root 'Watch-Inventory.ps1') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $root 'Sync-Inventory.ps1') -PathType Leaf)) { Write-Output 'Installed'; exit 0 }
 exit 1
}
if ($Action -eq 'Uninstall') {
 if ((Get-ScheduledTask -TaskName 'Zasp Claude Pretool Broker' -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath (Join-Path $root 'pretool.json'))) { throw 'Remove the optional pre-tool assignment first.' }
 if ((Get-ScheduledTask -TaskName 'Zasp Claude MCP Broker' -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath (Join-Path $root 'mcp-overlay.json'))) { throw 'Remove the managed MCP assignment first.' }
 $tasks=@('Zasp Inventory User Scan','Zasp Inventory Device Sync')
 if (!(Test-Path -LiteralPath $exe)) {
  foreach ($task in $tasks) { if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'A scheduled task still needs controlled cleanup.' } }
  return
 }
 if (!(Valid-Release $exe)) { throw 'Installed release identity differs or is unavailable.' }
 foreach ($task in $tasks) {
  if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $task; Unregister-ScheduledTask -Confirm:$false -TaskName $task }
 }
 # Preserve the sealed queue for controlled recovery. Remove the employee's
 # plaintext handoff and managed collector after stopping the task that writes it.
 foreach ($known in @('Collect-Inventory.ps1','Watch-Inventory.ps1','Sync-Inventory.ps1','report.json','intune-enrollment.json')) {
  $item=Join-Path $root $known
  Assert-Plain $item
  if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item }
 }
 Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Zasp Inventory Device' -Name 'EmployeeStatusV1' -ErrorAction SilentlyContinue
 Remove-Item -LiteralPath $exe
 return
}
$existingConfig=Join-Path $root 'device.json'
Assert-Plain $existingConfig
$automatic=[bool]($EnrollmentOrigin -or $EnrollmentGroupID)
if ($automatic -and (!$EnrollmentOrigin -or !$EnrollmentGroupID -or $EnrollmentOrigin -notmatch '^https://[^/?#@\s]+$')) { throw 'Supply an HTTPS origin and the approved deployment group.' }
if ($automatic -and ([Convert]::FromBase64String($PolicyPublicKey).Length -ne 32 -or [Convert]::FromBase64String($MCPPolicyPublicKey).Length -ne 32 -or $PolicyPublicKey -ceq $MCPPolicyPublicKey)) { throw 'Provision independent Ed25519 issuer public keys.' }
if ($automatic -and $Scope -eq 'project' -and (!$ProjectRoot -or $ProjectRoot -notmatch '^[A-Za-z]:\\.+' -or [IO.Path]::GetFullPath($ProjectRoot) -cne $ProjectRoot -or $ProjectRoot.EndsWith('\'))) { throw 'Choose a canonical absolute local project path.' }
if ($ProjectRoot -and (!$automatic -or $Scope -ne 'project')) { throw 'Use ProjectRoot for the managed project assignment.' }
if (Test-Path -LiteralPath $bootstrap -PathType Leaf) {
 $prior=Get-Content -Raw -LiteralPath $bootstrap | ConvertFrom-Json
 if (!$automatic -or $prior.origin -cne $EnrollmentOrigin -or $prior.group_id -cne $EnrollmentGroupID -or $prior.scope -ne $Scope -or [string]$prior.project_root -cne $ProjectRoot -or $prior.policy_public_key -cne $PolicyPublicKey -or $prior.mcp_policy_public_key -cne $MCPPolicyPublicKey) { throw 'Retire and re-enroll the device before changing managed deployment scope.' }
 if (!$EmployeeSID) { $EmployeeSID=$prior.assigned_sid }
 if ($prior.assigned_sid -and $prior.assigned_sid -cne $EmployeeSID) { throw 'Retire and rebind before changing the assigned user.' }
}
if (Test-Path -LiteralPath $existingConfig) {
 if ($automatic) { throw 'An existing device uses manual enrollment. Use its existing binding or retire it before switching enrollment methods.' }
 $existing=Get-Content -Raw -LiteralPath $existingConfig | ConvertFrom-Json
 if ($existing.assigned_sid -ne $EmployeeSID -or $existing.scope -ne $Scope) { throw 'Assigned user or scope changed. Retire and re-enroll this device before reassignment.' }
}
if (!$EmployeeSID -and !$automatic) { throw 'Choose the assigned employee security identifier.' }
$src=Join-Path $PSScriptRoot 'zasp-device-windows.exe'
if (!(Valid-Release $src)) { throw 'Managed release hash or Authenticode verification failed.' }
[IO.Directory]::CreateDirectory($root) | Out-Null
Assert-Plain $root
# Program Files prevents an employee from creating or replacing the parent.
$folderAcl=New-Object Security.AccessControl.DirectorySecurity
$folderAcl.SetSecurityDescriptorSddlForm('O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
Set-Acl -LiteralPath $root -AclObject $folderAcl
foreach ($name in @('report.json','Collect-Inventory.ps1','Watch-Inventory.ps1','Sync-Inventory.ps1','identity.dpapi','transport.dpapi','state.dpapi','inventory.lock','device.json','intune-enrollment.dpapi')) { Assert-Plain (Join-Path $root $name) }
$report=Join-Path $root 'report.json'
if (!(Test-Path -LiteralPath $report)) { [IO.File]::WriteAllBytes($report,[byte[]]@()) }
# Only the assigned user gets write-data. A user cannot replace the file or grant access.
$fileAcl=New-Object Security.AccessControl.FileSecurity
$registryPath='HKLM:\SOFTWARE\Zasp Inventory Device'
if (!(Test-Path -LiteralPath $registryPath)) { New-Item -Path $registryPath | Out-Null }
$registryAcl=New-Object Security.AccessControl.RegistrySecurity
$registryRules='O:SYG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)'
$reportRules='O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'
if ($EmployeeSID) { $registryRules+="(A;;KR;;;$EmployeeSID)"; $reportRules+="(A;;0x100002;;;$EmployeeSID)" }
$registryAcl.SetSecurityDescriptorSddlForm($registryRules)
Set-Acl -LiteralPath $registryPath -AclObject $registryAcl
$fileAcl.SetSecurityDescriptorSddlForm($reportRules)
Set-Acl -LiteralPath $report -AclObject $fileAcl
if (!(Valid-Release $exe)) {
 $resume=@(Get-ScheduledTask -TaskName @('Zasp Claude Pretool Broker','Zasp Claude MCP Broker','Zasp Inventory Device Sync') -ErrorAction SilentlyContinue | Where-Object State -eq 'Running')
 foreach ($broker in $resume) {
  Stop-ScheduledTask -TaskName $broker.TaskName
  $until=(Get-Date).AddSeconds(15)
  while ((Get-ScheduledTask -TaskName $broker.TaskName).State -eq 'Running' -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 200 }
 }
 $tmp=Join-Path $root ([guid]::NewGuid().ToString()+'.tmp')
 try {
  [IO.File]::Copy($src,$tmp,$false)
  if (!(Valid-Release $tmp)) { throw 'Staged executable verification failed.' }
  if (Test-Path -LiteralPath $exe) { [IO.File]::Replace($tmp,$exe,$null) } else { [IO.File]::Move($tmp,$exe) }
 } finally {
  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp }
  foreach ($broker in $resume) { Start-ScheduledTask -TaskName $broker.TaskName }
 }
}
$collector=Join-Path $root 'Collect-Inventory.ps1'
foreach ($name in @('Watch-Inventory.ps1','Sync-Inventory.ps1','Collect-Inventory.ps1')) {
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $root $name) -Force
}
& $exe init-device-key
if ($LASTEXITCODE) { throw 'Device key initialization failed.' }
if ($automatic) {
 $assignment=[ordered]@{origin=$EnrollmentOrigin;group_id=$EnrollmentGroupID;scope=$Scope;policy_public_key=$PolicyPublicKey;mcp_policy_public_key=$MCPPolicyPublicKey}
 if ($EmployeeSID) { $assignment['assigned_sid']=$EmployeeSID }
 if ($ProjectRoot) { $assignment['project_root']=$ProjectRoot }
 $tmp=Join-Path $root ([guid]::NewGuid().ToString()+'.tmp')
 try {
  [IO.File]::WriteAllText($tmp,($assignment|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
  if (Test-Path -LiteralPath $bootstrap) { [IO.File]::Replace($tmp,$bootstrap,$null) } else { [IO.File]::Move($tmp,$bootstrap) }
 } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp } }
}
$system=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$argsValue='-NoProfile -NonInteractive -File "'+$collector+'" -Scope '+$Scope
$watchSettings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
foreach ($task in @('Zasp Inventory User Scan','Zasp Inventory Device Sync')) {
 $active=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
 if ($active -and $active.State -eq 'Running') { Stop-ScheduledTask -TaskName $task }
}
$syncArgs='-NoProfile -NonInteractive -File "'+(Join-Path $root 'Sync-Inventory.ps1')+'"'
Register-ScheduledTask -TaskName 'Zasp Inventory Device Sync' -Action (New-ScheduledTaskAction -Execute $ps -Argument $syncArgs) -Principal $system -Settings $watchSettings -Trigger (New-ScheduledTaskTrigger -AtStartup) -Force | Out-Null
Start-ScheduledTask -TaskName 'Zasp Inventory Device Sync'
# A signed-out employee starts the same task at next logon.
if ($EmployeeSID) {
 $employee=New-ScheduledTaskPrincipal -UserId $EmployeeSID -LogonType Interactive -RunLevel Limited
 Register-ScheduledTask -TaskName 'Zasp Inventory User Scan' -Action (New-ScheduledTaskAction -Execute $ps -Argument $argsValue) -Principal $employee -Settings $watchSettings -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $EmployeeSID) -Force | Out-Null
 Start-ScheduledTask -TaskName 'Zasp Inventory User Scan' -ErrorAction SilentlyContinue
}
