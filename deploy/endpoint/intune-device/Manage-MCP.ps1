[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Install','Detect','Uninstall')][string]$Action,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$AgentSHA256,
 [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$SignerThumbprint,
 [string]$IssuerPublicKey
)
$ErrorActionPreference='Stop'
if (![Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or ![Environment]::Is64BitProcess) { throw 'Run in 64-bit LocalSystem context.' }
$pf=[Environment]::GetFolderPath('ProgramFiles')
$root=Join-Path $pf 'Zasp Inventory Device'
$claude=Join-Path $pf 'ClaudeCode'
$drop=Join-Path $claude 'managed-settings.d'
$hook=Join-Path $drop '70-zasp-mcp.json'
$exe=Join-Path $root 'zasp-device-windows.exe'
$config=Join-Path $root 'mcp-overlay.json'
$marker=Join-Path $root 'mcp-managed-hook.sha256'
$task='Zasp Claude MCP Broker'
$utf8=New-Object Text.UTF8Encoding($false)

function Assert-Protected([string]$Path) {
 if (!(Test-Path -LiteralPath $Path)) { return }
 $item=Get-Item -LiteralPath $Path -Force
 if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Managed paths must not be reparse points.' }
 $acl=Get-Acl -LiteralPath $Path
 $admins=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
 if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admins) { throw 'Managed object has an unexpected owner.' }
 foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if ($ace.AccessControlType -ne 'Allow' -or ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
  if ($ace.IdentityReference.Value -notin $admins -and (([int]$ace.FileSystemRights -band 0x500d0156) -ne 0)) { throw 'Untrusted principal may modify managed data.' }
 }
}

function Write-Atomic([string]$Path,[string]$Value) {
 $tmp=Join-Path ([IO.Path]::GetDirectoryName($Path)) ([guid]::NewGuid().ToString()+'.tmp')
 try {
  [IO.File]::WriteAllText($tmp,$Value,$utf8)
  if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp,$Path,$null) } else { [IO.File]::Move($tmp,$Path) }
 } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp } }
}

function Valid-Release {
 if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { return $false }
 $sig=Get-AuthenticodeSignature -LiteralPath $exe
 return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Thumbprint -eq $SignerThumbprint -and (Get-FileHash -LiteralPath $exe).Hash -eq $AgentSHA256)
}

foreach ($path in @($root,$claude,$drop,$hook,$exe,$config,$marker)) { Assert-Protected $path }
$known=@()
if (Test-Path -LiteralPath $marker -PathType Leaf) {
 $known=@([IO.File]::ReadAllLines($marker))
 if ($known.Count -notin @(1,2) -or @($known | Where-Object { $_ -cnotmatch '^[A-F0-9]{64}$' }).Count) { throw 'Managed hook ownership marker is invalid.' }
}
$hash=if (Test-Path -LiteralPath $hook -PathType Leaf) { (Get-FileHash -LiteralPath $hook).Hash }
$job=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
$owned=$hash -and $hash -cin $known
if ($Action -eq 'Detect') {
 if ((Valid-Release) -and $owned -and (Test-Path -LiteralPath $config -PathType Leaf) -and $job.State -eq 'Running' -and
  $job.Actions[0].Execute -eq $exe -and $job.Actions[0].Arguments -eq 'mcp-broker') { Write-Output 'Managed MCP broker installed'; exit 0 }
 exit 1
}
if ($hash -and !$owned) { throw 'The Zasp managed MCP fragment is externally owned or edited.' }
if ($Action -eq 'Uninstall') {
 if ($owned) { Remove-Item -LiteralPath $hook }
 if ($job) { Stop-ScheduledTask -TaskName $task; Unregister-ScheduledTask -TaskName $task -Confirm:$false }
 foreach ($path in @($config,$marker)) { if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path } }
 return
}
if (!(Valid-Release)) { throw 'Install the pinned enrollment app first.' }
$managed=Test-Path -LiteralPath (Join-Path $root 'intune-enrollment.json') -PathType Leaf
if (!$managed -and (!(Test-Path -LiteralPath (Join-Path $root 'device.json') -PathType Leaf) -or !$IssuerPublicKey)) { throw 'The existing enrollment requires a separate MCP issuer public key.' }
$settingsConfig=[ordered]@{}
if ($IssuerPublicKey) {
 if ([Convert]::FromBase64String($IssuerPublicKey).Length -ne 32) { throw 'Expected an Ed25519 issuer public key.' }
 $settingsConfig.issuer_public_key=$IssuerPublicKey
}

# Use the pinned client's exec form to pass the Program Files path without shell parsing.
$hooks=[ordered]@{}
foreach ($event in @('PreToolUse','PostToolUse','PostToolUseFailure')) {
 $verb=if ($event -eq 'PreToolUse') { 'claude-mcp-pre' } else { 'claude-mcp-post' }
 $handler=[ordered]@{type='command';command=$exe;args=@($verb);timeout=3;onFailure='continue'}
 $hooks[$event]=@([ordered]@{matcher='^mcp__.*$';hooks=@($handler)})
}
$settings=([ordered]@{hooks=$hooks} | ConvertTo-Json -Depth 8 -Compress)
[IO.Directory]::CreateDirectory($drop)|Out-Null
Assert-Protected $claude
Assert-Protected $drop
if ($job) { Stop-ScheduledTask -TaskName $task }
Write-Atomic $config ($settingsConfig|ConvertTo-Json -Compress)
$system=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settingsJob=New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute $exe -Argument 'mcp-broker') -Principal $system -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settingsJob -Force|Out-Null
Start-ScheduledTask -TaskName $task

# Either old or new owned bytes are recognized if installation is interrupted.
$sha=[Security.Cryptography.SHA256]::Create()
try { $newHash=[BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($settings))).Replace('-','') } finally { $sha.Dispose() }
$transitions=@($known | Where-Object { $_ -ceq $hash -and $_ -cne $newHash }) + @($newHash)
Write-Atomic $marker ($transitions -join [Environment]::NewLine)
Write-Atomic $hook $settings
Write-Atomic $marker $newHash
