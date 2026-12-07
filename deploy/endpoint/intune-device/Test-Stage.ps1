[CmdletBinding()]
param([switch]$StageOnly)
$ErrorActionPreference='Stop'
# Exercise the staging path with a synthetic signature result. The separate
# native unsigned-release test uses the real Authenticode verifier.
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('zasp-pretool-stage-'+[guid]::NewGuid().ToString('N'))
try {
 [IO.Directory]::CreateDirectory($fixture)|Out-Null
 $exe=Join-Path $fixture 'synthetic-fixture.bin'
 [IO.File]::WriteAllText($exe,'inert staging fixture')
 $hash=(Get-FileHash -LiteralPath $exe).Hash
 $thumb='A'*40
 function Get-AuthenticodeSignature([string]$LiteralPath) {
  if ($LiteralPath -cne $exe) { throw 'Unexpected staging input.' }
  return [pscustomobject]@{Status='Valid'; SignerCertificate=[pscustomobject]@{Thumbprint=$thumb}}
 }
 $stage=Join-Path $fixture 'stage'
 & (Join-Path $PSScriptRoot 'Stage-Device.ps1') -SignedExecutable $exe -AgentSHA256 $hash -SignerThumbprint $thumb -NewOutput $stage
 foreach ($name in @('Manage-Device.ps1','Manage-Pretool.ps1','Manage-MCP.ps1','Collect-Inventory.ps1','Watch-Inventory.ps1','Sync-Inventory.ps1')) {
  if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $stage "input/$name")).Hash) { throw 'Staged management file differs.' }
 }
 foreach ($name in @('Detect-Device.ps1','Detect-Pretool.ps1','Detect-MCP.ps1')) {
  $path=Join-Path $stage $name
  $source=[IO.File]::ReadAllText($path)
  $errors=$null; $tokens=$null
  $null=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
  if ($errors.Count -or !$source.Contains($hash) -or !$source.Contains($thumb)) { throw "Invalid generated $name" }
 }
 $release=Get-Content -Raw -LiteralPath (Join-Path $stage 'zasp-device-release.json')|ConvertFrom-Json
 if ($release.package_version -cne '9.0.0' -or $release.windows_pilot_build -cne '26200.9974' -or $release.claude_code_version -cne '2.1.337' -or
     $release.executable_sha256 -cne $hash.ToLowerInvariant() -or $release.authenticode_thumbprint -cne $thumb) { throw 'Invalid release manifest.' }
 $transport=Join-Path $fixture 'transport'
 [IO.Directory]::CreateDirectory($transport)|Out-Null
 $sync=Join-Path $transport 'Sync-Inventory.ps1'
 Copy-Item -LiteralPath (Join-Path $stage 'input/Sync-Inventory.ps1') -Destination $sync
 [IO.File]::WriteAllText((Join-Path $transport 'Watch-Inventory.ps1'),@'
function Watch-ZaspPaths([string[]]$Files,[int]$TransportHeartbeatSeconds,[scriptblock]$OnChange) { $TransportHeartbeatSeconds }
'@)
 $legacyPoll,$managedPoll=& {
  function Join-Path([AllowEmptyString()][string]$Path,[string]$ChildPath) {
   if ($ChildPath -eq 'Zasp Inventory Device') { return $transport }
   Microsoft.PowerShell.Management\Join-Path -Path $Path -ChildPath $ChildPath
  }
  & $sync
  [IO.File]::WriteAllText((Join-Path $transport 'intune-enrollment.json'),'{}')
  & $sync
 }
 if ($legacyPoll -ne 300 -or $managedPoll -ne 240) { throw 'Managed policy polling requires headroom within the acknowledgment budget.' }
 $target=Join-Path $fixture 'wrong-pin'
 $rejected=$false
 try { & (Join-Path $PSScriptRoot 'Stage-Device.ps1') -SignedExecutable $exe -AgentSHA256 $hash -SignerThumbprint ('B'*40) -NewOutput $target } catch { $rejected=$_.Exception.Message -eq 'Release verification failed.' }
 if (!$rejected -or (Test-Path -LiteralPath $target)) {throw 'Mismatched signer was staged.'}
 Write-Output 'Verified generated Intune detectors and packaged broker management scripts.'
} finally { if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }

if (!$StageOnly) { & (Join-Path $PSScriptRoot 'Test-InventoryWatch.ps1') }
