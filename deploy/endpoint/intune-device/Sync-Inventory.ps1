# Run by the device's LocalSystem transport task. The employee can write the
# fixed handoff but receives no task-control, signing or network authority.
$ErrorActionPreference='Stop'
$folder=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Zasp Inventory Device'
$agent=Join-Path $folder 'zasp-device-windows.exe'
. (Join-Path $PSScriptRoot 'Watch-Inventory.ps1')
# Leave time for issuer processing and signed acknowledgment within the pilot's
# five-minute budget. Manually enrolled inventory keeps its existing cadence.
$heartbeat=if (Test-Path -LiteralPath (Join-Path $folder 'intune-enrollment.json') -PathType Leaf) { 240 } else { 300 }
Watch-ZaspPaths -Files @(Join-Path $folder 'report.json') -TransportHeartbeatSeconds $heartbeat -OnChange {
 # sync owns the existing process lock, durable queue and device credential.
 # A transport failure retries at the next handoff or heartbeat.
 & $agent sync
}
