param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][int]$OwnerProcessId)
$ErrorActionPreference='Stop'
$taskRoot=(Resolve-Path -LiteralPath $Root).Path
if ((Split-Path -Leaf $taskRoot) -notmatch '^m4-business-abuse-[a-f0-9]{8}$' -or (Split-Path -Leaf (Split-Path -Parent $taskRoot)) -ne 'artifacts') { throw 'Owned artifact directory required' }
$taskOwner=Get-Process -Id $OwnerProcessId
$taskStarted=$taskOwner.StartTime
$taskPaths=@('\PhysicalDisk(_Total)\Avg. Disk sec/Transfer','\PhysicalDisk(_Total)\Current Disk Queue Length','\Memory\Available MBytes','\Processor(_Total)\% Processor Time')
$taskLabels=@('disk_seconds_per_transfer','disk_queue_length','available_memory_mib','host_cpu_percent')
$taskFile=[System.IO.File]::Open((Join-Path $taskRoot 'host-io.private.jsonl'),[System.IO.FileMode]::CreateNew)
$taskWriter=[System.IO.StreamWriter]::new($taskFile,[System.Text.UTF8Encoding]::new($false))
$taskWriter.AutoFlush=$true
$taskCount=0
$taskReason='ceiling'
try {
 for ($taskIndex=0;$taskIndex -lt 600;$taskIndex++) {
  if (Test-Path -LiteralPath (Join-Path $taskRoot 'host-io.stop')) { $taskReason='request';break }
  $taskCurrent=Get-Process -Id $OwnerProcessId -ErrorAction SilentlyContinue
  if ($null -eq $taskCurrent -or $taskCurrent.StartTime -ne $taskStarted) { $taskReason='owner_exit';break }
  $taskBegin=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  try {
   $taskSample=Get-Counter -Counter $taskPaths -MaxSamples 1
   $taskValues=[ordered]@{}
   for ($taskCounter=0;$taskCounter -lt $taskLabels.Count;$taskCounter++) {
    $taskMatches=@($taskSample.CounterSamples | Where-Object { $_.Path.ToLowerInvariant().EndsWith($taskPaths[$taskCounter].ToLowerInvariant()) })
    if ($taskMatches.Count -ne 1) { throw 'Counter mapping unavailable' }
    $taskValues[$taskLabels[$taskCounter]]=@{value=$taskMatches[0].CookedValue;status=$taskMatches[0].Status}
   }
   $taskRow=@{schema=1;available=$true;host_wall_begin_ms=$taskBegin;host_wall_end_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();values=$taskValues}
  } catch { $taskRow=@{schema=1;available=$false;host_wall_begin_ms=$taskBegin;host_wall_end_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()} }
  $taskWriter.WriteLine(($taskRow | ConvertTo-Json -Depth 5 -Compress));$taskCount++
  Start-Sleep -Seconds 5
 }
} finally { $taskWriter.Dispose() }
$taskResult=@{schema=1;completed=$true;samples=$taskCount;stopped_by=$taskReason}
$taskJson=$taskResult | ConvertTo-Json -Compress
$taskResultFile=[System.IO.File]::Open((Join-Path $taskRoot 'host-io-result.json'),[System.IO.FileMode]::CreateNew)
try { $taskBytes=[System.Text.Encoding]::UTF8.GetBytes($taskJson);$taskResultFile.Write($taskBytes,0,$taskBytes.Length) } finally { $taskResultFile.Dispose() }
