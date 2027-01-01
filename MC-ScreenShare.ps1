# MC-ScreenShare.ps1 - read-only Minecraft screenshare scanner (Windows, PowerShell 5.1+)
# Deletes and changes nothing. Only SHA1 hashes of mod jars are sent out (to Modrinth).
# Hits are leads to check by hand, not proof.
param([string[]]$Path = @(), [switch]$Offline)

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

if ((Read-Host "This scans this PC for Minecraft cheats and saves a report. Player agrees? (yes/no)") -ne 'yes') { return }

# Client names. Add more (one regex per line) in signatures.txt next to this script.
$clients = @('prestige ?(client|launcher)','dqrkis','gooba','bloom ?client','bloom_logo','(^|\W)67 ?client',
  'doomsday ?client','vape ?(client|v4|lite)','meteor-?client','meteordevelopment','liquidbounce','wurstclient',
  'impactclient','rusherhack','futureclient','aristois','astolfo','novoline','asteria','xenon ?client',
  'argon ?client','hellion','catlean','dev[./]krypton','198macro','phantom-refmap','cheat-refmap')
$dir = if ($PSScriptRoot) { $PSScriptRoot } else { [AppDomain]::CurrentDomain.BaseDirectory }
$extra = Join-Path $dir 'signatures.txt'
if ($extra -and (Test-Path $extra)) { $clients += Get-Content $extra | Where-Object { $_.Trim() } }

# Module names catch renamed, private and unknown clients.
$modules = 'kill ?aura','auto ?crystal','auto ?anchor','auto ?totem','inventory ?totem','aim ?assist','trigger ?bot',
  'auto ?clicker','shield ?(breaker|disabler)','anti ?knockback','velocity ?module','jump ?reset','chest ?stealer',
  'player ?esp','storage ?esp','x-?ray','scaffold ?walk','fast ?place','click ?gui','self ?destruct','ping ?spoof',
  'fake ?lag','auto ?double ?hand','hitbox ?expand'

$clientRx = [regex]::new(($clients -join '|'), 'IgnoreCase')
$moduleRx = [regex]::new(($modules -join '|'), 'IgnoreCase')
$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding($level, $where, $why) {
  $findings.Add([pscustomobject]@{ Level = $level; Where = $where; Why = $why })
}

# Looks inside a jar, including jars packed within it.
function Scan-Zip($stream, $label, $depth, $hits) {
  try { $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read) }
  catch { Add-Finding 'WARN' $label 'Cannot open jar (corrupt or protected)'; return }
  $odd = 0
  foreach ($e in $zip.Entries) {
    foreach ($m in $clientRx.Matches($e.FullName)) { $hits.Client[$m.Value.ToLower()] = 1 }
    foreach ($m in $moduleRx.Matches($e.FullName)) { $hits.Module[$m.Value.ToLower()] = 1 }
    if ($e.Name -match '^([Il1]{4,}|[^\x00-\x7F]+|[a-zA-Z])\.class$') { $odd++ }
    if ($e.Length -gt 20MB -or $e.Name -notmatch '\.(class|json|jar|txt|properties|MF)$') { continue }
    $ms = New-Object IO.MemoryStream
    try { $s = $e.Open(); $s.CopyTo($ms); $s.Dispose() } catch { continue }
    if ($e.Name -like '*.jar') {
      if ($depth -lt 3) { $ms.Position = 0; Scan-Zip $ms "$label > $($e.Name)" ($depth + 1) $hits }
      continue
    }
    $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
    # Turns fullwidth lettering back into normal letters
    try { $text = $text.Normalize([Text.NormalizationForm]::FormKC) } catch {}
    foreach ($m in $clientRx.Matches($text)) { $hits.Client[$m.Value.ToLower()] = 1 }
    foreach ($m in $moduleRx.Matches($text)) { $hits.Module[$m.Value.ToLower()] = 1 }
  }
  if ($odd -gt 40) { Add-Finding 'WARN' $label "$odd oddly named classes (obfuscated)" }
  $zip.Dispose()
}

# 1. Find instances: running game, common launchers, and any -Path given
$procs = @(Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'")
$roots = @($Path) + "$env:APPDATA\.minecraft" + "$env:USERPROFILE\.lunarclient" + "$env:USERPROFILE\curseforge\minecraft\Instances"
$roots += "$env:APPDATA\PrismLauncher\instances", "$env:APPDATA\ModrinthApp\profiles", "$env:APPDATA\.feather"
foreach ($p in $procs) {
  if ($p.CommandLine -match '--gameDir\s+(?:"([^"]+)"|(\S+))') { $roots += "$($Matches[1])$($Matches[2])" }
}
$roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

# 2. Jars
Write-Host "Collecting jars..."
$search = $roots + "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", $env:TEMP
$jars = @(Get-ChildItem -LiteralPath ($search | Where-Object { Test-Path $_ }) -Recurse -Force -File -Filter *.jar -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -notmatch '\\(libraries|runtime|assets|jre)\\' } | Sort-Object FullName -Unique)
$hash = @{}
foreach ($j in $jars) { $hash[$j.FullName] = (Get-FileHash -LiteralPath $j.FullName -Algorithm SHA1).Hash.ToLower() }
$known = @{}; $online = $false
if (-not $Offline -and $jars) {
  try {
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $body = @{ hashes = @($hash.Values); algorithm = 'sha1' } | ConvertTo-Json
    $res = Invoke-RestMethod -Method Post -Uri https://api.modrinth.com/v2/version_files -ContentType 'application/json' -Body $body
    $res.PSObject.Properties | ForEach-Object { $known[$_.Name] = 1 }; $online = $true
  } catch { Add-Finding 'INFO' 'Modrinth' 'Lookup failed, jars not verified' }
}
$i = 0
foreach ($j in $jars) {
  Write-Progress -Activity 'Scanning jars' -Status $j.Name -PercentComplete (100 * (++$i) / $jars.Count)
  $hits = @{ Client = @{}; Module = @{} }
  foreach ($m in $clientRx.Matches($j.Name)) { $hits.Client[$m.Value.ToLower()] = 1 }
  $fs = $null
  try { $fs = [IO.File]::Open($j.FullName, 'Open', 'Read', 'ReadWrite'); Scan-Zip $fs $j.FullName 0 $hits }
  catch { Add-Finding 'WARN' $j.FullName 'Could not read file' }
  finally { if ($fs) { $fs.Dispose() } }
  $ok = $known.ContainsKey($hash[$j.FullName])
  $c = $hits.Client.Keys -join ', '; $m = $hits.Module.Keys -join ', '
  if ($c) { Add-Finding $(if ($ok) {'WARN'} else {'HIGH'}) $j.FullName "Client strings: $c | modules: $m" }
  elseif ($hits.Module.Count -ge 3) { Add-Finding $(if ($ok) {'WARN'} else {'HIGH'}) $j.FullName "Cheat modules: $m" }
  elseif ($hits.Module.Count) { Add-Finding 'WARN' $j.FullName "Module string: $m" }
  elseif ($online -and -not $ok -and $j.FullName -match '\\mods\\') { Add-Finding 'WARN' $j.FullName 'Unknown mod (not on Modrinth), check by hand' }
}

# 3. Running game: injection
if (-not $procs) { Add-Finding 'INFO' 'Process' 'Game not running. Rescan with it open to check for injection.' }
foreach ($p in $procs) {
  foreach ($m in [regex]::Matches([string]$p.CommandLine, '-(javaagent|agentpath|agentlib|Xbootclasspath|Dfabric\.addMods)[^\s"]*')) {
    Add-Finding 'WARN' "PID $($p.ProcessId)" "Launch flag: $($m.Value)"
  }
  try {
    foreach ($dll in (Get-Process -Id $p.ProcessId -ErrorAction Stop).Modules.FileName) {
      if ($dll -notmatch '\.dll$' -or $dll -like "$env:WINDIR\*") { continue }
      if ($clientRx.IsMatch($dll)) { Add-Finding 'HIGH' $dll 'Client-named DLL loaded in game' }
      elseif ($dll -notmatch '\\(runtime|jre|jdk|Java)' -and (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        Add-Finding 'WARN' $dll 'Unsigned DLL in game (some normal libraries are too)'
      }
    }
  } catch { Add-Finding 'INFO' "PID $($p.ProcessId)" 'Cannot list DLLs, run as admin' }
}

# 4. Traces: folders, logs, Prefetch, Recycle Bin
foreach ($d in Get-ChildItem -LiteralPath ($roots + $env:APPDATA + $env:LOCALAPPDATA) -Force -ErrorAction SilentlyContinue) {
  if ($clientRx.IsMatch($d.Name)) { Add-Finding 'HIGH' $d.FullName 'Client-named file or folder' }
}
foreach ($r in $roots) {
  $logs = Get-ChildItem -LiteralPath $r -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '\.log(\.gz)?$|^command_history\.txt$' -and $_.LastWriteTime -gt (Get-Date).AddDays(-14) }
  foreach ($f in $logs) {
    try {
      $s = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
      if ($f.Extension -eq '.gz') { $s = New-Object IO.Compression.GZipStream($s, [IO.Compression.CompressionMode]::Decompress) }
      $reader = New-Object IO.StreamReader($s); $t = $reader.ReadToEnd(); $reader.Dispose()
      $found = @($clientRx.Matches($t) | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique)
      if ($found) { Add-Finding 'WARN' $f.FullName "Mentions: $($found -join ', ') (could be chat, read the line)" }
    } catch {}
  }
}
$pf = Get-ChildItem "$env:WINDIR\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue
if (-not $pf) { Add-Finding 'INFO' 'Prefetch' 'Not readable, run as admin' }
$pf | Where-Object { $clientRx.IsMatch($_.Name) } | ForEach-Object { Add-Finding 'HIGH' $_.Name "Program ran, last $($_.LastWriteTime)" }
try {
  foreach ($x in (New-Object -ComObject Shell.Application).Namespace(10).Items()) {
    if ($x.Name -match '\.(jar|exe|dll)$' -or $clientRx.IsMatch($x.Name)) { Add-Finding 'WARN' "Recycle Bin: $($x.Name)" 'Deleted file, ask about it' }
  }
} catch {}

# 5. Report
$order = @{ HIGH = 0; WARN = 1; INFO = 2 }
$sorted = $findings | Sort-Object { $order[$_.Level] }, Where
foreach ($f in $sorted) {
  $colour = @{ HIGH = 'Red'; WARN = 'Yellow'; INFO = 'Gray' }[$f.Level]
  Write-Host "[$($f.Level)] $($f.Where)`n    $($f.Why)" -ForegroundColor $colour
}
$report = Join-Path ([Environment]::GetFolderPath('Desktop')) "ss-report-$(Get-Date -f yyyyMMdd-HHmmss).txt"
@("Scanned $($jars.Count) jars on $env:COMPUTERNAME at $(Get-Date)") + ($sorted | ForEach-Object { "[$($_.Level)] $($_.Where) :: $($_.Why)" }) | Set-Content $report
Write-Host "`nHIGH: $(@($findings | Where-Object Level -eq 'HIGH').Count). Report saved to $report"
Read-Host "Press Enter to close" | Out-Null
