# 명함대장이 어떤 방식으로 자동 시작되는지 확인 (읽기만 하고 아무것도 바꾸지 않음)
# 관리자 PowerShell에서 실행해야 모든 항목이 보입니다.
param([int]$Port = 3000, [string]$Dir = 'C:\bizcard-server')
$ErrorActionPreference = 'SilentlyContinue'
$pat = 'bizcard|server\.js|node(\.exe)?\b|nssm|pm2|winsw'
# 명령줄에 키나 비밀번호가 있으면 가립니다.
function Hide-Secret($s) { $s = [string]$s; if ($s.Length -gt 300) { $s = $s.Substring(0, 300) + ' ...' }; $s -replace 'sk-ant-[\w-]+', '***' -replace '(?i)((password|passwd|pwd|secret|token|api_?key)\s*[=: ]\s*)\S+', '$1***' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$verdict = @()

"=== 0. 환경 ==="
"서버: $env:COMPUTERNAME / 관리자 권한: $admin / 마지막 부팅: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"

"`n=== 1. $Port 포트를 쓰는 프로세스와 부모 ==="
$all = @{}; Get-CimInstance Win32_Process | ForEach-Object { $all[[int]$_.ProcessId] = $_ }
$svc = @(Get-CimInstance Win32_Service)
$ownerPid = (Get-NetTCPConnection -LocalPort $Port -State Listen | Select-Object -First 1).OwningProcess
$chain = @()
if (-not $ownerPid) { "$Port 포트를 쓰는 프로세스가 없습니다." }
$id = [int]$ownerPid; $child = $null
while ($id -gt 4 -and $all.ContainsKey($id) -and $chain.Count -lt 10) {
  $p = $all[$id]
  if ($child -and $p.CreationDate -gt $child.CreationDate) { break }  # 번호가 재사용된 다른 프로세스
  $chain += $p
  $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
  "{0}PID {1}  {2}  사용자={3}  세션={4}  시작={5}" -f ('  ' * ($chain.Count - 1)), $p.ProcessId, $p.Name, $o.User, $p.SessionId, $p.CreationDate
  "{0}  명령: {1}" -f ('  ' * ($chain.Count - 1)), (Hide-Secret $p.CommandLine)
  $child = $p; $id = [int]$p.ParentProcessId
}
if ($child -and -not $all.ContainsKey([int]$child.ParentProcessId)) { "(그 위의 부모 프로세스는 이미 종료됨)" }
$ids = @($chain | ForEach-Object { [int]$_.ProcessId })

"`n=== 2. Windows 서비스 ==="
$hit = @($svc | Where-Object { ($_.ProcessId -gt 0 -and $ids -contains [int]$_.ProcessId -and $_.PathName -notmatch 'svchost') -or "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $pat })
foreach ($s in $hit) {
  "이름=$($s.Name)  상태=$($s.State)  시작유형=$($s.StartMode)  계정=$($s.StartName)"
  "  실행: $(Hide-Secret $s.PathName)"
  $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters"
  if ($k.Application) { "  실제 실행(NSSM): $($k.Application) $(Hide-Secret $k.AppParameters)  폴더=$($k.AppDirectory)  로그=$($k.AppStdout)" }
  if ($s.ProcessId -gt 0 -and $ids -contains [int]$s.ProcessId) { $verdict += "Windows 서비스 '$($s.Name)' (재시작: Restart-Service '$($s.Name)')" }
}
if (-not $hit) { "관련 서비스 없음" }

"`n=== 3. 작업 스케줄러 ==="
$n = 0
foreach ($t in Get-ScheduledTask) {
  $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments) [폴더 $($_.WorkingDirectory)]" }) -join ' ; '
  if ("$($t.TaskName) $act" -notmatch $pat) { continue }
  $n++; $i = $t | Get-ScheduledTaskInfo
  $trg = ($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task', '' }) -join ', '
  "이름=$($t.TaskPath)$($t.TaskName)  상태=$($t.State)  시작조건=$trg  계정=$($t.Principal.UserId)  마지막실행=$($i.LastRunTime)  결과=$($i.LastTaskResult)"
  "  실행: $(Hide-Secret $act)"
  "  실패 시 재시작: $($t.Settings.RestartCount)회 / 실행 시간 제한: $($t.Settings.ExecutionTimeLimit)"
  if ($t.State -eq 'Running') { $verdict += "작업 스케줄러 '$($t.TaskPath)$($t.TaskName)' (시작조건: $trg)" }
}
if (-not $n) { "관련 작업 없음" }

"`n=== 4. 시작프로그램 / 레지스트리 Run ==="
$st = @(Get-CimInstance Win32_StartupCommand | Where-Object { "$($_.Name) $($_.Command)" -match $pat })
$st | ForEach-Object { "$($_.Name)  위치=$($_.Location)  사용자=$($_.User)  명령=$(Hide-Secret $_.Command)" }
$dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @(Get-ChildItem C:\Users -Directory | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
$f = @($dirs | ForEach-Object { Get-ChildItem $_ -File } | Where-Object { $_.Name -ne 'desktop.ini' })
$f | ForEach-Object { "시작프로그램 파일: $($_.FullName)" }
if (-not $st -and -not $f) { "관련 항목 없음" }

"`n=== 5. PM2 / Docker / 실행 파일 ==="
$names = ($chain | ForEach-Object { "$($_.Name) $($_.CommandLine)" }) -join ' '
if ($names -match 'pm2') { $verdict += 'PM2 (pm2 list, pm2 restart 로 관리)' }
if ($names -match 'docker|wslrelay') { $verdict += 'Docker 컨테이너 (docker ps 로 확인)' }
"PM2 폴더: $((@(Get-Item C:\Users\*\.pm2) | ForEach-Object FullName) -join ', ')"
Get-ChildItem $Dir -File | Where-Object { $_.Extension -in '.bat', '.cmd', '.vbs', '.ps1', '.xml', '.exe' } | ForEach-Object { "폴더 안 실행 파일: $($_.Name)  ($($_.LastWriteTime))" }

"`n=== 6. 소스가 12월 8일 원본과 같은지 ==="
function Get-TextHash($p) { $t = [IO.File]::ReadAllText($p).Replace("`r`n", "`n"); ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($t)))).Replace('-', '').Substring(0, 16) }
$orig = [ordered]@{
  'server.js' = 'DB6F052E4EE26BF2'
  'public\index.html' = '315A5F38D194C04A'
  'public\login.html' = '0060B9731E7DB28E'
  'public\shim.js' = '93D355AA21D70F40'
}
$changed = @()
foreach ($fn in $orig.Keys) {
  $p = Join-Path $Dir $fn
  if (-not (Test-Path $p)) { "${fn}: 없음"; $changed += $fn }
  elseif ((Get-TextHash $p) -eq $orig[$fn]) { "${fn}: 원본과 같음" }
  else { "${fn}: 수정됨 ($((Get-Item $p).LastWriteTime))"; $changed += $fn }
}
$envFile = Join-Path $Dir '.env'
if (Test-Path $envFile) {
  "기존 .env 항목(값은 표시하지 않음): $((Get-Content $envFile -Encoding UTF8 | ForEach-Object { if ($_ -match '^\s*([A-Z0-9_]+)\s*=\s*\S') { $Matches[1] } }) -join ', ')"
  $dd = Get-Content $envFile -Encoding UTF8 | Where-Object { $_ -match '^\s*DATA_DIR\s*=' }; if ($dd) { "데이터 폴더 설정: $dd  ← 새 .env에도 똑같이 적으세요" }
}

"`n=== 판정 ==="
if ($changed) { "소스: 원본과 다른 파일이 있습니다. 덮어쓰지 말고 이 파일을 보내 주세요: $($changed -join ', ')" } else { "소스: 원본과 같습니다. 새 파일로 덮어써도 됩니다." }
if ($verdict) { $verdict | Select-Object -Unique | ForEach-Object { "자동시작 방식: $_" } }
elseif ($n) { "작업 스케줄러가 실행한 뒤 종료된 것으로 보입니다. 위 3번 항목의 작업을 확인하세요." }
elseif ($names -match 'cmd\.exe|powershell|explorer|WindowsTerminal') { "명령 창이나 시작프로그램에서 실행된 것으로 보입니다. 위 4번 항목을 확인하세요." }
else { "자동으로 판정하지 못했습니다. 위 결과 전체를 보내 주세요." }
if (-not $admin) { "주의: 관리자 권한이 아니어서 일부 항목이 빠졌을 수 있습니다." }
