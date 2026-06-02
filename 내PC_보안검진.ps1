# ============================================================
#  내PC 보안·건강 검진 도구  (Claude 제작)
#  - 시스템 건강검진 + 애드웨어/PUP 탐지 + 정리
#  PowerShell 5.1 호환
# ============================================================
param([switch]$Auto, [switch]$UpdateOnly)   # -Auto: 무인모드 / -UpdateOnly: 정의 업데이트만
$ErrorActionPreference = 'SilentlyContinue'
$Host.UI.RawUI.WindowTitle = "moon랩 보안검진"
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$script:logFile = Join-Path $PSScriptRoot "검진로그.txt"
function LogLine($s){ try{ Add-Content -Path $script:logFile -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + "  " + $s) -Encoding UTF8 }catch{} }

function Line { Write-Host ("=" * 64) -ForegroundColor DarkGray }
function Head($t){ Write-Host ""; Line; Write-Host ("  " + $t) -ForegroundColor Cyan; Line }
function Ok($t){ Write-Host ("  [정상] " + $t) -ForegroundColor Green }
function Warn($t){ Write-Host ("  [주의] " + $t) -ForegroundColor Yellow }
function Bad($t){ Write-Host ("  [위험] " + $t) -ForegroundColor Red }
function Info($t){ Write-Host ("        " + $t) -ForegroundColor Gray }

$script:issues = @()
function AddIssue($sev,$msg){ $script:issues += [pscustomobject]@{Sev=$sev; Msg=$msg} }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

if(-not $Auto){
  Clear-Host
  Write-Host ""
  Write-Host "   ███  moon랩  보안·건강 검진  ███" -ForegroundColor Magenta
  Write-Host "   관리자권한: $(if($isAdmin){'있음 (정리 가능)'}else{'없음 (검진만)'})" -ForegroundColor $(if($isAdmin){'Green'}else{'Yellow'})
}
if($Auto){ LogLine "===== moon랩 자동검진 시작 =====" }

# ----- 정의(탐지목록) 자동 업데이트 : GitHub raw 에서 받아옴 -----
function Update-Defs {
  $cfg = Join-Path $PSScriptRoot "업데이트주소.txt"
  if(-not (Test-Path $cfg)){ return }
  $base = (Get-Content $cfg -Encoding UTF8 | Where-Object { $_ -and ($_ -notmatch '^\s*#') } | Select-Object -First 1)
  if(-not $base){ return }
  $base = $base.Trim().TrimEnd('/')
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # 1) 탐지목록 업데이트
    $tmp = Join-Path $env:TEMP "moonlab_defs.txt"
    Invoke-WebRequest -Uri "$base/애드웨어목록.txt" -OutFile $tmp -TimeoutSec 15 -UseBasicParsing
    if((Test-Path $tmp) -and (Get-Item $tmp).Length -gt 0){
      Copy-Item $tmp (Join-Path $PSScriptRoot "애드웨어목록.txt") -Force
      if($Auto){ LogLine "탐지목록 업데이트 완료" } else { Info "탐지목록 최신화 완료" }
    }
    # 2) 프로그램 새 버전 확인(알림만)
    $remote = ((Invoke-WebRequest -Uri "$base/version.txt" -TimeoutSec 10 -UseBasicParsing).Content).Trim()
    $lvf = Join-Path $PSScriptRoot "version.txt"
    $local = if(Test-Path $lvf){ (Get-Content $lvf -Raw).Trim() } else { "0" }
    if($remote -and ($remote -ne $local)){
      if($Auto){ LogLine "새 버전 $remote 있음(현재 $local)" } else { Warn "moon랩 새 버전 $remote 있음(현재 $local) — 새 ZIP 받기 권장" }
    } elseif(-not $Auto){ Info "프로그램 최신 버전($local)" }
  } catch { if($Auto){ LogLine "업데이트 확인 실패(오프라인?)" } else { Info "업데이트 확인 건너뜀(오프라인?)" } }
}
Update-Defs
if($UpdateOnly){ return }

# ============================================================
Head "1. 저장장치 건강(SMART)"
$baddisk = $false
Get-PhysicalDisk | ForEach-Object {
  $h = $_.HealthStatus
  $msg = "{0}  [{1}]  {2}GB" -f $_.FriendlyName, $_.MediaType, [math]::Round($_.Size/1GB)
  if($h -eq 'Healthy'){ Ok "$msg : $h" } else { Bad "$msg : $h"; AddIssue 'R' "디스크 건강 이상: $($_.FriendlyName) ($h)"; $baddisk=$true }
}

# ============================================================
Head "2. 디스크 여유공간"
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  $free = [math]::Round($_.FreeSpace/1GB); $pct = [math]::Round($_.FreeSpace/$_.Size*100)
  $m = "{0}  여유 {1}GB ({2}%)" -f $_.DeviceID,$free,$pct
  if($pct -lt 10){ Bad $m; AddIssue 'R' "$($_.DeviceID) 여유공간 부족 ($pct%)" }
  elseif($pct -lt 20){ Warn $m; AddIssue 'Y' "$($_.DeviceID) 여유공간 적음 ($pct%)" }
  else{ Ok $m }
}

# ============================================================
Head "3. 파일시스템 손상 표식(더티비트)"
foreach($dl in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3").DeviceID){
  $o = fsutil dirty query $dl 2>$null
  if($o -match 'NOT'){ Ok "$dl 정상" }
  elseif($o){ Bad "$dl 손상표식 켜짐 → chkdsk 필요"; AddIssue 'R' "$dl 더티비트(chkdsk $dl /f 필요)" }
  else{ Info "$dl 조회불가(권한)" }
}

# ============================================================
Head "4. 메모리(RAM)"
$os = Get-CimInstance Win32_OperatingSystem
$dimms = Get-CimInstance Win32_PhysicalMemory
$caps = ($dimms | ForEach-Object { $_.Capacity/1GB })
Info ("총 {0}GB / 사용가능 {1}GB / 슬롯 {2}개 ({3})" -f [math]::Round($os.TotalVisibleMemorySize/1MB), [math]::Round($os.FreePhysicalMemory/1MB,1), $dimms.Count, ($caps -join '+' ) )
if(($caps | Select-Object -Unique).Count -gt 1){ Warn "메모리 용량 비대칭 → 듀얼채널 일부만 동작(같은 용량 짝맞춤 권장)"; AddIssue 'Y' "RAM 비대칭($($caps -join '+'))" } else { Ok "메모리 구성 균형" }

# ============================================================
Head "5. 크래시/비정상종료 이력 (최근 90일)"
$since = (Get-Date).AddDays(-90)
$kp = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=41;StartTime=$since})
$bc = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=1001;ProviderName='Microsoft-Windows-WER-SystemErrorReporting';StartTime=$since})
Info ("강제종료(Kernel-Power 41): {0}회 / 블루스크린: {1}회" -f $kp.Count,$bc.Count)
if($bc.Count){
  $codes = $bc | ForEach-Object { if($_.Message -match '(0x[0-9A-Fa-f]{8})'){$matches[1]} } | Group-Object | Sort-Object Count -Descending
  foreach($c in $codes){ Info ("   {0} : {1}회" -f $c.Name,$c.Count) }
  if(($codes | Where-Object {$_.Name -eq '0x00000116'})){ Info "   (0x116 = VIDEO_TDR = 그래픽카드 응답정지)" }
}
if($kp.Count -ge 10){ Bad "강제종료가 잦음 → GPU/전원/발열 점검 권장"; AddIssue 'R' "잦은 강제종료 $($kp.Count)회/90일" }
elseif($kp.Count -ge 3){ Warn "강제종료 다소 있음"; AddIssue 'Y' "강제종료 $($kp.Count)회/90일" }
else{ Ok "강제종료 드뭄" }

# ============================================================
Head "6. 그래픽카드(GPU)"
$smi = "$env:SystemRoot\System32\nvidia-smi.exe"
if(Test-Path $smi){
  $g = (& $smi --query-gpu=name,temperature.gpu,power.limit,power.default_limit --format=csv,noheader 2>$null)
  Info "NVIDIA: $g"
  Ok "GPU 인식됨"
} else { Info "NVIDIA GPU 없음 또는 nvidia-smi 미설치" }

# ============================================================
Head "7. 백신/보안"
$avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)
foreach($a in $avs){ Info ("백신: {0}" -f $a.displayName) }
$rt = @($avs).Count
if($rt -ge 2){ Warn "백신 $rt개 동시 설치 → 충돌·성능저하 가능. 하나만 실시간 권장"; AddIssue 'Y' "백신 중복($rt개)" }
elseif($rt -eq 1){ Ok "백신 1개" } else { Warn "등록된 백신 없음" }
$mp = Get-MpComputerStatus
if($mp){ if(-not $mp.FullScanEndTime){ Info "Windows Defender 전체검사 이력 없음 → 1회 권장" } }

# ============================================================
Head "8. 시작프로그램"
$run=@(); foreach($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'){ if(Test-Path $k){ $run += (Get-ItemProperty $k).PSObject.Properties | Where-Object {$_.Name -notmatch '^PS'} } }
Info "Run 등록 시작프로그램: $($run.Count)개"
if($run.Count -ge 12){ Warn "시작프로그램 많음 → 부팅 느려질 수 있음"; AddIssue 'Y' "시작프로그램 $($run.Count)개" }

# ============================================================
Head "9. 애드웨어 / PUP 탐지"
# 알려진 악성/광고성 이름
$known = 'winfavorites|favoritemon|favoriteurl|favoritesch|windowsfavorites|navigation ?updater|\bnau\b|bittorrenthelper|wizvera|onnara|smartstart|coupon|dealply|webbar|searchprotect|browserhelper|adscript'
# 정상으로 알려진 것(오탐 방지 화이트리스트)
$white = 'onedrive|microsoft|windows ?defender|teams|discord|spotify|google|chrome|opera|edge|epic ?games|steam|nvidia|realtek|adobe|dropbox|slack|zoom|copilot|gomcam|gom |epson|estsoft|alyac|altools|nateon|kakao|naver|ahnlab|v3|hancom|moon랩|moonlab'
# [업데이트] 탐지목록을 외부파일(애드웨어목록.txt)에서 추가로 불러옴 — 한 줄에 하나(정규식), #은 주석
$extra = Join-Path $PSScriptRoot "애드웨어목록.txt"
if(Test-Path $extra){
  $more = Get-Content $extra -Encoding UTF8 | Where-Object { $_ -and ($_ -notmatch '^\s*#') } | ForEach-Object { $_.Trim() }
  if($more){ $known = $known + '|' + ($more -join '|'); if($Auto){ LogLine "탐지목록 업데이트 적용: +$($more.Count)개 패턴" } }
}

$adwareTasks = @()
$suspectTasks = @()
Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | ForEach-Object {
  $t = $_
  foreach($a in $t.Actions){
    $cmd = ("{0} {1}" -f $a.Execute, $a.Arguments)
    if($cmd -match $known){ $adwareTasks += [pscustomobject]@{Name=$t.TaskName; Path=$t.TaskPath; Exec=$a.Execute} ; break }
    elseif(($a.Execute -match 'AppData|\\Temp\\|\\ProgramData\\|\\Public') -and ($cmd -notmatch $white)){
      $suspectTasks += [pscustomobject]@{Name=$t.TaskName; Path=$t.TaskPath; Exec=$a.Execute} ; break
    }
  }
}
# 알려진 광고성 폴더
$adFolders = @(
  "$env:APPDATA\winfavorites","$env:APPDATA\Navigation Updater","$env:LOCALAPPDATA\BitTorrentHelper",
  "$env:ProgramData\WindowsFavorites"
) | Where-Object { Test-Path $_ }

if($adwareTasks.Count -eq 0 -and $adFolders.Count -eq 0){ Ok "알려진 애드웨어 없음" }
if($adwareTasks){ Bad "애드웨어 예약작업 $($adwareTasks.Count)개 발견:"; $adwareTasks | ForEach-Object { Info ("작업: {0}  ->  {1}" -f $_.Name,$_.Exec); AddIssue 'R' "애드웨어작업: $($_.Name)" } }
if($adFolders){ Bad "애드웨어 폴더 $($adFolders.Count)개 발견:"; $adFolders | ForEach-Object { Info $_; AddIssue 'R' "애드웨어폴더: $_" } }
if($suspectTasks){ Warn "의심(검토要) 예약작업 $($suspectTasks.Count)개:"; $suspectTasks | ForEach-Object { Info ("작업: {0}  ->  {1}" -f $_.Name,$_.Exec) } }

# ============================================================
Head "■ 종합 요약"
$red = @($script:issues | Where-Object {$_.Sev -eq 'R'})
$yel = @($script:issues | Where-Object {$_.Sev -eq 'Y'})
if($red.Count -eq 0 -and $yel.Count -eq 0){ Ok "특이사항 없음 — 양호" }
if($red.Count){ Write-Host "  [위험 $($red.Count)건]" -ForegroundColor Red; $red | ForEach-Object { Write-Host "    - $($_.Msg)" -ForegroundColor Red } }
if($yel.Count){ Write-Host "  [주의 $($yel.Count)건]" -ForegroundColor Yellow; $yel | ForEach-Object { Write-Host "    - $($_.Msg)" -ForegroundColor Yellow } }

# ============================================================
# 정리 단계
$needClean = ($adwareTasks.Count + $adFolders.Count) -gt 0
$dirtyDrives = @()
foreach($dl in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3").DeviceID){ if((fsutil dirty query $dl 2>$null) -notmatch 'NOT'){ $dirtyDrives += $dl } }

# ---------- 무인(자동) 모드: 묻지 않고 알려진 애드웨어 제거 + 로그 ----------
if($Auto){
  LogLine ("검진결과  위험 $($red.Count)건 / 주의 $($yel.Count)건")
  if($isAdmin -and $needClean){
    $bak = Join-Path $PSScriptRoot ("백업_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    foreach($t in $adwareTasks){ schtasks /delete /tn $t.Name /f | Out-Null; LogLine "애드웨어작업 삭제: $($t.Name)" }
    foreach($f in $adFolders){ try{ New-Item $bak -ItemType Directory -Force | Out-Null; Copy-Item $f $bak -Recurse -Force; Remove-Item $f -Recurse -Force; LogLine "애드웨어폴더 삭제(백업): $f" }catch{ LogLine "삭제실패: $f" } }
  } elseif($needClean) { LogLine "정리대상 있으나 관리자권한 없음(스킵)" }
  LogLine "===== moon랩 자동검진 종료 ====="
  return
}

if($needClean -or $dirtyDrives.Count){
  Write-Host ""
  Line
  if(-not $isAdmin){
    Warn "정리하려면 관리자 권한이 필요합니다. (실행파일을 우클릭 > 관리자 권한으로 실행)"
  } else {
    Write-Host "  발견된 문제를 지금 정리할까요?" -ForegroundColor White
    if($adwareTasks){ Write-Host "   - 애드웨어 예약작업 $($adwareTasks.Count)개 삭제" }
    if($adFolders){ Write-Host "   - 애드웨어 폴더 $($adFolders.Count)개 삭제(백업 후)" }
    if($dirtyDrives){ Write-Host "   - $($dirtyDrives -join ',') 디스크검사(chkdsk) 다음 부팅에 예약" }
    $ans = Read-Host "  진행하려면 Y 입력 (취소: N)"
    if($ans -match '^[Yy]'){
      $bak = Join-Path $PSScriptRoot ("백업_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
      foreach($t in $adwareTasks){ schtasks /delete /tn $t.Name /f | Out-Null; Write-Host "    작업삭제: $($t.Name)" -ForegroundColor Green }
      foreach($f in $adFolders){
        try{ New-Item $bak -ItemType Directory -Force | Out-Null; Copy-Item $f $bak -Recurse -Force; Remove-Item $f -Recurse -Force; Write-Host "    폴더삭제(백업됨): $f" -ForegroundColor Green }catch{ Write-Host "    삭제실패: $f" -ForegroundColor Red }
      }
      foreach($dl in $dirtyDrives){ Write-Host "Y" | chkdsk $dl /f | Out-Null; Write-Host "    chkdsk 예약: $dl (다음 부팅 시 검사)" -ForegroundColor Green }
      if($adFolders){ Info "삭제된 폴더 백업 위치: $bak" }
      Write-Host "  정리 완료!" -ForegroundColor Green
    } else { Info "정리를 건너뛰었습니다." }
  }
}

Write-Host ""
Line
Write-Host "  검진 종료. 권장 추가조치:" -ForegroundColor White
Write-Host "   1) Windows 보안 > 전체검사 1회"
Write-Host "   2) AdwCleaner(무료)로 애드웨어 추가 정리"
Write-Host "   3) 백신은 1개만 실시간 사용"
Write-Host ""
Read-Host "아무 키나 누르면 닫힙니다 (Enter)"
