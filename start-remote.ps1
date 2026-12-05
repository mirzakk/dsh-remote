# Starts tunnel publisher + a dedicated `dsh web` on 3098 and writes the private login link to LINK.txt (git-ignored).
$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
$dsh  = "C:\Users\mirza\AppData\Local\Programs\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd"
$port = 3098

Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "publish-tunnel|dsh --profile web|--profile web" -or ($_.Name -eq "cloudflared.exe" -and $_.CommandLine -match "127.0.0.1:(3098|3099)") } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item "$repo\publish.log","$repo\dsh-web.log","$repo\LINK.txt" -ErrorAction SilentlyContinue

$env:DSH_LOCAL_PORT = "$port"
Start-Process node -ArgumentList "tools/publish-tunnel.mjs" -WorkingDirectory $repo -WindowStyle Hidden -RedirectStandardOutput "$repo\publish.log" -RedirectStandardError "$repo\publish.err"

$host_ = $null
for ($i = 0; $i -lt 60 -and -not $host_; $i++) {
  Start-Sleep 2
  if (Test-Path "$repo\publish.log") { $m = Select-String -Path "$repo\publish.log" -Pattern "https://([a-z0-9-]+\.trycloudflare\.com)" | Select-Object -First 1; if ($m) { $host_ = $m.Matches[0].Groups[1].Value } }
}
if (-not $host_) { throw "tunnel URL not found" }

Start-Process cmd -ArgumentList "/c `"`"$dsh`" --profile web --no-open --port $port --trusted-host $host_`"" -WindowStyle Hidden -RedirectStandardOutput "$repo\dsh-web.log" -RedirectStandardError "$repo\dsh-web.err"

for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep 2
  if (Test-Path "$repo\dsh-web.log") {
    $m = Select-String -Path "$repo\dsh-web.log" -Pattern "token=([A-Za-z0-9_-]+)" | Select-Object -First 1
    if ($m) { Start-Sleep 2; $m = Select-String -Path "$repo\dsh-web.log" -Pattern "token=([A-Za-z0-9_-]+)" | Select-Object -First 1; "https://mirzakk.github.io/dsh-remote/#t=$($m.Matches[0].Groups[1].Value)" | Set-Content "$repo\LINK.txt" -Encoding ascii; "ok: LINK.txt written (tunnel $host_)"; exit 0 }
  }
}
throw "dsh web token line not found; see dsh-web.log"
