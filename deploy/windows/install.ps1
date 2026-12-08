<#
.SYNOPSIS
    安装 LanBridge 为 Windows 服务。

.DESCRIPTION
    LanBridge 需要创建虚拟网卡（wintun）、修改路由表、写 WinNat 规则，
    这三件事都要求管理员权限，因此安装和运行都必须提权。

    脚本做四件事：
      1. 检查管理员权限与 wintun.dll 是否存在
      2. 把二进制和驱动复制到 %ProgramFiles%\LanBridge
      3. 注册为 Windows 服务（开机自启，崩溃自动重启）
      4. 放行防火墙的 47821/udp 与 47821/tcp

.PARAMETER Role
    hub   = 主控端（把自己所在的局域网共享出去）
    spoke = 接入端（接入主控端的局域网）

.PARAMETER Hub
    仅 spoke 需要：主控端的信令地址，例如 http://[240e::1]:47821

.PARAMETER Secret
    仅 spoke 需要：主控端 init 时打印的 32 字节十六进制密钥

.PARAMETER Session
    仅 spoke 需要：主控端的会话标识

.PARAMETER Routes
    要桥接的网段，逗号分隔。hub 侧填自己局域网的真实网段，
    例如 192.168.41.0/24（这样对端浏览器输入 192.168.41.5 才可达）。

.PARAMETER Uninstall
    停止服务、删除服务注册并移除程序目录。

.EXAMPLE
    # 在 A 机（主控端）
    .\install.ps1 -Role hub -Routes 192.168.41.0/24

.EXAMPLE
    # 在 B 机（接入端），用 A 打印出来的邀请串
    .\install.ps1 -Role spoke -Hub "http://[240e::1]:47821" -Secret "ab12..." -Session "A-PC-1a2b3c4d"
#>

[CmdletBinding()]
param(
    [ValidateSet('hub', 'spoke', 'idle')]
    [string]$Role = 'idle',

    [string]$Hub = '',
    [string]$Secret = '',
    [string]$Session = '',
    [string]$Routes = '',
    [int]$MTU = 1420,
    [int]$ListenPort = 47821,

    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ServiceName = 'LanBridge'
$InstallDir  = Join-Path $env:ProgramFiles 'LanBridge'
$DataDir     = Join-Path $env:ProgramData 'LanBridge'
$ConfigPath  = Join-Path $DataDir 'config.json'
$ExePath     = Join-Path $InstallDir 'lanbridge.exe'
$DllPath     = Join-Path $InstallDir 'wintun.dll'

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "  ✓ $msg" -ForegroundColor Green }
function Fail($msg)       { Write-Host "  ✗ $msg" -ForegroundColor Red; exit 1 }

# ── 0. 管理员检查 ────────────────────────────────────────────────────────
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail '必须以管理员身份运行 PowerShell。右键开始菜单 → 终端(管理员)，然后重新执行本脚本。'
}

# ── 卸载分支 ─────────────────────────────────────────────────────────────
if ($Uninstall) {
    Write-Step '卸载 LanBridge'
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $ServiceName | Out-Null
        Write-Ok '服务已删除'
    }
    if (Get-NetNat -Name 'LanBridge-NAT' -ErrorAction SilentlyContinue) {
        Remove-NetNat -Name 'LanBridge-NAT' -Confirm:$false
        Write-Ok 'WinNat 规则已删除'
    }
    foreach ($rule in @('LanBridge-UDP', 'LanBridge-TCP')) {
        Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
    }
    Write-Ok '防火墙规则已删除'
    if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
    Write-Host ''
    Write-Host "配置保留在 $ConfigPath（内含密钥），如不再需要请手动删除。" -ForegroundColor Yellow
    exit 0
}

# ── 1. 检查安装素材 ──────────────────────────────────────────────────────
Write-Step '检查安装素材'

$srcExe = Join-Path $PSScriptRoot 'lanbridge.exe'
if (-not (Test-Path $srcExe)) {
    # 允许脚本位于 dist 目录旁边执行
    $alt = Join-Path (Split-Path $PSScriptRoot -Parent) 'lanbridge.exe'
    if (Test-Path $alt) { $srcExe = $alt } else {
        Fail "找不到 lanbridge.exe。请把本脚本与 lanbridge.exe、wintun.dll 放在同一目录。"
    }
}
Write-Ok "二进制 $srcExe"

$srcDll = Join-Path $PSScriptRoot 'wintun.dll'
if (-not (Test-Path $srcDll)) {
    $alt = Join-Path (Split-Path $PSScriptRoot -Parent) 'wintun.dll'
    if (Test-Path $alt) {
        $srcDll = $alt
    } else {
        # 仓库里不放二进制，从源码装的人需要先跑一次下载脚本
        Fail ("找不到 wintun.dll（创建虚拟网卡必需，来自 wintun.net，WireGuard 官方项目）。" +
              "`n     如果是源码安装，先运行： .\deploy\fetch-wintun.ps1")
    }
}
Write-Ok "驱动   $srcDll"

# ── 2. 落盘 ──────────────────────────────────────────────────────────────
Write-Step "安装到 $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir    | Out-Null

$running = Get-Process -Name 'lanbridge' -ErrorAction SilentlyContinue
if ($running) {
    Write-Host '  先停止正在运行的实例' -ForegroundColor DarkGray
    Stop-Process -Name 'lanbridge' -Force
    Start-Sleep -Milliseconds 500
}

Copy-Item $srcExe $ExePath -Force
Copy-Item $srcDll $DllPath -Force
Write-Ok '文件已复制'

# ── 3. 写配置 ────────────────────────────────────────────────────────────
Write-Step '写入配置'

$initArgs = @('init', '--role', $Role, '--config', $ConfigPath,
              '--mtu', $MTU, '--listen', $ListenPort)
if ($Hub)     { $initArgs += @('--hub', $Hub) }
if ($Secret)  { $initArgs += @('--secret', $Secret) }
if ($Session) { $initArgs += @('--session', $Session) }
if ($Routes)  { $initArgs += @('--routes', $Routes) }

& $ExePath @initArgs
if ($LASTEXITCODE -ne 0) { Fail '初始化配置失败。' }
Write-Ok "配置 $ConfigPath"

# ── 4. 防火墙 ────────────────────────────────────────────────────────────
Write-Step '放行防火墙'

# 47821/udp 走隧道数据与打洞探测，47821/tcp 走候选交换。
# 只开这两个端口，管理界面刻意留在一环回地址，不对外开放。
foreach ($spec in @(
    @{ Name = 'LanBridge-UDP'; Proto = 'UDP' },
    @{ Name = 'LanBridge-TCP'; Proto = 'TCP' }
)) {
    Remove-NetFirewallRule -DisplayName $spec.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $spec.Name `
        -Direction Inbound -Action Allow `
        -Protocol $spec.Proto -LocalPort $ListenPort `
        -Profile Any | Out-Null
}
Write-Ok "已放行 $ListenPort/udp $ListenPort/tcp"

# ── 5. 注册服务 ──────────────────────────────────────────────────────────
Write-Step '注册 Windows 服务'

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Milliseconds 800
}

# binPath 必须把 --config 摆在参数里：服务启动时的工作目录是 System32，
# 不指定配置路径就会去读默认位置。
$binPath = '"' + $ExePath + '" run --config "' + $ConfigPath + '"'
sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "LanBridge 局域网桥接" | Out-Null
sc.exe description $ServiceName "把本机与对端设备的局域网打通，IPv6 优先打洞。" | Out-Null

# 崩溃后自动重启：5 秒后第一次，之后每次 10 秒。
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/10000 | Out-Null

Write-Ok "服务 $ServiceName 已注册（自动启动）"

Start-Service -Name $ServiceName
Start-Sleep -Seconds 2

$svc = Get-Service -Name $ServiceName
if ($svc.Status -ne 'Running') {
    Write-Host '  服务未能启动，最近日志：' -ForegroundColor Yellow
    Get-EventLog -LogName Application -Source $ServiceName -Newest 5 -ErrorAction SilentlyContinue |
        Format-List TimeGenerated, EntryType, Message
    Fail "服务状态为 $($svc.Status)。常见原因：wintun.dll 位数不匹配，或端口被占用。"
}
Write-Ok "服务运行中"

# ── 6. 收尾 ──────────────────────────────────────────────────────────────
$cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
Write-Host ''
Write-Host '────────────────────────────────────────────────────────' -ForegroundColor DarkGray
Write-Host " 角色     : $($cfg.role)"
Write-Host " 虚拟地址 : $($cfg.vif_addr)"
Write-Host " 隧道 MTU : $($cfg.mtu)"
Write-Host " 监听端口 : $($cfg.listen_port)"
if ($cfg.route_cidrs) { Write-Host " 桥接网段 : $($cfg.route_cidrs -join ', ')" }
Write-Host " 管理界面 : http://$($cfg.web_addr)"
Write-Host '────────────────────────────────────────────────────────' -ForegroundColor DarkGray
Write-Host ''

if ($Role -eq 'hub') {
    Write-Host '接下来：把上面 init 打印的邀请串拿到另一台设备上执行，' -ForegroundColor Cyan
    Write-Host '或者在 B 机的浏览器里打开它的管理界面，把它设为接入端。' -ForegroundColor Cyan
} elseif ($Role -eq 'spoke') {
    Write-Host '接下来：在浏览器里直接访问主控端局域网的 IP（如 192.168.41.5）。' -ForegroundColor Cyan
} else {
    Write-Host '接下来：在浏览器里打开上面的管理界面，选择这台设备是主控端还是接入端。' -ForegroundColor Cyan
    Write-Host '选主控端会显示一段邀请串；选接入端需要填入对方给出的邀请串。' -ForegroundColor Cyan
}
Write-Host "查看实时状态：http://$($cfg.web_addr)" -ForegroundColor DarkGray
