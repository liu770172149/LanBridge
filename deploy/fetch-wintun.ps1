<#
.SYNOPSIS
    下载 Wintun 驱动运行库到 deps/wintun/。

.DESCRIPTION
    LanBridge 的 Windows 版需要 wintun.dll——那是 WireGuard 官方的用户态 TUN 驱动。
    仓库里不放二进制，因为这个文件由上游维护、有独立许可证，跟着版本走才不会和
    驱动签名对不上。需要时跑一次这个脚本即可。

.EXAMPLE
    .\deploy\fetch-wintun.ps1
#>

[CmdletBinding()]
param(
    [string]$Version = '0.14.1'
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$deps = Join-Path $root 'deps\wintun'
$zip  = Join-Path $env:TEMP "wintun-$Version.zip"
$url  = "https://www.wintun.net/builds/wintun-$Version.zip"

Write-Host "下载 Wintun $Version ..." -ForegroundColor Cyan
Write-Host "  $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing

$tmp = Join-Path $env:TEMP "wintun-$Version-extract"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -Path $zip -DestinationPath $tmp -Force

# 上游包结构是 wintun/bin/{amd64,arm64,x86}/wintun.dll
foreach ($arch in @('amd64', 'arm64')) {
    $src = Join-Path $tmp "wintun\bin\$arch\wintun.dll"
    if (-not (Test-Path $src)) {
        Write-Warning "跳过 $arch：上游包里没有 $src"
        continue
    }
    $dstDir = Join-Path $deps $arch
    New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    Copy-Item $src (Join-Path $dstDir 'wintun.dll') -Force
    $len = (Get-Item (Join-Path $dstDir 'wintun.dll')).Length
    Write-Host "  已放置 deps\wintun\$arch\wintun.dll  ($len 字节)" -ForegroundColor Green
}

$hdr = Join-Path $tmp 'wintun\include\wintun.h'
if (Test-Path $hdr) {
    Copy-Item $hdr (Join-Path $deps 'wintun.h') -Force
    Write-Host "  已放置 deps\wintun\wintun.h" -ForegroundColor Green
}

Remove-Item $zip -Force -ErrorAction SilentlyContinue
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host '完成。现在可以 go build 或运行 install.ps1 了。' -ForegroundColor Cyan
