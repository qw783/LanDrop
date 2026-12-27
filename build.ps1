# 闪传 LanDrop 构建脚本：用系统自带的 .NET Framework 4.8 C# 编译器生成单文件 dist\LanDrop.exe
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "找不到 C# 编译器：$csc（需要 .NET Framework 4.8）" }

$dist = Join-Path $root 'dist'
if (-not (Test-Path $dist)) { New-Item -ItemType Directory -Path $dist | Out-Null }
$out = Join-Path $dist 'LanDrop.exe'

$sources = Get-ChildItem (Join-Path $root 'src\*.cs') | ForEach-Object { $_.FullName }

$cscArgs = @(
    '/nologo', '/target:winexe', '/platform:anycpu', '/optimize+', '/debug-', '/codepage:65001',
    ('/win32icon:' + (Join-Path $root 'app.ico')),
    ('/win32manifest:' + (Join-Path $root 'app.manifest')),
    ('/out:' + $out),
    '/reference:System.dll', '/reference:System.Core.dll', '/reference:System.Drawing.dll',
    '/reference:System.Windows.Forms.dll', '/reference:System.Web.Extensions.dll', '/reference:System.Xml.dll',
    '/reference:System.IO.Compression.dll'
) + $sources

& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { throw "编译失败，退出码 $LASTEXITCODE" }

$item = Get-Item $out
Write-Host ("已生成 {0}（{1:N0} 字节，版本 {2}）" -f $item.FullName, $item.Length, $item.VersionInfo.FileVersion)
