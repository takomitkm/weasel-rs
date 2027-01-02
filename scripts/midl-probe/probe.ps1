#Requires -Version 7.0
[CmdletBinding()]
param()

# MIDL /env 行为探针：在真 SDK 上逐个 token 实跑，记录
#   退出码 / banner 的 target_arch / 外层 _M_* 守卫 / 平台自检宏 __RPC_*__ / 产物大小。
# 目的：为 build.rs 的架构映射取得第一手证据，并为 MS Learn /env 文档缺漏的修正
# 提供可引用的实测数据（版本、命令、输出）。
# 用法（CI）：pwsh -NoProfile -File scripts/midl-probe/probe.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$idl = Join-Path $here 'probe.idl'
if (-not (Test-Path -LiteralPath $idl)) { throw "probe.idl not found: $idl" }

# 1) 定位 SDK 里版本号最高的 midl.exe
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$midl = Get-ChildItem -LiteralPath $kits -Directory |
    ForEach-Object { Join-Path $_.FullName 'x64\midl.exe' } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Sort-Object |
    Select-Object -Last 1
if (-not $midl) { throw "no midl.exe under $kits" }
Write-Output "MIDL_PATH=$midl"
Write-Output ("MIDL_SDK={0}" -f (Split-Path -Parent (Split-Path -Parent $midl) | Split-Path -Leaf))

# 2) MIDL 需要 cl.exe 作预处理器（否则 MIDL1005）：用 vswhere 找 VS 并把 cl 目录加进 PATH
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -property installationPath | Select-Object -First 1
$tools = Join-Path $vs 'VC\Tools\MSVC'
$clDir = Get-ChildItem -LiteralPath $tools -Directory |
    ForEach-Object { Join-Path $_.FullName 'bin\Hostx64\x64' } |
    Where-Object { Test-Path -LiteralPath (Join-Path $_ 'cl.exe') } |
    Sort-Object |
    Select-Object -Last 1
if (-not $clDir) { throw 'no cl.exe found via vswhere' }
$env:PATH = "$clDir;$env:PATH"
Write-Output "CL_DIR=$clDir"

# 3) midl 自己帮助里关于 /env 的原文（这是"工具自己声明的取值"，与 Learn 页对照）
Write-Output '===== midl /? 帮助中的 /env 段 ====='
$ErrorActionPreference = 'Continue'   # midl 把正常输出写 stderr；Stop 会把它们变成终止错误
$help = & $midl '/?' 2>&1 | Out-String
$lines = $help -split "`r?`n"
# 全文落产物：修文档时要拿"工具自述"逐页对照整个 MIDL 参考集，不只 /env。
foreach ($line in $lines) { Write-Output ("HELPALL|" + $line) }
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '/env') {
        $lines[$i..([Math]::Min($i + 1, $lines.Count - 1))] | ForEach-Object { Write-Output "HELP|$_" }
    }
}
$versionLine = ($lines | Where-Object { $_ -match 'MIDL Version' } | Select-Object -First 1)
Write-Output "MIDL_BANNER=$versionLine"

# 4) 逐 token 实跑
$tokens = @('win32', 'amd64', 'x64', 'arm64', 'arm32', 'ia64', 'win64')
Write-Output '===== 逐 /env token 实跑 ====='
foreach ($token in $tokens) {
    $outDir = Join-Path $env:RUNNER_TEMP "midl-probe-$token"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    # 注意：`& $midl 'a','b'` 形式的行内逗号数组在本机/runner 的 PowerShell 上会把
    # 整串当字面量传给原生程序（参数里连引号和逗号都带上，变量不展开）。必须用
    # 显式数组 + splat（或裸词），二者已在本机用 argsecho 实测确认。
    $midlArgs = @('/nologo', '/target', 'NT62', '/notlb', '/env', $token, '/out', $outDir, $idl)
    $output = & $midl @midlArgs 2>&1   # 同上：Stop 下 stderr 会变成终止错误
    $code = $LASTEXITCODE
    $stub = Join-Path $outDir 'probe_c.c'
    if ($code -eq 0 -and (Test-Path -LiteralPath $stub)) {
        $text = Get-Content -LiteralPath $stub -Raw -Encoding utf8
        # win32/arm32 存根可能没有外层 #if defined(_M_*) 守卫，Where-Object 返回空数组；
        # 统一 [string] 转换再 Trim，避免 [System.Object[]] 无 Trim 方法。
        $banner = [string]($text -split "`r?`n" | Where-Object { $_ -match 'target_arch=' } | Select-Object -First 1)
        $guard = [string]($text -split "`r?`n" | Where-Object { $_ -match '^\s*#if\s+defined\(_M_' } | Select-Object -First 1)
        $rpc = [string]($text -split "`r?`n" | Where-Object { $_ -match '^\s*#if\s+!defined\(__RPC_' } | Select-Object -First 1)
        $size = (Get-Item -LiteralPath $stub).Length
        Write-Output ("ROW|token={0}|exit={1}|size={2}|banner={3}|guard={4}|rpcmacro={5}" -f `
            $token, $code, $size, (($banner -replace '\s+', ' ').Trim()), (($guard -replace '\s+', ' ').Trim()), (($rpc -replace '\s+', ' ').Trim()))
    }
    else {
        Write-Output ("ROW|token={0}|exit={1}|FAILED|lines={2}" -f $token, $code, (@($output).Count))
        @($output) | Select-Object -First 12 | ForEach-Object { Write-Output ("OUT[{0}]|{1}" -f $token, ("$_" -replace '\s+', ' ').Trim()) }
    }
}

# 5) 顺带核对 /target 与 /protocol 的取值帮助原文（文档对照用）
Write-Output '===== midl /? 里的 /target 与 /protocol 说明 ====='
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^\s*/(target|protocol)\b') {
        $lines[$i..([Math]::Min($i + 2, $lines.Count - 1))] | ForEach-Object { Write-Output "HELP|$_" }
    }
}
