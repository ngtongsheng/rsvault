# Temporary, like the workflow that runs it: makes a shared vault on a hosted Windows machine, to be opened on a Mac.
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# In a UTF-8 console PowerShell would put a byte order mark before the password.
[Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"windows $($version.CurrentBuild).$($version.UBR) $($version.EditionID)"
function Install([string]$Action) {
    $run = Start-Process msiexec.exe -ArgumentList $Action, "`"$Msi`"", '/qn' -Wait -PassThru
    if ($run.ExitCode -ne 0) { throw "msiexec $Action exits with $($run.ExitCode)" }
}
$exe = "$env:ProgramFiles\vvault\vvault.exe"
function Vault { 'dummy-pass' | & $exe @args --json; if ($LASTEXITCODE -ne 0) { throw "vvault $($args[0]) failed" } }
Install '/i'
try {
    $mount = "$env:USERPROFILE\vvault\winmade"
    Vault create winmade --size 32M --quick --password-stdin
    $from = New-Object IO.Compression.GZipStream([IO.File]::OpenRead("$PSScriptRoot\..\..\tests\fixtures\shared-blank.rsv.gz"), [IO.Compression.CompressionMode]::Decompress)
    $to = [IO.File]::Open("$mount.rsv", 'Open', 'Write')
    $from.CopyTo($to); $to.Close(); $from.Close()
    foreach ($time in 1..3) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Vault on winmade --password-stdin
        "on $($time): $($clock.ElapsedMilliseconds) ms"
        if ($time -eq 1) {
            [void][IO.Directory]::CreateDirectory("$mount\letters")
            [IO.File]::WriteAllText("$mount\hello.txt", 'written on Windows')
            [IO.File]::WriteAllText("$mount\letters\gr$([char]0xfc)n.txt", 'an umlaut in the name')
            $bytes = New-Object byte[] 300001; (New-Object Random 8).NextBytes($bytes)
            [IO.File]::WriteAllBytes("$mount\letters\random.bin", $bytes)
        }
        Vault off winmade
    }
    Vault on winmade --password-stdin
    New-Item -ItemType Directory -Force $Out | Out-Null
    $lines = foreach ($file in 'hello.txt', "letters/gr$([char]0xfc)n.txt", 'letters/random.bin') { "$((Get-FileHash -LiteralPath "$mount\$file" -Algorithm SHA256).Hash.ToLower())  $file" }
    [IO.File]::WriteAllText("$Out\windows-made.sha256", ($lines -join "`n") + "`n")
    Vault off winmade
    Copy-Item "$mount.rsv" "$Out\windows-made.rsv"
    Vault delete winmade --yes --password-stdin
} finally {
    Get-Content "$env:ProgramFiles\vvault\service\service.log" -ErrorAction SilentlyContinue
    Install '/x'
}
