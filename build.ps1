param(
    [string] $GoExecutable = 'go',
    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'dist'),
    [ValidateSet('linux', 'windows')]
    [string] $TargetOS = 'linux'
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
$hubBuildEnv = @($env:GOOS, $env:GOARCH, $env:CGO_ENABLED)
try {
    $env:GOOS = $TargetOS.ToLowerInvariant()
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    [void][IO.Directory]::CreateDirectory($output)
    $binary = if ($env:GOOS -eq 'windows') { 'bsl-sync-hub.exe' } else { 'bsl-sync-hub' }
    & $GoExecutable -C .\src\hub build -mod=readonly -trimpath -ldflags '-s -w' -o (Join-Path $output $binary) .
    if ($LASTEXITCODE -ne 0) { throw 'BSL Hub build failed.' }
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $hubBuildEnv
    Pop-Location
}
