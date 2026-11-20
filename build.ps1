param(
    [string] $GoExecutable = 'go',
    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'dist')
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
$hubBuildEnv = @($env:GOOS, $env:GOARCH, $env:CGO_ENABLED)
try {
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    [void][IO.Directory]::CreateDirectory($output)
    & $GoExecutable -C .\src\hub build -mod=readonly -trimpath -ldflags '-s -w' -o (Join-Path $output 'bsl-sync-hub') .
    if ($LASTEXITCODE -ne 0) { throw 'BSL Hub build failed.' }
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $hubBuildEnv
    Pop-Location
}
