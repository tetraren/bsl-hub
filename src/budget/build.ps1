param([string] $OutputDirectory = (Join-Path $PSScriptRoot '../../dist/budget'))
$ErrorActionPreference = 'Stop'
$classes = Join-Path $OutputDirectory 'classes'
[void][IO.Directory]::CreateDirectory($classes)
$javac = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/javac' } else { 'javac' }
$jar = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/jar' } else { 'jar' }
& $javac --release 17 -d $classes (Join-Path $PSScriptRoot 'BudgetAgent.java')
if ($LASTEXITCODE) { throw 'Java compilation failed' }
& $jar --create --file (Join-Path $OutputDirectory 'bsl-budget.jar') --manifest (Join-Path $PSScriptRoot 'MANIFEST.MF') -C $classes .
if ($LASTEXITCODE) { throw 'Could not package the BSL memory sampler' }
