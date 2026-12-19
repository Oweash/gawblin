param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Package,
    [Parameter(Mandatory = $true, Position = 1)][string]$Destination
)

$ErrorActionPreference = 'Stop'
try {
    $source = (Resolve-Path -LiteralPath $Package -ErrorAction Stop).ProviderPath
} catch {
    [Console]::Error.WriteLine('Gawblin package path does not exist.')
    exit 1
}

$destinationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
& python -m venv $destinationPath
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine('Could not create the Gawblin virtual environment.')
    exit $LASTEXITCODE
}

$interpreter = Join-Path $destinationPath 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $interpreter -PathType Leaf)) {
    [Console]::Error.WriteLine('The Gawblin virtual environment has no Python launcher.')
    exit 1
}

& $interpreter -m pip install -- $source
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine('Gawblin installation failed.')
    exit $LASTEXITCODE
}

& $interpreter -m gawblin welcome
exit $LASTEXITCODE
