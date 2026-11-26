$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python '.\scripts\dev.py' @args
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.12 '.\scripts\dev.py' @args
    } else {
        throw 'Install Python 3.12 from python.org, enable Add to PATH, then retry.'
    }
    if ($LASTEXITCODE -ne 0) { throw "AegisCloud exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
}
