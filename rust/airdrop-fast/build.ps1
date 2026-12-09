param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$prior = $env:CFLAGS
try {
    $env:CFLAGS = "$prior /std:c11".Trim()
    cargo build --manifest-path "$root/Cargo.toml" --locked --target x86_64-pc-windows-msvc --release
    if ($LASTEXITCODE) { throw "native build failed" }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$root/target" }
    Copy-Item "$target/x86_64-pc-windows-msvc/release/nekodrop_fast.dll" "$Stage/nekodrop_fast.pyd"
    & python -I "$root/stage.py" $Stage
    if ($LASTEXITCODE) { throw "engine integration failed" }
} finally { $env:CFLAGS = $prior }
