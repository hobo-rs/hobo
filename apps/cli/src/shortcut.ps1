$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $env:HOBO_SHORTCUT) { throw 'Shortcut already exists' }
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($env:HOBO_SHORTCUT)
$link.TargetPath = $env:HOBO_BINARY
$link.Arguments = $env:HOBO_ARGUMENTS
$link.Description = 'Hobo user proxy supervisor'
$link.Save()
