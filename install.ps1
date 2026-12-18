param(
    [string]$Version,
    [string]$Dir,
    [switch]$DryRun,
    [switch]$NoPath,
    [switch]$AllowDowngrade,
    [switch]$Verify
)

function Install-Hobo {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $tag = '@HOBO_TAG@'
    $repo = 'hobo-rs/hobo'
    $base = "https://github.com/$repo/releases/download"
    function Write-Info([string]$Text) { [Console]::Error.WriteLine($Text) }
    function Test-Tag([string]$Text) {
        if ($Text -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([A-Za-z0-9-]+)(\.[A-Za-z0-9-]+)*)?\z') { throw 'Invalid release version' }
        foreach ($part in (($Text -replace '^v[0-9.]+-?', '') -split '\.')) {
            if ($part -match '^0[0-9]+$') { throw 'Invalid prerelease' }
        }
    }
    function Compare-Tag([string]$A,[string]$B) {
        Test-Tag $A
        Test-Tag $B
        $left = ($A.Substring(1) -split '-',2) -join '.'
        $right = ($B.Substring(1) -split '-',2) -join '.'
        $x = $left.Split('.')
        $y = $right.Split('.')
        for ($i = 0; $i -lt [Math]::Min($x.Length,$y.Length); $i++) {
            $aNum = $x[$i] -match '^[0-9]+$'
            $bNum = $y[$i] -match '^[0-9]+$'
            if ($aNum -ne $bNum) { if ($aNum) { return -1 }; return 1 }
            if ($aNum -and $x[$i].Length -ne $y[$i].Length) { return $x[$i].Length - $y[$i].Length }
            $c = [string]::CompareOrdinal($x[$i],$y[$i])
            if ($c -ne 0) { return $c }
        }
        if ($x.Length -eq $y.Length) { return 0 }
        if ($x.Length -eq 3) { return 1 }
        if ($y.Length -eq 3) { return -1 }
        return $x.Length - $y.Length
    }
    function Read-Hash([string]$File) { (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant() }
    function Test-Version([string]$File) {
        $actual = & $File --version
        if ($LASTEXITCODE -ne 0 -or ($actual -join ' ') -cne "hobo $($tag.Substring(1))") { throw 'Unexpected hobo version' }
    }
    function Get-Asset([string]$Name) {
        $url = "$base/$tag/$Name"
        $file = Join-Path $work $Name
        for ($i = 0; $i -lt 3; $i++) {
            try {
                $uri = [uri]$url
                for ($hop = 0; $hop -lt 6; $hop++) {
                    if ($uri.Scheme -ne 'https') { throw 'HTTPS required' }
                    $request = [Net.HttpWebRequest]::Create($uri)
                    $request.AllowAutoRedirect = $false
                    $request.Timeout = 30000
                    $request.ReadWriteTimeout = 60000
                    $request.UserAgent = 'Hobo-Installer'
                    $response = $request.GetResponse()
                    try {
                        if ([int]$response.StatusCode -eq 200) {
                            $dest = [IO.File]::Create($file)
                            try { $response.GetResponseStream().CopyTo($dest) } finally { $dest.Dispose() }
                            return
                        }
                        if ([int]$response.StatusCode -notin 301,302,303,307,308) { throw 'Download failed' }
                        $uri = [uri]::new($uri,$response.Headers['Location'])
                    } finally { $response.Dispose() }
                }
            } catch { if ($i -lt 2) { Start-Sleep -Seconds 1 } }
        }
        throw "Unable to download $Name"
    }
    if ($env:OS -ne 'Windows_NT') { throw 'Use install.sh on Unix' }
    Test-Tag $tag
    if ($Version) {
        Test-Tag $Version
        if ($Version -cne $tag) { throw "Use $base/$Version/install.ps1" }
    }
    $native = $env:PROCESSOR_ARCHITEW6432
    if (!$native) { $native = $env:PROCESSOR_ARCHITECTURE }
    try {
        $platform = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($platform -eq 'Arm64') { $native = 'ARM64' }
    } catch {}
    $cpu = switch ($native) { 'AMD64' {'x64'} 'ARM64' {'arm64'} default {throw 'Unsupported CPU'} }
    $archive = "hobo-windows-$cpu.zip"
    if (!$Dir) { $Dir = Join-Path $env:LOCALAPPDATA 'Hobo\bin' }
    if ($Dir -notmatch '^[A-Za-z]:[\\/]' -or $Dir.Contains(';')) { throw 'Use an absolute local directory' }
    $Dir = [IO.Path]::GetFullPath($Dir)
    $binary = Join-Path $Dir 'hobo.exe'
    $receipt = Join-Path $Dir '.hobo-install'
    Write-Info "Hobo $tag  $archive  ->  $binary"
    $onPath = Get-Command hobo.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($onPath -and $onPath.Source -ne $binary) { Write-Info "Another hobo is on PATH at $($onPath.Source)" }
    if ($Verify) { $gh = (Get-Command gh.exe -CommandType Application -ErrorAction Stop).Source }
    $old = $null
    if ((Test-Path -LiteralPath $binary) -or (Test-Path -LiteralPath $receipt)) {
        foreach ($file in $binary,$receipt) {
            if (!(Test-Path -LiteralPath $file -PathType Leaf) -or ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unmanaged installation' }
        }
        $old,$digest = ([IO.File]::ReadAllText($receipt).Trim() -split ' ',2)
        if ((Read-Hash $binary) -cne $digest) { throw 'Existing file modified' }
        if ((Compare-Tag $old $tag) -gt 0 -and !$AllowDowngrade) { throw 'Downgrade requires -AllowDowngrade' }
    }
    $oldPath = [Environment]::GetEnvironmentVariable('Path','User')
    $addPath = !$NoPath -and ($oldPath -split ';') -notcontains $Dir
    if ($addPath) { Write-Info 'Will append the installation directory to user PATH' }
    $oldSessionPath = $env:Path
    $addSessionPath = !$NoPath -and ($oldSessionPath -split ';') -notcontains $Dir
    if ($addSessionPath) { Write-Info 'Will append the installation directory to this PowerShell session PATH' }
    if ($DryRun) { return }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $work = Join-Path $Dir ('.hobo-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $work -Force:$false
    $previous = Join-Path $work 'previous'
    $saved = Join-Path $work 'receipt'
    $changed = $false
    $pathChanged = $false
    $sessionPathChanged = $false
    $keep = $false
    try {
        Get-Asset 'SHA256SUMS'
        Get-Asset $archive
        $items = @{}
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $work 'SHA256SUMS'))) {
            if ($line -cnotmatch '^([a-f0-9]{64})  ([a-zA-Z0-9_.-]+)$' -or $items.ContainsKey($Matches[2])) { throw 'Invalid checksum manifest' }
            $items[$Matches[2]] = $Matches[1]
        }
        $zip = Join-Path $work $archive
        if ($items.Keys -cnotcontains $archive -or $items[$archive] -cne (Read-Hash $zip)) { throw 'SHA-256 mismatch' }
        if ($Verify) {
            & $gh attestation verify $zip --repo $repo
            if ($LASTEXITCODE -ne 0) { throw 'Attestation verification failed' }
        }
        $candidate = Join-Path $work 'hobo.exe'
        $stream = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $seen = @{}
            foreach ($entry in $stream.Entries) {
                $kind = ($entry.ExternalAttributes -shr 16) -band 61440
                if ($entry.FullName -cnotin 'LICENSE','hobo.exe' -or $seen.ContainsKey($entry.FullName) -or $kind -notin 0,32768 -or ($entry.ExternalAttributes -band 1040) -or $entry.Length -gt 268435456) { throw 'Unexpected archive entry' }
                $seen[$entry.FullName] = $true
            }
            if ($seen.Count -ne 2) { throw 'Incomplete archive' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($stream.GetEntry('hobo.exe'),$candidate)
        } finally { $stream.Dispose() }
        Test-Version $candidate
        $new = Read-Hash $candidate
        if ($old -ceq $tag) {
            if ($digest -cne $new) { throw 'Release contents changed' }
            Write-Info 'Already installed'
        } else {
            $next = Join-Path $work 'next'
            [IO.File]::WriteAllText($next,"$tag $new")
            if ($old) {
                if ((Read-Hash $binary) -cne $digest) { throw 'Concurrent change' }
                [IO.File]::Replace($candidate,$binary,$previous)
                $changed = $true
                [IO.File]::Replace($next,$receipt,$saved)
            } else {
                [IO.File]::Move($candidate,$binary)
                $changed = $true
                [IO.File]::Move($next,$receipt)
            }
        }
        Test-Version $binary
        if ($addPath) {
            if ([Environment]::GetEnvironmentVariable('Path','User') -ne $oldPath) { throw 'Concurrent PATH change' }
            $newPath = (@($oldPath,$Dir) | Where-Object { $_ }) -join ';'
            [Environment]::SetEnvironmentVariable('Path',$newPath,'User')
            $pathChanged = $true
            if ([Environment]::GetEnvironmentVariable('Path','User') -ne $newPath) { throw 'PATH update failed' }
        }
        # A running shell may still have an older PATH even after a previous install.
        if ($addSessionPath) {
            $env:Path = (@($oldSessionPath,$Dir) | Where-Object { $_ }) -join ';'
            $sessionPathChanged = $true
        }
        Write-Info "Installed Hobo $tag"
    } catch {
        $keep = $true
        if ($sessionPathChanged) { $env:Path = $oldSessionPath }
        if ($pathChanged) { [Environment]::SetEnvironmentVariable('Path',$oldPath,'User') }
        if ($changed) {
            if ($old) {
                [IO.File]::Replace($previous,$binary,(Join-Path $work 'failed'))
                if ([IO.File]::Exists($saved)) { [IO.File]::Replace($saved,$receipt,(Join-Path $work 'failed-receipt')) }
            } else {
                [IO.File]::Delete($binary)
                if (![IO.File]::Exists($next)) { [IO.File]::Delete($receipt) }
            }
        }
        $keep = $false
        throw
    } finally {
        if (!$keep -and [IO.Path]::GetDirectoryName($work) -eq $Dir.TrimEnd('\','/') -and [IO.Path]::GetFileName($work) -match '^\.hobo-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $work -Recurse -Force
        }
    }
}
Install-Hobo
