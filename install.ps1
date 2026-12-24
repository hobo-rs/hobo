param(
    [string]$Version,
    [string]$Dir,
    [string]$FromVersion,
    [switch]$DryRun,
    [switch]$RecoverOnly,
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
    function Invoke-Bounded([string]$File,[string]$Arguments,[int]$Seconds) {
        $info = [Diagnostics.ProcessStartInfo]::new($File,$Arguments)
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $p = [Diagnostics.Process]::Start($info)
        try {
            $output = $p.StandardOutput.ReadToEndAsync()
            $errors = $p.StandardError.ReadToEndAsync()
            if (!$p.WaitForExit($Seconds * 1000)) {
                $p.Kill()
                $null = $p.WaitForExit(3000)
                throw "Verification timed out: $File"
            }
            if (!$output.Wait(3000) -or !$errors.Wait(3000)) { throw 'Verification output timed out' }
            if ($p.ExitCode -ne 0) {
                if ($Arguments.StartsWith('__verify-archive ') -and $errors.Result.Trim()) { throw $errors.Result.Trim() }
                if ($Arguments.StartsWith('attestation ')) { throw 'GitHub CLI could not verify the public release proof. Check the network and gh version.' }
                throw 'Hobo version check failed'
            }
            return $output.Result.TrimEnd([char[]]"`r`n")
        } finally { $p.Dispose() }
    }
    function Test-Version([string]$File) {
        if ((Invoke-Bounded $File '--version' 15) -cne "hobo $($tag.Substring(1))") { throw 'Unexpected hobo version' }
    }
    function Assert-Regular([string]$File) {
        if (![IO.File]::Exists($File) -or ([IO.File]::GetAttributes($File) -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unsafe installation file: $File"
        }
    }
    function Clear-Transaction {
        # Unpublish the journal before deleting its contents.
        $retired = Join-Path $Dir ('.hobo-retired-' + [guid]::NewGuid().ToString('N'))
        [IO.Directory]::Move($txn,$retired)
        foreach ($name in 'previous','receipt','next','replaced','restore') { [IO.File]::Delete((Join-Path $retired $name)) }
        [IO.Directory]::Delete($retired)
    }
    function Restore-Transaction {
        if (([IO.File]::GetAttributes($txn) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe recovery directory' }
        $backup = Join-Path $txn 'previous'
        $before = Join-Path $txn 'receipt'
        $after = Join-Path $txn 'next'
        foreach ($file in $binary,$receipt,$before,$after) { Assert-Regular $file }
        $prior = [IO.File]::ReadAllText($before).Trim()
        $nextRecord = [IO.File]::ReadAllText($after).Trim()
        foreach ($record in $prior,$nextRecord) {
            if ($record -cnotmatch '^(\S+) [a-f0-9]{64}\z') { throw 'Invalid recovery record' }
            Test-Tag $Matches[1]
        }
        $installed = [IO.File]::ReadAllText($receipt).Trim()
        $actual = Read-Hash $binary
        $priorHash = $prior.Split(' ')[1]
        if ($installed -cnotin $prior,$nextRecord) { throw "Unexpected receipt; inspect $txn" }
        if ($actual -cne $priorHash) {
            Assert-Regular $backup
            if ($actual -cne $nextRecord.Split(' ')[1] -or (Read-Hash $backup) -cne $priorHash) { throw "Unexpected file; inspect $txn" }
            # The interrupted version may itself be running during recovery.
            $failed = New-RetiredImage $actual
            [IO.File]::Replace($backup,$binary,$failed)
            Remove-RetiredImage $failed
        }
        if ($installed -cne $prior) {
            $copy = Join-Path $txn 'restore'
            if (![IO.File]::Exists($copy)) { [IO.File]::Copy($before,$copy) }
            Assert-Regular $copy
            if ([IO.File]::ReadAllText($copy).Trim() -cne $prior) { throw 'Invalid recovery copy' }
            [IO.File]::Replace($copy,$receipt,(Join-Path $txn 'replaced'))
        }
        Clear-Transaction
    }
    function New-RetiredImage([string]$Hash) {
        $path = Join-Path $Dir ('.hobo-' + [guid]::NewGuid().ToString('N') + '.previous')
        [IO.File]::WriteAllText("$path.sha256",$Hash)
        return $path
    }
    function Remove-RetiredImage([string]$File) {
        # Mapped images can outlive the updater. Only retry files with a matching receipt.
        try {
            $marker = "$File.sha256"
            Assert-Regular $marker
            if ([IO.File]::Exists($File)) {
                Assert-Regular $File
                if ((Get-Item -LiteralPath $marker -Force).Length -ne 64 -or
                    (Read-Hash $File) -cne [IO.File]::ReadAllText($marker)) { return }
                [IO.File]::Delete($File)
            }
            [IO.File]::Delete($marker)
        } catch { return }
    }
    function Get-Asset([string]$Name, [string]$url = "$base/$tag/$Name") {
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
            } catch {
                $errorResponse = $_.Exception.GetBaseException().Response
                if ($Name -eq 'attestations.json' -and $errorResponse) {
                    $status = [int]$errorResponse.StatusCode
                    if ($status -eq 429 -or ($status -eq 403 -and $errorResponse.Headers['X-RateLimit-Remaining'] -eq '0')) {
                        throw 'GitHub attestation rate limit reached. Retry later.'
                    }
                    if ($status -eq 404) { throw 'No public build attestation found for this archive.' }
                }
                if ($i -lt 2) { Start-Sleep -Seconds 1 }
            }
        }
        throw "Unable to download $Name. Check the network or proxy."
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
    if ($Verify -and !$FromVersion) {
        $gh = (Get-Command gh.exe -CommandType Application -ErrorAction SilentlyContinue).Source
        if (!$gh) { throw 'Standalone verification requires GitHub CLI. For updates use hobo update --verify.' }
    }
    $txn = Join-Path $Dir '.hobo-transaction'
    $lock = $null
    try {
        if (!$DryRun) {
            $null = [IO.Directory]::CreateDirectory($Dir)
            $lockPath = Join-Path $Dir '.hobo-update.lock'
            if (Test-Path -LiteralPath $lockPath) { Assert-Regular $lockPath }
            try { $lock = [IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None') }
            catch { throw 'Cannot lock installation; another update may be in progress' }
            if (Test-Path -LiteralPath $txn) {
                Restore-Transaction
                Write-Info 'Recovered interrupted update'
            }
            foreach ($marker in [IO.Directory]::EnumerateFiles($Dir,'.hobo-*.previous.sha256')) {
                if ([IO.Path]::GetFileName($marker) -cmatch '^\.hobo-[0-9a-f]{32}\.previous\.sha256\z') {
                    Remove-RetiredImage ($marker.Substring(0,$marker.Length-7))
                }
            }
            if ($RecoverOnly) { return }
        }
        Invoke-Installation
    } finally { if ($lock) { $lock.Dispose() } }
}

function Invoke-Installation {
    $old = $null
    if ((Test-Path -LiteralPath $binary) -or (Test-Path -LiteralPath $receipt)) {
        foreach ($file in $binary,$receipt) {
            if (!(Test-Path -LiteralPath $file -PathType Leaf) -or ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unmanaged installation' }
        }
        $old,$digest = ([IO.File]::ReadAllText($receipt).Trim() -split ' ',2)
        if ((Read-Hash $binary) -cne $digest) { throw 'Existing file modified' }
        if ((Compare-Tag $old $tag) -gt 0 -and !$AllowDowngrade) { throw 'Downgrade requires -AllowDowngrade' }
    }
    if ($FromVersion -and $old -cne $FromVersion) { throw 'Installed version changed' }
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
    $previous = $null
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
            if ($FromVersion) {
                # Only the installed, receipt-checked Hobo may verify the candidate.
                $proof = Invoke-Bounded $binary "__verify-archive $tag $archive $($items[$archive])" 120
                if ($proof -cne 'verified') { throw 'Hobo did not confirm release provenance' }
            } else {
                # Bootstrap has no trusted Hobo yet. Give gh the public bundles directly.
                Get-Asset 'attestations.json' "https://api.github.com/repos/$repo/attestations/sha256:$($items[$archive])"
                $jsonPath = Join-Path $work 'attestations.json'
                if ((Get-Item -LiteralPath $jsonPath).Length -gt 2MB) { throw 'GitHub attestation response is too large.' }
                $response = [IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json
                $proofs = @($response.attestations | Where-Object { $_.bundle } | ForEach-Object {
                    ConvertTo-Json -InputObject $_.bundle -Compress -Depth 50
                })
                if (!$proofs.Count) { throw 'No public build attestation found for this archive.' }
                $bundle = Join-Path $work 'proofs.jsonl'
                [IO.File]::WriteAllLines($bundle,[string[]]$proofs)
                $argsLine = 'attestation verify "' + $zip + '" --bundle "' + $bundle + '" --repo ' + $repo
                $null = Invoke-Bounded $gh "$argsLine --signer-workflow $repo/.github/workflows/release.yaml --source-ref refs/tags/$tag" 120
            }
            if ((Read-Hash $zip) -cne $items[$archive]) { throw 'Archive changed during verification' }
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
                foreach ($file in $binary,$receipt) {
                    if ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) { throw 'Concurrent change' }
                }
                if ([IO.File]::ReadAllText($receipt).Trim() -cne "$old $digest") { throw 'Concurrent change' }
                if ((Read-Hash $binary) -cne $digest) { throw 'Concurrent change' }
                # Prepare independent rollback data before publishing the journal.
                $stage = Join-Path $work 'transaction'
                $null = [IO.Directory]::CreateDirectory($stage)
                $rollback = Join-Path $stage 'previous'
                [IO.File]::Copy($binary,$rollback)
                if ((Read-Hash $rollback) -cne $digest) { throw 'Concurrent change' }
                [IO.File]::Copy($receipt,(Join-Path $stage 'receipt'))
                [IO.File]::Copy($next,(Join-Path $stage 'next'))
                $previous = New-RetiredImage $digest
                [IO.Directory]::Move($stage,$txn)
                $changed = $true
                [IO.File]::Replace($candidate,$binary,$previous)
                [IO.File]::Replace($next,$receipt,(Join-Path $work 'saved'))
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
                Restore-Transaction
            } else {
                [IO.File]::Delete($binary)
                if (![IO.File]::Exists($next)) { [IO.File]::Delete($receipt) }
            }
        }
        $keep = $false
        throw
    } finally {
        if (!$keep -and $previous) {
            if ($changed -and [IO.Directory]::Exists($txn)) { Clear-Transaction }
            Remove-RetiredImage $previous
            if ([IO.File]::Exists($previous)) {
                $cleanup = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
                $cleanup.UseShellExecute = $false
                $cleanup.CreateNoWindow = $true
                $cleanup.EnvironmentVariables['HOBO_PREVIOUS'] = $previous
                $cleanup.Arguments = '-NoProfile -NonInteractive -Command "Start-Sleep -Milliseconds 700; try { $f=$env:HOBO_PREVIOUS; $m=$f+''.sha256''; if ((Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash -ieq [IO.File]::ReadAllText($m)) { [IO.File]::Delete($f); [IO.File]::Delete($m) } } catch {}"'
                try { [Diagnostics.Process]::Start($cleanup).Dispose() } catch { Write-Info "Old image retained at $previous" }
            }
        }
        if (!$keep -and [IO.Path]::GetDirectoryName($work) -eq $Dir.TrimEnd('\','/') -and [IO.Path]::GetFileName($work) -match '^\.hobo-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $work -Recurse -Force
        }
    }
}
Install-Hobo
