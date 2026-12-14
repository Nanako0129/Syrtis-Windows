#Requires -Version 7.0
# Shared Authenticode signing, path-hygiene, PE-architecture, and fail-closed
# release verification helpers.
# Dot-source this file; do not execute it directly.

Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Reflection.Metadata
Add-Type -AssemblyName System.Security.Cryptography.Pkcs

if (-not (Get-Command Export-EmbeddedPayloadResource -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot "InstallerPayload.ps1")
}

$script:Sha256Oid = "2.16.840.1.101.3.4.2.1"
$script:Sha384Oid = "2.16.840.1.101.3.4.2.2"
$script:Sha512Oid = "2.16.840.1.101.3.4.2.3"
$script:Rfc3161CounterSignOid = "1.3.6.1.4.1.311.3.3.1"
$script:TstInfoContentTypeOid = "1.2.840.113549.1.9.16.1.4"

function Get-FirstPartyBinaryNames {
    return @(
        "Syrtis.App.exe",
        "Syrtis.App.dll",
        "TokenBar.Core.dll",
        "TokenBar.Interop.dll",
        "tb_core_ffi.dll"
    )
}

function Get-MandatoryNupkgBinaryNames {
    return @(
        "Syrtis.App.exe",
        "Syrtis.App.dll",
        "TokenBar.Core.dll",
        "TokenBar.Interop.dll",
        "tb_core_ffi.dll",
        "Squirrel.exe",
        "Syrtis.App_ExecutionStub.exe"
    )
}

function Test-MandatoryOurCertTarget {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $false)][string]$SetupFileName = ""
    )

    if ([string]::IsNullOrWhiteSpace($FilePath)) {
        return $false
    }

    $leaf = [System.IO.Path]::GetFileName($FilePath)
    if ([string]::IsNullOrWhiteSpace($leaf)) {
        return $false
    }

    $fixedTargets = @(
        "Syrtis.App.exe",
        "Syrtis.App.dll",
        "TokenBar.Core.dll",
        "TokenBar.Interop.dll",
        "tb_core_ffi.dll",
        "Squirrel.exe",
        "Syrtis.App_ExecutionStub.exe",
        "Update.exe"
    )
    foreach ($name in $fixedTargets) {
        if ([string]::Equals($leaf, $name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($SetupFileName) -and
        [string]::Equals($leaf, $SetupFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }

    if ($leaf -imatch '^Nyanako\.Syrtis-[A-Za-z0-9._-]+-Setup\.exe$') {
        return $true
    }

    return $false
}

function Assert-ValidCertSha1 {
    param([Parameter(Mandatory = $true)][string]$CertSha1)

    $trimmed = if ($null -eq $CertSha1) { "" } else { $CertSha1.Trim() }
    if ($trimmed -notmatch '^[0-9a-fA-F]{40}$') {
        throw "ExpectedCertSha1 must be a 40-character hexadecimal SHA-1 thumbprint."
    }

    return $trimmed.ToUpperInvariant()
}

function Assert-ValidSha256Hex {
    param(
        [Parameter(Mandatory = $true)][string]$Sha256,
        [Parameter(Mandatory = $false)][string]$Label = "SHA-256"
    )

    $trimmed = if ($null -eq $Sha256) { "" } else { $Sha256.Trim() }
    if ($trimmed -notmatch '^[0-9a-fA-F]{64}$') {
        throw "$Label must be a 64-character hexadecimal SHA-256 digest."
    }

    return $trimmed.ToUpperInvariant()
}

function Assert-ValidGitSha {
    param([Parameter(Mandatory = $true)][string]$GitSha)

    $trimmed = if ($null -eq $GitSha) { "" } else { $GitSha.Trim() }
    if ($trimmed -notmatch '^[0-9a-fA-F]{40}$') {
        throw "ExpectedGitSha must be a 40-character hexadecimal Git commit SHA."
    }

    return $trimmed.ToLowerInvariant()
}

function Get-NormalizedTsaUrls {
    param([Parameter(Mandatory = $true)][string[]]$TsaUrls)

    $normalized = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($TsaUrls)) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        foreach ($part in ($entry -split ',')) {
            $url = $part.Trim()
            if ([string]::IsNullOrWhiteSpace($url)) {
                continue
            }
            if ($url -notmatch '^https?://[A-Za-z0-9._:/-]+$') {
                throw "Invalid RFC 3161 TSA URL: '$url'."
            }
            [void]$normalized.Add($url)
        }
    }

    if ($normalized.Count -lt 1) {
        throw "At least one RFC 3161 TSA URL is required."
    }

    return @($normalized)
}

function Protect-SanitizedErrorMessage {
    param([Parameter(Mandatory = $false)][string]$Message = "")

    if ([string]::IsNullOrEmpty($Message)) {
        return ""
    }

    $sanitized = $Message
    foreach ($envName in @(
        "WIN_SIGN_STOREPASS",
        "WIN_SIGN_CARD",
        "WIN_SIGN_EMAIL",
        "WIN_SIGN_TOTP_SECRET"
    )) {
        $val = [System.Environment]::GetEnvironmentVariable($envName)
        if (-not [string]::IsNullOrEmpty($val)) {
            $sanitized = $sanitized.Replace($val, "[REDACTED]")
            $trimmed = $val.Trim()
            if (-not [string]::IsNullOrEmpty($trimmed) -and $trimmed -cne $val) {
                $sanitized = $sanitized.Replace($trimmed, "[REDACTED]")
            }
        }
    }

    return $sanitized
}

function Invoke-NativeProcessCaptured {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $false)][string]$WorkingDirectory = "",
        [Parameter(Mandatory = $false)][string[]]$ScrubEnvPrefixes = @()
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FileName
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }

    foreach ($arg in @($Arguments)) {
        [void]$psi.ArgumentList.Add($arg)
    }

    if ($ScrubEnvPrefixes.Count -gt 0) {
        $existingKeys = @($psi.Environment.Keys)
        foreach ($key in $existingKeys) {
            foreach ($prefix in $ScrubEnvPrefixes) {
                if ($key.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    [void]$psi.Environment.Remove($key)
                    break
                }
            }
        }
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to start process: $FileName"
    }

    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $proc.ExitCode
    }
    finally {
        $proc.Dispose()
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        StdOut = $stdout
        StdErr = $stderr
    }
}

function Assert-SafeRelativePath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)

    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        throw "Relative path cannot be empty."
    }
    if ($RelativePath.Contains('\')) {
        throw "Relative path must use forward slashes and never backslashes: '$RelativePath'"
    }
    if ($RelativePath.Contains(':')) {
        throw "Relative path must not contain drive letters or colons: '$RelativePath'"
    }
    if ($RelativePath.StartsWith('/') -or $RelativePath.EndsWith('/')) {
        throw "Relative path must not have a leading or trailing slash: '$RelativePath'"
    }
    if ($RelativePath.Contains('//')) {
        throw "Relative path must not contain empty path segments: '$RelativePath'"
    }
    if ($RelativePath -cnotmatch '^[A-Za-z0-9._/-]+$') {
        throw ('Relative path contains disallowed characters outside ^[A-Za-z0-9._/-]+$: ''{0}''' -f $RelativePath)
    }

    $segments = $RelativePath -split '/'
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -ceq '.' -or $seg -ceq '..') {
            throw "Relative path contains forbidden path segment '$seg': '$RelativePath'"
        }
    }
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Path does not exist: $Path"
    }

    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse point / symlink is forbidden: $Path"
    }
}

function Assert-SafeDirectoryTree {
    param([Parameter(Mandatory = $true)][string]$RootPath)

    if ([string]::IsNullOrWhiteSpace($RootPath) -or -not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        throw "Directory does not exist: $RootPath"
    }

    Assert-NoReparsePoint -Path $RootPath
    $rootFull = [System.IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    $rootPrefix = $rootFull + [System.IO.Path]::DirectorySeparatorChar

    $queue = [System.Collections.Generic.Queue[System.IO.DirectoryInfo]]::new()
    $queue.Enqueue([System.IO.DirectoryInfo]::new($rootFull))

    while ($queue.Count -gt 0) {
        $currentDir = $queue.Dequeue()
        foreach ($entry in $currentDir.GetFileSystemInfos()) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse point / symlink is forbidden inside tree '$RootPath': $($entry.FullName)"
            }

            if (-not $entry.FullName.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Directory entry escaped root '$RootPath': $($entry.FullName)"
            }

            $rel = $entry.FullName.Substring($rootPrefix.Length).Replace('\', '/')
            Assert-SafeRelativePath -RelativePath $rel

            if ($entry -is [System.IO.DirectoryInfo]) {
                $queue.Enqueue($entry)
            }
        }
    }
}

function Assert-SafeCommandPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $false)][string]$Label = "Path"
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Label cannot be empty."
    }
    if ($Path -match '[\x00-\x1f\s%!&|^();`$"''<>?*]') {
        throw "$Label contains whitespace or forbidden shell metacharacters: '$Path'"
    }

    $normalized = $Path.TrimEnd('\')
    if ($normalized.Length -eq 2 -and $normalized -match '^[A-Za-z]:$') {
        throw "$Label cannot be a bare drive root: '$Path'"
    }
    if ($normalized -cnotmatch '^[A-Za-z]:\\(?:[A-Za-z0-9._~-]+\\)*[A-Za-z0-9._~-]+$') {
        throw "$Label must be a clean Windows path without spaces or shell metacharacters: '$Path'"
    }

    $afterDrive = $normalized.Substring(3)
    foreach ($seg in ($afterDrive -split '\\')) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -ceq '.' -or $seg -ceq '..') {
            throw "$Label contains forbidden path segment '$seg': '$Path'"
        }
    }
}

function Assert-ContainedSafeFilePath {
    param(
        [Parameter(Mandatory = $true)][string]$AllowedRoot,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )

    if ([string]::IsNullOrWhiteSpace($AllowedRoot) -or -not (Test-Path -LiteralPath $AllowedRoot -PathType Container)) {
        throw "AllowedRoot does not exist or is not a directory: '$AllowedRoot'"
    }
    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        throw "TargetPath cannot be empty."
    }
    if ($TargetPath -match '[\x00-\x1f%!&|^();`$"''<>?*]') {
        throw "TargetPath contains forbidden shell metacharacters: '$TargetPath'"
    }
    if ($TargetPath -match '(?:^|[\\/])\.\.?(?:[\\/]|$)') {
        throw "TargetPath must not contain '.' or '..' traversal segments: '$TargetPath'"
    }

    Assert-NoReparsePoint -Path $AllowedRoot

    $rootFull = [System.IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\', '/')
    $rootPrefix = $rootFull + [System.IO.Path]::DirectorySeparatorChar
    $targetFull = [System.IO.Path]::GetFullPath($TargetPath)

    if (-not $targetFull.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "TargetPath '$TargetPath' escapes AllowedRoot '$AllowedRoot'."
    }

    $rel = $targetFull.Substring($rootPrefix.Length).Replace('\', '/')
    Assert-SafeRelativePath -RelativePath $rel

    # Walk every component under AllowedRoot to block symlinked intermediate directories and files
    # (including dangling symlinks) before confirming the leaf exists.
    $cursor = $rootFull
    foreach ($segment in ($rel -split '/')) {
        $cursor = Join-Path $cursor $segment
        $attrs = $null
        try {
            $attrs = [System.IO.File]::GetAttributes($cursor)
        }
        catch {
            throw "TargetPath component does not exist: '$cursor'"
        }
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point / symlink is forbidden: $cursor"
        }
    }

    if (-not (Test-Path -LiteralPath $targetFull -PathType Leaf)) {
        throw "TargetPath does not exist or is not a regular file: '$targetFull'"
    }

    return $targetFull
}

function Get-PeMachineArchitecture {
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "PE file is missing: $Path"
    }
    Assert-NoReparsePoint -Path $Path

    $fs = $null
    try {
        $fs = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        if ($fs.Length -lt 0x40) {
            throw "Invalid DOS header (file truncated): $Path"
        }

        $dosHeader = [byte[]]::new(0x40)
        $read = 0
        while ($read -lt 0x40) {
            $n = $fs.Read($dosHeader, $read, 0x40 - $read)
            if ($n -le 0) {
                throw "Unexpected EOF reading DOS header: $Path"
            }
            $read += $n
        }

        if ([System.BitConverter]::ToUInt16($dosHeader, 0) -ne 0x5A4D) {
            throw "Invalid DOS header magic (expected MZ): $Path"
        }

        [int64]$peOffset = [int64][System.BitConverter]::ToInt32($dosHeader, 0x3C)
        if ($peOffset -lt 0x40 -or ($peOffset + [int64]6) -gt $fs.Length) {
            throw "Invalid PE header offset ($peOffset): $Path"
        }

        [void]$fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin)
        $pePrefix = [byte[]]::new(6)
        $read = 0
        while ($read -lt 6) {
            $n = $fs.Read($pePrefix, $read, 6 - $read)
            if ($n -le 0) {
                throw "Unexpected EOF reading PE signature: $Path"
            }
            $read += $n
        }

        if ([System.BitConverter]::ToUInt32($pePrefix, 0) -ne 0x00004550) {
            throw "Invalid PE signature (expected PE\\0\\0): $Path"
        }

        return [uint16][System.BitConverter]::ToUInt16($pePrefix, 4)
    }
    finally {
        if ($null -ne $fs) {
            $fs.Dispose()
        }
    }
}

function Assert-PeMachineArchitecture {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet("win-x64", "win-arm64")][string]$Rid
    )

    $expected = if ($Rid -eq "win-x64") { [uint16]0x8664 } else { [uint16]0xAA64 }
    $actual = Get-PeMachineArchitecture -Path $Path
    if ($actual -ne $expected) {
        throw ("PE machine architecture mismatch for '{0}' ({1}): expected 0x{2:X4}, got 0x{3:X4}." -f `
            (Split-Path -Leaf $Path), $Rid, $expected, $actual)
    }
}

function Test-HasEmbeddedPeCertificateTable {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $false
    }

    $fs = $null
    $peReader = $null
    try {
        $fs = [System.IO.File]::Open(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        $peReader = [System.Reflection.PortableExecutable.PEReader]::new(
            $fs,
            [System.Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen
        )
        if ($null -eq $peReader.PEHeaders -or $null -eq $peReader.PEHeaders.PEHeader) {
            return $false
        }
        $certDir = $peReader.PEHeaders.PEHeader.CertificateTableDirectory
        return ($certDir.RelativeVirtualAddress -gt 0 -and $certDir.Size -gt 8)
    }
    catch {
        return $false
    }
    finally {
        if ($null -ne $peReader) {
            $peReader.Dispose()
        }
        if ($null -ne $fs) {
            $fs.Dispose()
        }
    }
}

function Get-TrimmedDerSequenceBytes {
    param([Parameter(Mandatory = $true)][byte[]]$RawBytes)

    if ($RawBytes.Length -lt 2 -or $RawBytes[0] -ne 0x30) {
        return ,$RawBytes
    }

    $b1 = [int]$RawBytes[1]
    if ($b1 -lt 0x80) {
        $totalLen = 2 + $b1
    }
    elseif ($b1 -eq 0x80) {
        return ,$RawBytes
    }
    else {
        $lenOctets = $b1 -band 0x7F
        if ($lenOctets -lt 1 -or $lenOctets -gt 4 -or (2 + $lenOctets) -gt $RawBytes.Length) {
            return ,$RawBytes
        }
        [int64]$contentLen = 0
        for ($i = 0; $i -lt $lenOctets; $i++) {
            $contentLen = ($contentLen -shl 8) -bor [int64]$RawBytes[2 + $i]
        }
        [int64]$totalLen64 = [int64](2 + $lenOctets) + $contentLen
        if ($totalLen64 -le 0 -or $totalLen64 -gt $RawBytes.Length) {
            return ,$RawBytes
        }
        $totalLen = [int]$totalLen64
    }

    if ($totalLen -eq $RawBytes.Length) {
        return ,$RawBytes
    }

    $trimmed = [byte[]]::new($totalLen)
    [System.Buffer]::BlockCopy($RawBytes, 0, $trimmed, 0, $totalLen)
    return ,$trimmed
}

function Get-EmbeddedPkcs7SignatureInfo {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    Assert-NoReparsePoint -Path $FilePath

    $fs = $null
    $peReader = $null
    try {
        $fs = [System.IO.File]::Open(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        $peReader = [System.Reflection.PortableExecutable.PEReader]::new(
            $fs,
            [System.Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen
        )

        if ($null -eq $peReader.PEHeaders -or $null -eq $peReader.PEHeaders.PEHeader) {
            throw "PE file has no optional PE header: $FilePath"
        }

        $certDir = $peReader.PEHeaders.PEHeader.CertificateTableDirectory
        if ($certDir.RelativeVirtualAddress -le 0 -or $certDir.Size -le 8) {
            throw "PE file has no embedded Authenticode certificate table."
        }

        # Per PE/COFF spec, CertificateTableDirectory.RelativeVirtualAddress is a raw file offset.
        [int64]$certOffset = [int64]$certDir.RelativeVirtualAddress
        [int64]$certSize = [int64]$certDir.Size
        if (($certOffset + $certSize) -gt $fs.Length) {
            throw "PE certificate table extends past EOF."
        }

        [void]$fs.Seek($certOffset, [System.IO.SeekOrigin]::Begin)
        $winCertHdr = [byte[]]::new(8)
        $read = 0
        while ($read -lt 8) {
            $n = $fs.Read($winCertHdr, $read, 8 - $read)
            if ($n -le 0) {
                throw "Unexpected EOF reading WIN_CERTIFICATE header."
            }
            $read += $n
        }

        [int64]$dwLength = [int64][System.BitConverter]::ToUInt32($winCertHdr, 0)
        $wRevision = [System.BitConverter]::ToUInt16($winCertHdr, 4)
        $wCertificateType = [System.BitConverter]::ToUInt16($winCertHdr, 6)
        if ($wRevision -ne 0x0200 -or $wCertificateType -ne 0x0002) {
            throw ("Unsupported WIN_CERTIFICATE entry (revision=0x{0:X4}, type=0x{1:X4})." -f $wRevision, $wCertificateType)
        }
        if ($dwLength -le 8 -or $dwLength -gt $certSize) {
            throw "Invalid WIN_CERTIFICATE dwLength ($dwLength vs directory size $certSize)."
        }

        [int]$pkcs7Len = [int]($dwLength - 8)
        $pkcs7Raw = [byte[]]::new($pkcs7Len)
        $read = 0
        while ($read -lt $pkcs7Len) {
            $n = $fs.Read($pkcs7Raw, $read, $pkcs7Len - $read)
            if ($n -le 0) {
                throw "Unexpected EOF reading PKCS#7 Authenticode blob."
            }
            $read += $n
        }

        $pkcs7Der = Get-TrimmedDerSequenceBytes -RawBytes $pkcs7Raw
        $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode($pkcs7Der)
        if ($cms.SignerInfos.Count -lt 1) {
            throw "PKCS#7 SignedData contains no SignerInfos."
        }

        $signerInfo = $cms.SignerInfos[0]
        $fileDigestOid = [string]$signerInfo.DigestAlgorithm.Value
        $signerThumbprint = if ($null -ne $signerInfo.Certificate) { [string]$signerInfo.Certificate.Thumbprint } else { "" }

        $hasRfc3161 = $false
        $tsContentTypeOid = ""
        $tsSignerDigestOid = ""
        $tsImprintDigestOid = ""

        foreach ($attr in $signerInfo.UnsignedAttributes) {
            if ([string]::Equals($attr.Oid.Value, $script:Rfc3161CounterSignOid, [System.StringComparison]::Ordinal)) {
                if ($attr.Values.Count -lt 1) {
                    continue
                }
                $rawTsMem = [System.ReadOnlyMemory[byte]]::new([byte[]]$attr.Values[0].RawData)
                [System.Security.Cryptography.Pkcs.Rfc3161TimestampToken]$tsToken = $null
                [int]$consumed = 0
                if (-not [System.Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode(
                        $rawTsMem, [ref]$tsToken, [ref]$consumed) -or $null -eq $tsToken) {
                    throw "Failed to decode RFC 3161 TimeStampToken from Authenticode unsigned attribute."
                }
                $tsCms = $tsToken.AsSignedCms()
                $tsContentTypeOid = [string]$tsCms.ContentInfo.ContentType.Value
                if ($tsCms.SignerInfos.Count -ge 1) {
                    $tsSignerDigestOid = [string]$tsCms.SignerInfos[0].DigestAlgorithm.Value
                }
                $tsImprintDigestOid = [string]$tsToken.TokenInfo.HashAlgorithmId.Value
                $hasRfc3161 = $true
                break
            }
        }

        return [pscustomobject]@{
            FileDigestOid = $fileDigestOid
            SignerThumbprint = $signerThumbprint
            HasRfc3161Timestamp = $hasRfc3161
            TimestampContentTypeOid = $tsContentTypeOid
            TimestampSignerDigestOid = $tsSignerDigestOid
            TimestampImprintDigestOid = $tsImprintDigestOid
        }
    }
    finally {
        if ($null -ne $peReader) {
            $peReader.Dispose()
        }
        if ($null -ne $fs) {
            $fs.Dispose()
        }
    }
}

function Resolve-SignToolPath {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source) -and
        (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return $cmd.Source
    }

    $archOrder = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq
        [System.Runtime.InteropServices.Architecture]::Arm64) {
        @("arm64", "x64", "x86")
    }
    else {
        @("x64", "x86", "arm64")
    }

    $kitRoots = [System.Collections.Generic.List[string]]::new()
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not [string]::IsNullOrWhiteSpace($base)) {
            $kitsBin = Join-Path $base "Windows Kits\10\bin"
            if (Test-Path -LiteralPath $kitsBin -PathType Container) {
                [void]$kitRoots.Add($kitsBin)
            }
        }
    }

    foreach ($kitsBin in $kitRoots) {
        $versionDirs = @(
            Get-ChildItem -LiteralPath $kitsBin -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
                Sort-Object { [version]$_.Name } -Descending
        )
        foreach ($verDir in $versionDirs) {
            foreach ($arch in $archOrder) {
                $candidate = Join-Path $verDir.FullName (Join-Path $arch "signtool.exe")
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    return $candidate
                }
            }
        }
        foreach ($arch in $archOrder) {
            $candidate = Join-Path $kitsBin (Join-Path $arch "signtool.exe")
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return $candidate
            }
        }
    }

    throw "Unable to locate signtool.exe on PATH or under Windows Kits\10\bin."
}

function Test-EmbeddedAuthenticodeSignature {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $false
    }

    $item = Get-Item -LiteralPath $FilePath -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }

    if (-not (Test-HasEmbeddedPeCertificateTable -FilePath $FilePath)) {
        return $false
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
    if ($null -eq $sig -or $sig.Status -ne "Valid" -or $sig.IsOSBinary -ne $false -or $null -eq $sig.SignerCertificate) {
        return $false
    }

    $signTool = Resolve-SignToolPath
    $res = Invoke-NativeProcessCaptured -FileName $signTool -Arguments @("verify", "/pa", $FilePath)
    return ($res.ExitCode -eq 0)
}

function Test-PreservedVendorDllSignature {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $false)][string]$SetupFileName = ""
    )

    if (Test-MandatoryOurCertTarget -FilePath $FilePath -SetupFileName $SetupFileName) {
        return $false
    }

    return (Test-EmbeddedAuthenticodeSignature -FilePath $FilePath)
}

function Get-OurCertSignatureResult {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1
    )

    $certSha1 = Assert-ValidCertSha1 -CertSha1 $ExpectedCertSha1

    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [pscustomobject]@{ IsValid = $false; Reason = "File is missing: $FilePath" }
    }

    $item = Get-Item -LiteralPath $FilePath -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return [pscustomobject]@{ IsValid = $false; Reason = "Target is a reparse point: $FilePath" }
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
    if ($null -eq $sig) {
        return [pscustomobject]@{ IsValid = $false; Reason = "Get-AuthenticodeSignature returned null." }
    }
    if ($sig.Status -ne "Valid") {
        return [pscustomobject]@{ IsValid = $false; Reason = "Authenticode status is '$($sig.Status)' (expected 'Valid')." }
    }
    if ($sig.IsOSBinary -ne $false) {
        return [pscustomobject]@{ IsValid = $false; Reason = "Signature resolved via OS catalog (IsOSBinary=true) rather than embedded Authenticode." }
    }
    if ($null -eq $sig.SignerCertificate) {
        return [pscustomobject]@{ IsValid = $false; Reason = "SignerCertificate is missing." }
    }
    if (-not [string]::Equals($sig.SignerCertificate.Thumbprint, $certSha1, [System.StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "SignerCertificate thumbprint mismatch: expected '$certSha1', got '$($sig.SignerCertificate.Thumbprint)'."
        }
    }
    if ($null -eq $sig.TimeStamperCertificate) {
        return [pscustomobject]@{ IsValid = $false; Reason = "TimeStamperCertificate is missing (signature is not timestamped)." }
    }

    $signTool = Resolve-SignToolPath
    $res = Invoke-NativeProcessCaptured -FileName $signTool -Arguments @("verify", "/pa", "/tw", "/v", $FilePath)
    $combined = ("{0}`n{1}" -f $res.StdOut, $res.StdErr)
    if ($res.ExitCode -ne 0) {
        $safeOut = Protect-SanitizedErrorMessage -Message $combined.Trim()
        return [pscustomobject]@{
            IsValid = $false
            Reason = "signtool verify /pa /tw /v failed (exit code $($res.ExitCode)): $safeOut"
        }
    }
    if ($combined -inotmatch 'Hash of file \(sha256\):') {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "signtool output did not confirm a SHA-256 file hash."
        }
    }
    if ($combined -inotmatch 'The signature is timestamped:' -or $combined -inotmatch 'Timestamp Verified by:') {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "signtool output did not confirm a verified timestamp."
        }
    }
    if ($combined -inotmatch 'Successfully verified:') {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "signtool output did not confirm successful verification."
        }
    }

    try {
        $pkcs7 = Get-EmbeddedPkcs7SignatureInfo -FilePath $FilePath
    }
    catch {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "Embedded PKCS#7 inspection failed: $($_.Exception.Message)"
        }
    }

    if ($pkcs7.FileDigestOid -cne $script:Sha256Oid) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "Embedded file signature digest OID is '$($pkcs7.FileDigestOid)', expected SHA-256 ($($script:Sha256Oid))."
        }
    }
    if (-not [string]::Equals($pkcs7.SignerThumbprint, $certSha1, [System.StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "Embedded PKCS#7 signer thumbprint mismatch: expected '$certSha1', got '$($pkcs7.SignerThumbprint)'."
        }
    }
    if (-not $pkcs7.HasRfc3161Timestamp) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "Embedded signature does not carry an RFC 3161 timestamp counter-signature (OID $($script:Rfc3161CounterSignOid))."
        }
    }
    if ($pkcs7.TimestampContentTypeOid -cne $script:TstInfoContentTypeOid) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "RFC 3161 timestamp content type OID is '$($pkcs7.TimestampContentTypeOid)', expected TSTInfo ($($script:TstInfoContentTypeOid))."
        }
    }
    if ($pkcs7.TimestampImprintDigestOid -cne $script:Sha256Oid) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "RFC 3161 TSTInfo messageImprint digest OID is '$($pkcs7.TimestampImprintDigestOid)', expected SHA-256 ($($script:Sha256Oid))."
        }
    }
    $allowedTsSignerDigests = @($script:Sha256Oid, $script:Sha384Oid, $script:Sha512Oid)
    if ($pkcs7.TimestampSignerDigestOid -notin $allowedTsSignerDigests) {
        return [pscustomobject]@{
            IsValid = $false
            Reason = "RFC 3161 timestamp signer digest OID '$($pkcs7.TimestampSignerDigestOid)' is not SHA-2."
        }
    }

    return [pscustomobject]@{ IsValid = $true; Reason = "" }
}

function Test-OurCertSignature {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1
    )

    $result = Get-OurCertSignatureResult -FilePath $FilePath -ExpectedCertSha1 $ExpectedCertSha1
    return [bool]$result.IsValid
}

function Assert-AuthenticodeSignedFile {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1,
        [Parameter(Mandatory = $false)][string]$Label = ""
    )

    $result = Get-OurCertSignatureResult -FilePath $FilePath -ExpectedCertSha1 $ExpectedCertSha1
    if (-not $result.IsValid) {
        $display = if ([string]::IsNullOrWhiteSpace($Label)) { $FilePath } else { "$Label ($FilePath)" }
        throw "Authenticode verification failed for ${display}: $($result.Reason)"
    }
}

function Split-FilePathBatches {
    param(
        [Parameter(Mandatory = $true)][string[]]$FilePaths,
        [Parameter(Mandatory = $false)][int]$MaxChars = 24000
    )

    $batches = [System.Collections.Generic.List[object]]::new()
    $current = [System.Collections.Generic.List[string]]::new()
    $currentLen = 0

    foreach ($fp in @($FilePaths)) {
        $entryLen = $fp.Length + 4
        if ($current.Count -gt 0 -and ($currentLen + $entryLen) -gt $MaxChars) {
            [void]$batches.Add([pscustomobject]@{ Files = @($current) })
            $current = [System.Collections.Generic.List[string]]::new()
            $currentLen = 0
        }
        [void]$current.Add($fp)
        $currentLen += $entryLen
    }

    if ($current.Count -gt 0) {
        [void]$batches.Add([pscustomobject]@{ Files = @($current) })
    }

    return @($batches)
}

function Invoke-JsignCertumCloudBatch {
    param(
        [Parameter(Mandatory = $true)][string[]]$FilePaths,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1,
        [Parameter(Mandatory = $true)][string]$JsignJar,
        [Parameter(Mandatory = $true)][string]$JsignCacheDir,
        [Parameter(Mandatory = $false)][string[]]$TsaUrls = @("http://time.certum.pl", "http://timestamp.digicert.com"),
        [Parameter(Mandatory = $false)][switch]$Replace,
        [Parameter(Mandatory = $false)][int]$MaxAttempts = 3
    )

    if (@($FilePaths).Count -lt 1) {
        throw "Invoke-JsignCertumCloudBatch requires at least one target file."
    }

    $certSha1 = Assert-ValidCertSha1 -CertSha1 $ExpectedCertSha1
    $normalizedTsas = Get-NormalizedTsaUrls -TsaUrls $TsaUrls

    $storePass = [System.Environment]::GetEnvironmentVariable("WIN_SIGN_STOREPASS")
    if ([string]::IsNullOrWhiteSpace($storePass)) {
        throw "WIN_SIGN_STOREPASS environment variable is missing or empty for JsignCertumCloud signing."
    }

    Assert-SafeCommandPath -Path $JsignJar -Label "JsignJar"
    if (-not (Test-Path -LiteralPath $JsignJar -PathType Leaf)) {
        throw "JsignJar does not exist: $JsignJar"
    }
    Assert-NoReparsePoint -Path $JsignJar

    Assert-SafeCommandPath -Path $JsignCacheDir -Label "JsignCacheDir"
    if (-not (Test-Path -LiteralPath $JsignCacheDir -PathType Container)) {
        New-Item -ItemType Directory -Path $JsignCacheDir -Force | Out-Null
    }
    Assert-NoReparsePoint -Path $JsignCacheDir

    $javaCmd = Get-Command "java" -ErrorAction SilentlyContinue
    if ($null -eq $javaCmd -or [string]::IsNullOrWhiteSpace($javaCmd.Source)) {
        throw "Unable to locate 'java' on PATH for JsignCertumCloud signing."
    }

    $validatedFiles = [System.Collections.Generic.List[string]]::new()
    foreach ($fp in @($FilePaths)) {
        if ([string]::IsNullOrWhiteSpace($fp) -or -not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            throw "Signing target file is missing: $fp"
        }
        Assert-NoReparsePoint -Path $fp
        [void]$validatedFiles.Add([System.IO.Path]::GetFullPath($fp))
    }

    $cardNumber = [System.Environment]::GetEnvironmentVariable("WIN_SIGN_CARD")
    $tsaArg = $normalizedTsas -join ","
    $batches = @(Split-FilePathBatches -FilePaths @($validatedFiles))

    foreach ($batch in $batches) {
        $batchFiles = @($batch.Files)
        $javaArgs = [System.Collections.Generic.List[string]]::new()
        [void]$javaArgs.Add("-Djsign.cachedir=$JsignCacheDir")
        [void]$javaArgs.Add("-jar")
        [void]$javaArgs.Add($JsignJar)
        [void]$javaArgs.Add("--storetype")
        [void]$javaArgs.Add("CERTUMCLOUD")
        [void]$javaArgs.Add("--storepass")
        [void]$javaArgs.Add("env:WIN_SIGN_STOREPASS")
        [void]$javaArgs.Add("--alias")
        [void]$javaArgs.Add($certSha1)
        [void]$javaArgs.Add("--alg")
        [void]$javaArgs.Add("SHA-256")
        [void]$javaArgs.Add("--tsmode")
        [void]$javaArgs.Add("RFC3161")
        [void]$javaArgs.Add("--tsaurl")
        [void]$javaArgs.Add($tsaArg)
        if (-not [string]::IsNullOrWhiteSpace($cardNumber)) {
            [void]$javaArgs.Add("--keystore")
            [void]$javaArgs.Add($cardNumber.Trim())
        }
        if ($Replace) {
            [void]$javaArgs.Add("--replace")
        }
        foreach ($fp in $batchFiles) {
            [void]$javaArgs.Add($fp)
        }

        $signed = $false
        $lastError = ""
        for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
            $res = Invoke-NativeProcessCaptured -FileName $javaCmd.Source -Arguments @($javaArgs)
            if ($res.ExitCode -eq 0) {
                $signed = $true
                break
            }

            $rawOut = ("{0}`n{1}" -f $res.StdOut, $res.StdErr).Trim()
            $lastError = Protect-SanitizedErrorMessage -Message ("jsign attempt {0}/{1} failed (exit code {2}): {3}" -f `
                $attempt, $MaxAttempts, $res.ExitCode, $rawOut)
            if ($attempt -lt $MaxAttempts) {
                Start-Sleep -Seconds (2 * $attempt)
            }
        }

        if (-not $signed) {
            throw "JsignCertumCloud signing failed after $MaxAttempts attempts: $lastError"
        }
    }
}

function Invoke-SignToolCertStoreBatch {
    param(
        [Parameter(Mandatory = $true)][string[]]$FilePaths,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1,
        [Parameter(Mandatory = $false)][string[]]$TsaUrls = @("http://timestamp.digicert.com", "http://time.certum.pl"),
        [Parameter(Mandatory = $false)][int]$MaxAttempts = 3
    )

    if (@($FilePaths).Count -lt 1) {
        throw "Invoke-SignToolCertStoreBatch requires at least one target file."
    }

    $certSha1 = Assert-ValidCertSha1 -CertSha1 $ExpectedCertSha1
    $normalizedTsas = Get-NormalizedTsaUrls -TsaUrls $TsaUrls
    $signTool = Resolve-SignToolPath

    $validatedFiles = [System.Collections.Generic.List[string]]::new()
    foreach ($fp in @($FilePaths)) {
        if ([string]::IsNullOrWhiteSpace($fp) -or -not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            throw "Signing target file is missing: $fp"
        }
        Assert-NoReparsePoint -Path $fp
        [void]$validatedFiles.Add([System.IO.Path]::GetFullPath($fp))
    }

    $batches = @(Split-FilePathBatches -FilePaths @($validatedFiles))
    foreach ($batch in $batches) {
        $batchFiles = @($batch.Files)
        $signed = $false
        $lastError = ""

        for ($attempt = 1; $attempt -le $MaxAttempts -and -not $signed; $attempt++) {
            foreach ($tsaUrl in $normalizedTsas) {
                $signArgs = [System.Collections.Generic.List[string]]::new()
                [void]$signArgs.Add("sign")
                [void]$signArgs.Add("/s")
                [void]$signArgs.Add("My")
                [void]$signArgs.Add("/sha1")
                [void]$signArgs.Add($certSha1)
                [void]$signArgs.Add("/fd")
                [void]$signArgs.Add("SHA256")
                [void]$signArgs.Add("/tr")
                [void]$signArgs.Add($tsaUrl)
                [void]$signArgs.Add("/td")
                [void]$signArgs.Add("SHA256")
                foreach ($fp in $batchFiles) {
                    [void]$signArgs.Add($fp)
                }

                $res = Invoke-NativeProcessCaptured -FileName $signTool -Arguments @($signArgs)
                if ($res.ExitCode -eq 0) {
                    $signed = $true
                    break
                }

                $rawOut = ("{0}`n{1}" -f $res.StdOut, $res.StdErr).Trim()
                $lastError = Protect-SanitizedErrorMessage -Message ("signtool attempt {0}/{1} via {2} failed (exit code {3}): {4}" -f `
                    $attempt, $MaxAttempts, $tsaUrl, $res.ExitCode, $rawOut)
            }

            if (-not $signed -and $attempt -lt $MaxAttempts) {
                Start-Sleep -Seconds (2 * $attempt)
            }
        }

        if (-not $signed) {
            throw "SignToolCertStore signing failed after $MaxAttempts attempts: $lastError"
        }
    }
}

function Invoke-AuthenticodeSignBatch {
    param(
        [Parameter(Mandatory = $true)][ValidateSet("JsignCertumCloud", "SignToolCertStore")][string]$Provider,
        [Parameter(Mandatory = $true)][string[]]$FilePaths,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1,
        [Parameter(Mandatory = $false)][string]$JsignJar = "",
        [Parameter(Mandatory = $false)][string]$JsignCacheDir = "",
        [Parameter(Mandatory = $false)][string[]]$TsaUrls = @("http://time.certum.pl", "http://timestamp.digicert.com"),
        [Parameter(Mandatory = $false)][switch]$Replace,
        [Parameter(Mandatory = $false)][int]$MaxAttempts = 3
    )

    if ($Provider -eq "JsignCertumCloud") {
        Invoke-JsignCertumCloudBatch `
            -FilePaths $FilePaths `
            -ExpectedCertSha1 $ExpectedCertSha1 `
            -JsignJar $JsignJar `
            -JsignCacheDir $JsignCacheDir `
            -TsaUrls $TsaUrls `
            -Replace:$Replace `
            -MaxAttempts $MaxAttempts
    }
    else {
        Invoke-SignToolCertStoreBatch `
            -FilePaths $FilePaths `
            -ExpectedCertSha1 $ExpectedCertSha1 `
            -TsaUrls $TsaUrls `
            -MaxAttempts $MaxAttempts
    }
}

function Get-RepoSemanticVersionForSigning {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
    $propsPath = Join-Path $repoRoot "Directory.Build.props"
    if (-not (Test-Path -LiteralPath $propsPath -PathType Leaf)) {
        throw "Directory.Build.props is missing: $propsPath"
    }

    $doc = [xml](Get-Content -LiteralPath $propsPath -Raw)
    $nodes = @($doc.SelectNodes("/*[local-name()='Project']/*[local-name()='PropertyGroup']/*[local-name()='TbSemanticVersion']"))
    if ($nodes.Count -ne 1 -or [string]::IsNullOrWhiteSpace($nodes[0].InnerText)) {
        throw "Directory.Build.props must contain exactly one non-empty TbSemanticVersion."
    }

    return $nodes[0].InnerText.Trim()
}

function Assert-VelopackReleaseSignatures {
    param(
        [Parameter(Mandatory = $true)][string]$ReleasesRoot,
        [Parameter(Mandatory = $true)][ValidateSet("win-x64", "win-arm64")][string]$Rid,
        [Parameter(Mandatory = $true)][ValidateSet("Full", "Lite")][string]$DeploymentMode,
        [Parameter(Mandatory = $true)][string]$ExpectedCertSha1,
        [Parameter(Mandatory = $true)][string]$ExpectedInnerSetupSha256,
        [Parameter(Mandatory = $false)][string]$ExpectedVersion = "",
        [Parameter(Mandatory = $false)][string]$PackId = "Nyanako.Syrtis"
    )

    if ([string]::IsNullOrWhiteSpace($ReleasesRoot) -or -not (Test-Path -LiteralPath $ReleasesRoot -PathType Container)) {
        throw "ReleasesRoot does not exist or is not a directory: '$ReleasesRoot'"
    }
    Assert-NoReparsePoint -Path $ReleasesRoot

    $certSha1 = Assert-ValidCertSha1 -CertSha1 $ExpectedCertSha1
    $expectedInner = Assert-ValidSha256Hex -Sha256 $ExpectedInnerSetupSha256 -Label "ExpectedInnerSetupSha256"
    $version = if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
        Get-RepoSemanticVersionForSigning
    }
    else {
        $ExpectedVersion.Trim()
    }

    $channel = if ($DeploymentMode -eq "Lite") { "$Rid-lite" } else { $Rid }
    $setupName = "{0}-{1}-Setup.exe" -f $PackId, $channel
    $nupkgName = "{0}-{1}-{2}-full.nupkg" -f $PackId, $version, $channel
    $setupPath = Join-Path $ReleasesRoot $setupName
    $nupkgPath = Join-Path $ReleasesRoot $nupkgName

    if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
        throw "Expected outer Setup.exe is missing: $setupPath"
    }
    if (-not (Test-Path -LiteralPath $nupkgPath -PathType Leaf)) {
        throw "Expected Velopack full nupkg is missing: $nupkgPath"
    }
    Assert-NoReparsePoint -Path $setupPath
    Assert-NoReparsePoint -Path $nupkgPath

    # 1) Verify outer Syrtis.Installer Setup.exe
    Assert-AuthenticodeSignedFile -FilePath $setupPath -ExpectedCertSha1 $certSha1 -Label "outer $setupName"

    $runnerTemp = [System.Environment]::GetEnvironmentVariable("RUNNER_TEMP")
    $tempBase = if (-not [string]::IsNullOrWhiteSpace($runnerTemp)) {
        $runnerTemp
    }
    else {
        [System.IO.Path]::GetTempPath()
    }
    $verifyTmp = Join-Path $tempBase ("syrtis-verify-" + [guid]::NewGuid().ToString("n"))
    New-Item -ItemType Directory -Path $verifyTmp -Force | Out-Null

    $archive = $null
    try {
        # 2) Extract inner Velopack Setup.exe via inert PEReader, verify SHA-256 and our-cert signature
        $innerPath = Join-Path $verifyTmp "inner-setup.exe"
        $exported = Export-EmbeddedPayloadResource -PePath $setupPath -DestinationPath $innerPath -Force
        if (-not [string]::Equals($exported.Sha256, $expectedInner, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw ("Inner Setup.exe SHA-256 mismatch inside '{0}': expected {1}, got {2}." -f `
                $setupName, $expectedInner, $exported.Sha256)
        }
        Assert-AuthenticodeSignedFile -FilePath $innerPath -ExpectedCertSha1 $certSha1 -Label "inner Velopack Setup.exe"

        # 3) Extract and verify 100% of .exe/.dll entries in -full.nupkg
        $nupkgExtractRoot = Join-Path $verifyTmp "nupkg"
        New-Item -ItemType Directory -Path $nupkgExtractRoot -Force | Out-Null
        $nupkgExtractFull = [System.IO.Path]::GetFullPath($nupkgExtractRoot).TrimEnd('\', '/')
        $nupkgExtractPrefix = $nupkgExtractFull + [System.IO.Path]::DirectorySeparatorChar

        $peCount = 0
        $ourCertCount = 0
        $vendorCertCount = 0
        $seenMandatory = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $archive = [System.IO.Compression.ZipFile]::OpenRead($nupkgPath)
        foreach ($entry in $archive.Entries) {
            $entryFullName = $entry.FullName
            if ([string]::IsNullOrEmpty($entryFullName) -or $entryFullName.EndsWith("/") -or [string]::IsNullOrEmpty($entry.Name)) {
                continue
            }

            # Zip-slip guard on every entry in the archive.
            if ($entryFullName.Contains('\') -or $entryFullName.Contains(':') -or $entryFullName.StartsWith('/')) {
                throw "Nupkg entry has unsafe path: '$entryFullName'"
            }
            foreach ($seg in ($entryFullName -split '/')) {
                if ([string]::IsNullOrEmpty($seg) -or $seg -ceq '.' -or $seg -ceq '..') {
                    throw "Nupkg entry contains forbidden path segment '$seg': '$entryFullName'"
                }
            }

            if ($entry.Name -inotmatch '\.(exe|dll)$') {
                continue
            }

            Assert-SafeRelativePath -RelativePath $entryFullName
            $destPath = [System.IO.Path]::GetFullPath((Join-Path $nupkgExtractFull ($entryFullName.Replace('/', '\'))))
            if (-not $destPath.StartsWith($nupkgExtractPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Nupkg PE entry escaped extraction root: '$entryFullName'"
            }

            $destDir = Split-Path -Parent $destPath
            if (-not (Test-Path -LiteralPath $destDir -PathType Container)) {
                New-Item -ItemType Directory -Path $destDir -Force | Out-Null
            }

            $inStream = $null
            $outStream = $null
            try {
                $inStream = $entry.Open()
                $outStream = [System.IO.File]::Open(
                    $destPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                $inStream.CopyTo($outStream)
            }
            finally {
                if ($null -ne $outStream) { $outStream.Dispose() }
                if ($null -ne $inStream) { $inStream.Dispose() }
            }

            $peCount++
            $leafName = [System.IO.Path]::GetFileName($destPath)
            if (Test-MandatoryOurCertTarget -FilePath $destPath -SetupFileName $setupName) {
                Assert-AuthenticodeSignedFile `
                    -FilePath $destPath `
                    -ExpectedCertSha1 $certSha1 `
                    -Label "nupkg mandatory $entryFullName"
                if ([string]::Equals($entryFullName, ("lib/app/{0}" -f $leafName), [System.StringComparison]::OrdinalIgnoreCase)) {
                    [void]$seenMandatory.Add($entryFullName)
                }
                $ourCertCount++
            }
            else {
                $sig = Get-AuthenticodeSignature -LiteralPath $destPath
                if ($null -eq $sig -or $sig.Status -ne "Valid" -or $sig.IsOSBinary -ne $false -or $null -eq $sig.SignerCertificate) {
                    $statusText = if ($null -eq $sig) { "null" } else { "$($sig.Status), IsOSBinary=$($sig.IsOSBinary)" }
                    throw "Nupkg PE entry is unsigned or invalid: '$entryFullName' ($statusText)."
                }

                if ([string]::Equals($sig.SignerCertificate.Thumbprint, $certSha1, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Assert-AuthenticodeSignedFile `
                        -FilePath $destPath `
                        -ExpectedCertSha1 $certSha1 `
                        -Label "nupkg our-cert third-party $entryFullName"
                    $ourCertCount++
                }
                else {
                    if (-not (Test-PreservedVendorDllSignature -FilePath $destPath -SetupFileName $setupName)) {
                        throw "Nupkg third-party PE failed preserved vendor signature verification (signtool verify /pa + embedded): '$entryFullName'."
                    }
                    $vendorCertCount++
                }
            }
        }

        $missingMandatory = [System.Collections.Generic.List[string]]::new()
        foreach ($req in (Get-MandatoryNupkgBinaryNames)) {
            $expectedInstallEntry = "lib/app/{0}" -f $req
            if (-not $seenMandatory.Contains($expectedInstallEntry)) {
                [void]$missingMandatory.Add($expectedInstallEntry)
            }
        }
        if ($missingMandatory.Count -gt 0) {
            throw ("Nupkg '{0}' is missing required mandatory signed PE target(s) at install path: {1}" -f `
                $nupkgName, ($missingMandatory -join ", "))
        }

        return [pscustomobject]@{
            OuterSetup = $setupName
            InnerSetupSha256 = $exported.Sha256
            NupkgName = $nupkgName
            NupkgPeCount = $peCount
            OurCertSignedCount = $ourCertCount
            PreservedVendorCount = $vendorCertCount
        }
    }
    finally {
        if ($null -ne $archive) {
            $archive.Dispose()
        }
        if (Test-Path -LiteralPath $verifyTmp) {
            Remove-Item -LiteralPath $verifyTmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
