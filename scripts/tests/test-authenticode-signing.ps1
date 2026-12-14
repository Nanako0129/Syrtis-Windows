#Requires -Version 7.0
# End-to-end and negative self-test suite for Windows Authenticode signing,
# path hygiene, inert PEReader payload extraction, 3-layer package-velopack.ps1
# dry-run, and standalone verify-signed-release.ps1.
# Designed for elevated windows-latest CI runners with .NET 10.0.301 + Windows SDK signtool.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$here = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $here "..\..")).Path
$packageScript = Join-Path $repoRoot "scripts\package-velopack.ps1"
$verifyScript = Join-Path $repoRoot "scripts\verify-signed-release.ps1"

. (Join-Path $repoRoot "scripts\lib\InstallerPayload.ps1")
. (Join-Path $repoRoot "scripts\lib\Authenticode.ps1")

function Assert-Throws {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Script,
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $false)][string]$MustContain = ""
    )

    $threw = $false
    try {
        & $Script | Out-Null
    }
    catch {
        $threw = $true
        $msg = [string]$_.Exception.Message
        if (-not [string]::IsNullOrWhiteSpace($MustContain) -and $msg -notlike "*$MustContain*") {
            throw ("{0}: expected error containing '{1}', got: {2}" -f $Label, $MustContain, $msg)
        }
    }

    if (-not $threw) {
        throw ("{0}: expected throw (MustContain='{1}') but succeeded." -f $Label, $MustContain)
    }
}

function Invoke-DotnetChecked {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $false)][string]$WorkingDirectory = ""
    )

    $dotnetCmd = Get-Command "dotnet" -ErrorAction Stop
    $res = Invoke-NativeProcessCaptured `
        -FileName $dotnetCmd.Source `
        -Arguments $Arguments `
        -WorkingDirectory $WorkingDirectory
    if ($res.ExitCode -ne 0) {
        throw ("{0} failed (exit code {1}):`n{2}`n{3}" -f $Label, $res.ExitCode, $res.StdOut, $res.StdErr)
    }
}

function Add-PublicCertToLocalMachineRoot {
    param([Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)

    $pubBytes = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $pubCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pubBytes)
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
        [System.Security.Cryptography.X509Certificates.StoreName]::Root,
        [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    )
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $store.Add($pubCert)
    }
    finally {
        $store.Close()
        $store.Dispose()
        $pubCert.Dispose()
    }
}

function Remove-CertByThumbprintFromStore {
    param(
        [Parameter(Mandatory = $true)][string]$Thumbprint,
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.StoreName]$StoreName,
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation
    )

    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, $StoreLocation)
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $found = $store.Certificates.Find(
            [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
            $Thumbprint,
            $false
        )
        foreach ($c in $found) {
            $store.Remove($c)
        }
    }
    catch {
        Write-Warning ("Best-effort cert cleanup failed for {0} in {1}\{2}: {3}" -f `
            $Thumbprint, $StoreLocation, $StoreName, $_.Exception.Message)
    }
    finally {
        $store.Close()
        $store.Dispose()
    }
}

function Read-RepoVersionContract {
    $propsPath = Join-Path $repoRoot "Directory.Build.props"
    $doc = [xml](Get-Content -LiteralPath $propsPath -Raw)
    $product = ($doc.SelectSingleNode("/*[local-name()='Project']/*[local-name()='PropertyGroup']/*[local-name()='TbProductName']")).InnerText.Trim()
    $semantic = ($doc.SelectSingleNode("/*[local-name()='Project']/*[local-name()='PropertyGroup']/*[local-name()='TbSemanticVersion']")).InnerText.Trim()
    return [pscustomobject]@{
        ProductName = $product
        SemanticVersion = $semantic
    }
}

function Write-SyntheticEvidenceJson {
    param(
        [Parameter(Mandatory = $true)][string]$ArtifactDir,
        [Parameter(Mandatory = $true)][string]$ProductName,
        [Parameter(Mandatory = $true)][string]$SemanticVersion,
        [Parameter(Mandatory = $true)][string]$Rid,
        [Parameter(Mandatory = $true)][string]$DeploymentMode,
        [Parameter(Mandatory = $true)][string]$GitSha
    )

    $publishDir = Join-Path $ArtifactDir "publish"
    $publishFull = [System.IO.Path]::GetFullPath($publishDir).TrimEnd('\', '/')
    $publishPrefix = $publishFull + [System.IO.Path]::DirectorySeparatorChar

    $inventory = @(
        Get-ChildItem -LiteralPath $publishFull -Recurse -File | Sort-Object FullName | ForEach-Object {
            $rel = $_.FullName.Substring($publishPrefix.Length).Replace('\', '/')
            [pscustomobject]@{
                path = $rel
                bytes = [int64]$_.Length
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    )

    $evidence = [ordered]@{
        schema = "phase10-app-evidence.v1"
        productName = $ProductName
        semanticVersion = $SemanticVersion
        deploymentMode = $DeploymentMode
        rid = $Rid
        gitSha = $GitSha.ToLowerInvariant()
        inventory = $inventory
    }

    ($evidence | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath (Join-Path $ArtifactDir "evidence.json") -Encoding utf8
}

$testTsas = @("http://timestamp.digicert.com", "http://time.certum.pl")
$runnerTemp = [System.Environment]::GetEnvironmentVariable("RUNNER_TEMP")
$tempBase = if (-not [string]::IsNullOrWhiteSpace($runnerTemp)) {
    $runnerTemp
}
else {
    [System.IO.Path]::GetTempPath()
}
$scratch = Join-Path $tempBase ("syrtis-sign-test-" + [guid]::NewGuid().ToString("n").Substring(0, 12))
New-Item -ItemType Directory -Path $scratch -Force | Out-Null

$createdThumbprints = [System.Collections.Generic.List[string]]::new()
$reparseCleanups = [System.Collections.Generic.List[string]]::new()

try {
    $signTool = Resolve-SignToolPath
    Write-Output "Using signtool: $signTool"

    $contract = Read-RepoVersionContract
    $testGitSha = "0123456789abcdef0123456789abcdef01234567"

    # -------------------------------------------------------------------------
    # Setup: Ephemeral self-signed Code Signing Cert A ("our cert") & Cert B ("vendor cert")
    # -------------------------------------------------------------------------
    $certA = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject "CN=Syrtis CI Ephemeral Signer A" `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddHours(2)
    [void]$createdThumbprints.Add($certA.Thumbprint)
    Add-PublicCertToLocalMachineRoot -Cert $certA

    $certB = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject "CN=Syrtis CI Ephemeral Vendor B" `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddHours(2)
    [void]$createdThumbprints.Add($certB.Thumbprint)
    Add-PublicCertToLocalMachineRoot -Cert $certB

    $certAThumb = $certA.Thumbprint.ToUpperInvariant()
    $certBThumb = $certB.Thumbprint.ToUpperInvariant()
    Write-Output "Created ephemeral test certs: CertA=$certAThumb CertB=$certBThumb"

    # -------------------------------------------------------------------------
    # Test 1: Path-hygiene & reparse-point rejections
    # -------------------------------------------------------------------------
    $badRelPaths = @(
        @{ Path = "%SECRET%/foo.dll"; Label = "percent env expansion" },
        @{ Path = "a&b/foo.dll"; Label = "ampersand shell metachar" },
        @{ Path = "./foo.dll"; Label = "leading dot segment" },
        @{ Path = "sub/./foo.dll"; Label = "middle dot segment" },
        @{ Path = "../evil.dll"; Label = "leading dot-dot segment" },
        @{ Path = "sub/../evil.dll"; Label = "middle dot-dot segment" },
        @{ Path = "/leading.dll"; Label = "leading slash" },
        @{ Path = "trailing/"; Label = "trailing slash" },
        @{ Path = "double//slash.dll"; Label = "empty segment double slash" },
        @{ Path = "has space.dll"; Label = "space in filename" },
        @{ Path = "back\slash.dll"; Label = "backslash separator" },
        @{ Path = "C:/drive.dll"; Label = "drive colon" }
    )
    foreach ($case in $badRelPaths) {
        $p = $case.Path
        Assert-Throws -Label ("Assert-SafeRelativePath rejects " + $case.Label) -Script {
            Assert-SafeRelativePath -RelativePath $p
        }
    }
    Assert-SafeRelativePath -RelativePath "lib/app/Syrtis.App.exe"
    Assert-SafeRelativePath -RelativePath "Assets/anim-sand0/frame-000.png"

    foreach ($badCmd in @(
        "C:\temp\%WIN_SIGN_STOREPASS%\out",
        "C:\temp\a&b\out",
        "C:\temp\has space\out",
        "C:\temp\..\escape",
        "C:\temp\line1`nline2"
    )) {
        $cp = $badCmd
        Assert-Throws -Label "Assert-SafeCommandPath rejects '$cp'" -Script {
            Assert-SafeCommandPath -Path $cp -Label "TestCmdPath"
        }
    }

    # Symlink / Junction reparse-point checks
    $rpBase = Join-Path $scratch "reparse-tests"
    $rpAllowed = Join-Path $rpBase "allowed"
    $rpSibling = Join-Path $rpBase "allowed2"
    $rpOutside = Join-Path $rpBase "outside"
    New-Item -ItemType Directory -Path $rpAllowed, $rpSibling, $rpOutside -Force | Out-Null
    $rpOutsideFile = Join-Path $rpOutside "secret.dll"
    $rpSiblingFile = Join-Path $rpSibling "sibling.dll"
    Set-Content -LiteralPath $rpOutsideFile -Value "outside" -Encoding ascii
    Set-Content -LiteralPath $rpSiblingFile -Value "sibling" -Encoding ascii

    # Sibling prefix escape check (allowed2 must not match allowed)
    Assert-Throws -Label "Assert-ContainedSafeFilePath rejects sibling prefix" -MustContain "escapes AllowedRoot" -Script {
        Assert-ContainedSafeFilePath -AllowedRoot $rpAllowed -TargetPath $rpSiblingFile
    }

    # Directory junction inside tree
    $rpJunction = Join-Path $rpAllowed "linked-dir"
    New-Item -ItemType Junction -Path $rpJunction -Target $rpOutside | Out-Null
    [void]$reparseCleanups.Add($rpJunction)
    Assert-Throws -Label "Assert-SafeDirectoryTree rejects directory junction" -MustContain "Reparse point" -Script {
        Assert-SafeDirectoryTree -RootPath $rpAllowed
    }
    Assert-Throws -Label "Assert-ContainedSafeFilePath rejects file under junction" -MustContain "Reparse point" -Script {
        Assert-ContainedSafeFilePath -AllowedRoot $rpAllowed -TargetPath (Join-Path $rpJunction "secret.dll")
    }
    [System.IO.Directory]::Delete($rpJunction)

    # File symbolic link inside tree
    $rpSymlink = Join-Path $rpAllowed "linked.dll"
    New-Item -ItemType SymbolicLink -Path $rpSymlink -Target $rpOutsideFile | Out-Null
    [void]$reparseCleanups.Add($rpSymlink)
    Assert-Throws -Label "Assert-SafeDirectoryTree rejects file symlink" -MustContain "Reparse point" -Script {
        Assert-SafeDirectoryTree -RootPath $rpAllowed
    }
    Assert-Throws -Label "Assert-ContainedSafeFilePath rejects file symlink" -MustContain "Reparse point" -Script {
        Assert-ContainedSafeFilePath -AllowedRoot $rpAllowed -TargetPath $rpSymlink
    }
    [System.IO.File]::Delete($rpSymlink)
    Write-Output "PASS Test 1: path-hygiene and reparse-point rejections"

    # -------------------------------------------------------------------------
    # Build tiny real win-x64 PE binaries (0x8664) for signing & dry-run tests
    # -------------------------------------------------------------------------
    $synthSrc = Join-Path $scratch "synth-src"
    $appProjDir = Join-Path $synthSrc "app"
    $libProjDir = Join-Path $synthSrc "lib"
    $synthAppOut = Join-Path $scratch "synth-app-out"
    $synthLibOut = Join-Path $scratch "synth-lib-out"
    New-Item -ItemType Directory -Path $appProjDir, $libProjDir -Force | Out-Null

    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <RuntimeIdentifier>win-x64</RuntimeIdentifier>
    <PlatformTarget>x64</PlatformTarget>
    <SelfContained>false</SelfContained>
    <UseAppHost>true</UseAppHost>
    <AssemblyName>Syrtis.App</AssemblyName>
    <DebugType>none</DebugType>
    <RestorePackagesWithLockFile>false</RestorePackagesWithLockFile>
  </PropertyGroup>
</Project>
'@ | Set-Content -LiteralPath (Join-Path $appProjDir "Syrtis.App.csproj") -Encoding utf8
    'System.Console.WriteLine("syrtis-sign-selftest");' | Set-Content -LiteralPath (Join-Path $appProjDir "Program.cs") -Encoding utf8

    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Library</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <PlatformTarget>x64</PlatformTarget>
    <AssemblyName>SynthLib</AssemblyName>
    <DebugType>none</DebugType>
    <RestorePackagesWithLockFile>false</RestorePackagesWithLockFile>
  </PropertyGroup>
</Project>
'@ | Set-Content -LiteralPath (Join-Path $libProjDir "SynthLib.csproj") -Encoding utf8
    'public static class SynthMarker { public static int Id => 1; }' | Set-Content -LiteralPath (Join-Path $libProjDir "Marker.cs") -Encoding utf8

    Invoke-DotnetChecked -Label "Publish synthetic win-x64 app" -Arguments @(
        "publish", (Join-Path $appProjDir "Syrtis.App.csproj"),
        "-c", "Release", "-r", "win-x64", "--no-self-contained",
        "-o", $synthAppOut
    )
    Invoke-DotnetChecked -Label "Build synthetic win-x64 lib" -Arguments @(
        "build", (Join-Path $libProjDir "SynthLib.csproj"),
        "-c", "Release",
        "-o", $synthLibOut
    )

    $baseExe = Join-Path $synthAppOut "Syrtis.App.exe"
    $baseAppDll = Join-Path $synthAppOut "Syrtis.App.dll"
    $baseRuntimeConfig = Join-Path $synthAppOut "Syrtis.App.runtimeconfig.json"
    $baseLibDll = Join-Path $synthLibOut "SynthLib.dll"

    Assert-PeMachineArchitecture -Path $baseExe -Rid "win-x64"
    Assert-PeMachineArchitecture -Path $baseLibDll -Rid "win-x64"

    # Pre-restore vpk tool and Syrtis.Installer once so dry-run exercises -SkipToolRestore & -SkipInstallerRestore
    Invoke-DotnetChecked -Label "dotnet tool restore" -Arguments @("tool", "restore") -WorkingDirectory $repoRoot
    Invoke-DotnetChecked -Label "Syrtis.Installer locked restore" -Arguments @(
        "restore", (Join-Path $repoRoot "src\Syrtis.Installer\Syrtis.Installer.csproj"), "--locked-mode"
    ) -WorkingDirectory $repoRoot

    # -------------------------------------------------------------------------
    # Test 2: Layer 1a vendor skip vs mandatory target + OS-catalog-only rejection
    # -------------------------------------------------------------------------
    $unitDir = Join-Path $scratch "unit-pes"
    New-Item -ItemType Directory -Path $unitDir -Force | Out-Null

    $vendorUnitDll = Join-Path $unitDir "VendorSigned.dll"
    Copy-Item -LiteralPath $baseLibDll -Destination $vendorUnitDll -Force
    Invoke-SignToolCertStoreBatch -FilePaths @($vendorUnitDll) -ExpectedCertSha1 $certBThumb -TsaUrls $testTsas

    if (-not (Test-PreservedVendorDllSignature -FilePath $vendorUnitDll)) {
        throw "Test 2: Cert B embedded-signed VendorSigned.dll should satisfy Test-PreservedVendorDllSignature."
    }

    # Mandatory first-party filename signed with Cert B must NEVER be skipped as vendor DLL
    $mandatoryCertBDll = Join-Path $unitDir "Syrtis.App.dll"
    Copy-Item -LiteralPath $vendorUnitDll -Destination $mandatoryCertBDll -Force
    if (Test-PreservedVendorDllSignature -FilePath $mandatoryCertBDll) {
        throw "Test 2: Mandatory filename Syrtis.App.dll must NEVER satisfy Test-PreservedVendorDllSignature."
    }

    # OS-catalog-only Windows binary (IsOSBinary=true) must NEVER be skipped as embedded vendor DLL
    $osCatalogCandidate = $null
    foreach ($sysPath in @(
        (Join-Path $env:SystemRoot "System32\kernel32.dll"),
        (Join-Path $env:SystemRoot "System32\notepad.exe"),
        (Join-Path $env:SystemRoot "System32\cmd.exe")
    )) {
        if (Test-Path -LiteralPath $sysPath -PathType Leaf) {
            $sysSig = Get-AuthenticodeSignature -LiteralPath $sysPath
            if ($null -ne $sysSig -and $sysSig.Status -eq "Valid" -and $sysSig.IsOSBinary -eq $true) {
                $osCatalogCandidate = $sysPath
                break
            }
        }
    }
    if ($null -eq $osCatalogCandidate) {
        throw "Test 2: Could not locate an OS-catalog-signed Windows binary (IsOSBinary=true) under System32."
    }
    if (Test-PreservedVendorDllSignature -FilePath $osCatalogCandidate) {
        throw "Test 2: OS-catalog-signed binary '$osCatalogCandidate' must NOT be accepted by Test-PreservedVendorDllSignature."
    }
    if (Test-OurCertSignature -FilePath $osCatalogCandidate -ExpectedCertSha1 $certAThumb) {
        throw "Test 2: OS-catalog-signed binary '$osCatalogCandidate' must NOT be accepted by Test-OurCertSignature."
    }
    Write-Output "PASS Test 2: vendor preserve vs mandatory target + OS-catalog rejection ($osCatalogCandidate)"

    # -------------------------------------------------------------------------
    # Test 5 (early unit checks): All 4 negative verification cases
    # -------------------------------------------------------------------------
    # (a) Unsigned PE fails
    $unsignedPe = Join-Path $unitDir "UnsignedCheck.dll"
    Copy-Item -LiteralPath $baseLibDll -Destination $unsignedPe -Force
    Assert-Throws -Label "Negative 5a: unsigned PE" -MustContain "Authenticode verification failed" -Script {
        Assert-AuthenticodeSignedFile -FilePath $unsignedPe -ExpectedCertSha1 $certAThumb -Label "unsigned"
    }

    # (b) Cert A signed WITHOUT timestamp fails (/tw + TimeStamperCertificate)
    $noTsPe = Join-Path $unitDir "NoTimestamp.dll"
    Copy-Item -LiteralPath $baseLibDll -Destination $noTsPe -Force
    $noTsRes = Invoke-NativeProcessCaptured -FileName $signTool -Arguments @(
        "sign", "/s", "My", "/sha1", $certAThumb, "/fd", "SHA256", $noTsPe
    )
    if ($noTsRes.ExitCode -ne 0) {
        throw "Failed to create untimestamped test binary: $($noTsRes.StdOut) $($noTsRes.StdErr)"
    }
    Assert-Throws -Label "Negative 5b: signed without timestamp" -MustContain "timestamp" -Script {
        Assert-AuthenticodeSignedFile -FilePath $noTsPe -ExpectedCertSha1 $certAThumb -Label "no-timestamp"
    }

    # (c) Cert B in mandatory first-party slot fails thumbprint check
    Assert-Throws -Label "Negative 5c: wrong cert thumbprint (Cert B in Syrtis.App.dll)" -MustContain "thumbprint mismatch" -Script {
        Assert-AuthenticodeSignedFile -FilePath $mandatoryCertBDll -ExpectedCertSha1 $certAThumb -Label "wrong-cert"
    }

    # (d) 1-byte tamper after valid Cert A + RFC 3161 signing fails
    $tamperPe = Join-Path $unitDir "Tampered.dll"
    Copy-Item -LiteralPath $baseLibDll -Destination $tamperPe -Force
    Invoke-SignToolCertStoreBatch -FilePaths @($tamperPe) -ExpectedCertSha1 $certAThumb -TsaUrls $testTsas
    Assert-AuthenticodeSignedFile -FilePath $tamperPe -ExpectedCertSha1 $certAThumb -Label "pre-tamper"
    $bytes = [System.IO.File]::ReadAllBytes($tamperPe)
    # Flip a byte inside the DOS stub text region (offset 0x4E, covered by Authenticode hash)
    $bytes[0x4E] = [byte]($bytes[0x4E] -bxor 0xFF)
    [System.IO.File]::WriteAllBytes($tamperPe, $bytes)
    Assert-Throws -Label "Negative 5d: 1-byte post-sign tamper" -MustContain "Authenticode verification failed" -Script {
        Assert-AuthenticodeSignedFile -FilePath $tamperPe -ExpectedCertSha1 $certAThumb -Label "post-tamper"
    }
    Write-Output "PASS Test 5: all 4 negative verification cases (unsigned, no-timestamp, wrong-cert, 1-byte tamper)"

    # -------------------------------------------------------------------------
    # Test 3: End-to-end 3-layer dry-run through package-velopack.ps1 + verify-signed-release.ps1
    # -------------------------------------------------------------------------
    $artifactName = "{0}-App-{1}-win-x64-Full" -f $contract.ProductName, $contract.SemanticVersion
    $synthArtifactParent = Join-Path $scratch "synth-artifact-root"
    $synthArtifactDir = Join-Path $synthArtifactParent $artifactName
    $synthPublish = Join-Path $synthArtifactDir "publish"
    New-Item -ItemType Directory -Path $synthPublish -Force | Out-Null

    Copy-Item -LiteralPath $baseExe -Destination (Join-Path $synthPublish "Syrtis.App.exe") -Force
    Copy-Item -LiteralPath $baseAppDll -Destination (Join-Path $synthPublish "Syrtis.App.dll") -Force
    Copy-Item -LiteralPath $baseRuntimeConfig -Destination (Join-Path $synthPublish "Syrtis.App.runtimeconfig.json") -Force
    Copy-Item -LiteralPath $baseLibDll -Destination (Join-Path $synthPublish "TokenBar.Core.dll") -Force
    Copy-Item -LiteralPath $baseLibDll -Destination (Join-Path $synthPublish "TokenBar.Interop.dll") -Force
    Copy-Item -LiteralPath $baseLibDll -Destination (Join-Path $synthPublish "tb_core_ffi.dll") -Force
    Copy-Item -LiteralPath $baseLibDll -Destination (Join-Path $synthPublish "ThirdPartyUnsigned.dll") -Force
    Copy-Item -LiteralPath $vendorUnitDll -Destination (Join-Path $synthPublish "VendorSigned.dll") -Force

    Write-SyntheticEvidenceJson `
        -ArtifactDir $synthArtifactDir `
        -ProductName $contract.ProductName `
        -SemanticVersion $contract.SemanticVersion `
        -Rid "win-x64" `
        -DeploymentMode "Full" `
        -GitSha $testGitSha

    $pkgOut = Join-Path $scratch "pkg-out-signed"
    & $packageScript `
        -Rid "win-x64" `
        -OutputRoot $pkgOut `
        -DeploymentMode "Full" `
        -ExistingAppArtifactRoot $synthArtifactParent `
        -ExpectedGitSha $testGitSha `
        -SkipToolRestore `
        -SkipInstallerRestore `
        -RequireSigned `
        -SignProvider "SignToolCertStore" `
        -ExpectedCertSha1 $certAThumb `
        -TsaUrls $testTsas

    $releasesDir = Join-Path $pkgOut "releases"
    $innerShaFile = Join-Path $pkgOut "inner-setup.sha256"
    $vpkTmpDir = Join-Path $pkgOut "vpk-tmp"
    $stagedDir = Join-Path $pkgOut "staged-publish"

    if (-not (Test-Path -LiteralPath $innerShaFile -PathType Leaf)) {
        throw "Test 3: inner-setup.sha256 missing under OutputRoot."
    }
    if (Test-Path -LiteralPath (Join-Path $releasesDir "inner-setup.sha256")) {
        throw "Test 3: inner-setup.sha256 must be strictly outside releases/."
    }
    if (-not (Test-Path -LiteralPath $vpkTmpDir -PathType Container)) {
        throw "Test 3: vpk-tmp directory was not created under OutputRoot."
    }

    # Original input artifact must remain untouched/unsigned
    if (Test-HasEmbeddedPeCertificateTable -FilePath (Join-Path $synthPublish "Syrtis.App.exe")) {
        throw "Test 3: ExistingAppArtifactRoot input Syrtis.App.exe was mutated (expected read-only staging)."
    }

    # Layer 1a preserved Cert B on VendorSigned.dll and signed ThirdPartyUnsigned.dll + first-party with Cert A
    $stagedVendorSig = Get-AuthenticodeSignature -LiteralPath (Join-Path $stagedDir "VendorSigned.dll")
    if ($null -eq $stagedVendorSig -or $stagedVendorSig.SignerCertificate.Thumbprint -ine $certBThumb) {
        throw "Test 3: Layer 1a did not preserve Cert B signature on VendorSigned.dll."
    }
    Assert-AuthenticodeSignedFile -FilePath (Join-Path $stagedDir "ThirdPartyUnsigned.dll") -ExpectedCertSha1 $certAThumb -Label "staged ThirdPartyUnsigned.dll"
    foreach ($fp in (Get-FirstPartyBinaryNames)) {
        Assert-AuthenticodeSignedFile -FilePath (Join-Path $stagedDir $fp) -ExpectedCertSha1 $certAThumb -Label "staged $fp"
    }

    # Standalone zero-secret post-pack verifier + package evidence
    $pkgEvidencePath = Join-Path $pkgOut "package-evidence.json"
    & $verifyScript `
        -ReleasesRoot $releasesDir `
        -Rid "win-x64" `
        -DeploymentMode "Full" `
        -ExpectedCertSha1 $certAThumb `
        -InnerSetupSha256Path $innerShaFile `
        -PackageEvidenceOutputJson $pkgEvidencePath

    if (-not (Test-Path -LiteralPath $pkgEvidencePath -PathType Leaf)) {
        throw "Test 3: verify-signed-release.ps1 did not emit package-evidence.json."
    }
    $pkgEvidenceDoc = Get-Content -LiteralPath $pkgEvidencePath -Raw | ConvertFrom-Json
    if ($pkgEvidenceDoc.channel -cne "win-x64") {
        throw "Test 3: package-evidence.json channel mismatch: $($pkgEvidenceDoc.channel)"
    }
    Write-Output "PASS Test 3: end-to-end 3-layer signed package-velopack.ps1 + standalone verify-signed-release.ps1"

    # -------------------------------------------------------------------------
    # Test 4: PEReader extraction & hash verification on real signed Syrtis.Installer.exe
    # -------------------------------------------------------------------------
    $outerSetupPath = Join-Path $releasesDir "Nyanako.Syrtis-win-x64-Setup.exe"
    $expectedInnerSha = (Get-Content -LiteralPath $innerShaFile -Raw).Trim()
    $readBackSha = Get-EmbeddedPayloadSha256 -PePath $outerSetupPath
    if ($readBackSha -ine $expectedInnerSha) {
        throw "Test 4: PEReader SHA-256 ($readBackSha) did not match inner-setup.sha256 ($expectedInnerSha)."
    }

    $exportedInnerPath = Join-Path $scratch "exported-inner-setup.exe"
    $exportInfo = Export-EmbeddedPayloadResource -PePath $outerSetupPath -DestinationPath $exportedInnerPath -Force
    if ($exportInfo.Sha256 -ine $expectedInnerSha) {
        throw "Test 4: Export-EmbeddedPayloadResource SHA-256 mismatch."
    }
    Assert-AuthenticodeSignedFile -FilePath $exportedInnerPath -ExpectedCertSha1 $certAThumb -Label "exported inner Setup.exe"

    # Missing resource fails closed
    Assert-Throws -Label "Test 4: missing embedded payload resource" -MustContain "does not contain embedded payload resource" -Script {
        Get-EmbeddedPayloadSha256 -PePath $baseAppDll
    }

    # Wrong expected inner SHA-256 fails closed
    $wrongSha = "0" * 64
    Assert-Throws -Label "Test 4: mismatched ExpectedInnerSetupSha256" -MustContain "Inner Setup.exe SHA-256 mismatch" -Script {
        & $verifyScript `
            -ReleasesRoot $releasesDir `
            -Rid "win-x64" `
            -DeploymentMode "Full" `
            -ExpectedCertSha1 $certAThumb `
            -ExpectedInnerSetupSha256 $wrongSha
    }

    # Missing both inner hash inputs fails closed
    Assert-Throws -Label "Test 4: verify-signed-release requires inner hash" -MustContain "Specify exactly one" -Script {
        & $verifyScript `
            -ReleasesRoot $releasesDir `
            -Rid "win-x64" `
            -DeploymentMode "Full" `
            -ExpectedCertSha1 $certAThumb
    }

    # Tampered embedded payload byte changes PEReader hash
    $tamperedOuter = Join-Path $scratch "tampered-outer-setup.exe"
    Copy-Item -LiteralPath $outerSetupPath -Destination $tamperedOuter -Force
    $span = Get-EmbeddedResourceBytesInfo -PePath $tamperedOuter
    $outerBytes = [System.IO.File]::ReadAllBytes($tamperedOuter)
    $outerBytes[$span.DataFileOffset] = [byte]($outerBytes[$span.DataFileOffset] -bxor 0xFF)
    [System.IO.File]::WriteAllBytes($tamperedOuter, $outerBytes)
    $tamperedPayloadSha = Get-EmbeddedPayloadSha256 -PePath $tamperedOuter
    if ($tamperedPayloadSha -ieq $expectedInnerSha) {
        throw "Test 4: PEReader failed to detect 1-byte embedded payload tamper."
    }
    Write-Output "PASS Test 4: PEReader payload hash, extraction, missing-resource, and tamper detection"

    # -------------------------------------------------------------------------
    # Test 6: evidence.json rid/PE-arch swap, ExpectedGitSha, inventory, & 5-binary pre-check
    # -------------------------------------------------------------------------
    # 6a: PE architecture mismatch (evidence claims win-arm64, PEs are 0x8664)
    $archSwapDir = Join-Path $scratch "neg-arch-swap"
    $archSwapPublish = Join-Path $archSwapDir "publish"
    Copy-Item -LiteralPath $synthPublish -Destination $archSwapPublish -Recurse -Force
    Write-SyntheticEvidenceJson `
        -ArtifactDir $archSwapDir `
        -ProductName $contract.ProductName `
        -SemanticVersion $contract.SemanticVersion `
        -Rid "win-arm64" `
        -DeploymentMode "Full" `
        -GitSha $testGitSha
    Assert-Throws -Label "Test 6a: PE arch swap (x64 binary claimed as win-arm64)" -MustContain "PE machine architecture mismatch" -Script {
        & $packageScript `
            -Rid "win-arm64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-arch-swap") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $archSwapDir `
            -ExpectedGitSha $testGitSha `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    # 6b: evidence.rid mismatch (win-x64 evidence requested as win-arm64)
    Assert-Throws -Label "Test 6b: evidence.rid mismatch" -MustContain "evidence.rid mismatch" -Script {
        & $packageScript `
            -Rid "win-arm64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-rid-mismatch") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $synthArtifactDir `
            -ExpectedGitSha $testGitSha `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    # 6c: missing ExpectedGitSha with ExistingAppArtifactRoot + RequireSigned
    Assert-Throws -Label "Test 6c: missing ExpectedGitSha" -MustContain "ExpectedGitSha" -Script {
        & $packageScript `
            -Rid "win-x64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-no-gitsha") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $synthArtifactParent `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    # 6d: mismatched ExpectedGitSha
    $wrongGitSha = "fedcba9876543210fedcba9876543210fedcba98"
    Assert-Throws -Label "Test 6d: mismatched ExpectedGitSha" -MustContain "gitSha mismatch" -Script {
        & $packageScript `
            -Rid "win-x64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-wrong-gitsha") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $synthArtifactParent `
            -ExpectedGitSha $wrongGitSha `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    # 6e: extra unlisted file in publish/ rejected by 1:1 inventory check
    $extraFileDir = Join-Path $scratch "neg-extra-file"
    Copy-Item -LiteralPath $synthArtifactDir -Destination $extraFileDir -Recurse -Force
    Set-Content -LiteralPath (Join-Path $extraFileDir "publish\unlisted.dll") -Value "extra" -Encoding ascii
    Assert-Throws -Label "Test 6e: extra unlisted file in publish" -MustContain "unexpected file not listed" -Script {
        & $packageScript `
            -Rid "win-x64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-extra-file") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $extraFileDir `
            -ExpectedGitSha $testGitSha `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    # 6f: pre-signed first-party binary fails 5-first-party-binary unsigned pre-check
    $presignedDir = Join-Path $scratch "neg-presigned-fp"
    Copy-Item -LiteralPath $synthArtifactDir -Destination $presignedDir -Recurse -Force
    Copy-Item -LiteralPath $mandatoryCertBDll -Destination (Join-Path $presignedDir "publish\Syrtis.App.dll") -Force
    Write-SyntheticEvidenceJson `
        -ArtifactDir $presignedDir `
        -ProductName $contract.ProductName `
        -SemanticVersion $contract.SemanticVersion `
        -Rid "win-x64" `
        -DeploymentMode "Full" `
        -GitSha $testGitSha
    Assert-Throws -Label "Test 6f: pre-signed first-party binary rejected" -MustContain "must be unsigned before Layer 1a signing" -Script {
        & $packageScript `
            -Rid "win-x64" `
            -OutputRoot (Join-Path $scratch "pkg-neg-presigned-fp") `
            -DeploymentMode "Full" `
            -ExistingAppArtifactRoot $presignedDir `
            -ExpectedGitSha $testGitSha `
            -SkipToolRestore `
            -SkipInstallerRestore `
            -RequireSigned `
            -SignProvider "SignToolCertStore" `
            -ExpectedCertSha1 $certAThumb `
            -TsaUrls $testTsas
    }

    Write-Output "PASS Test 6: evidence.json rid/PE-arch swap, ExpectedGitSha, inventory, and 5-binary unsigned pre-check"
    Write-Output "PASS ALL Authenticode signing and verification self-tests"
    exit 0
}
finally {
    foreach ($rp in $reparseCleanups) {
        if (Test-Path -LiteralPath $rp) {
            try {
                $it = Get-Item -LiteralPath $rp -Force
                if ($it.PSIsContainer) {
                    [System.IO.Directory]::Delete($rp)
                }
                else {
                    [System.IO.File]::Delete($rp)
                }
            }
            catch {
                # Best-effort cleanup before recursive temp removal
            }
        }
    }
    foreach ($tp in $createdThumbprints) {
        Remove-CertByThumbprintFromStore `
            -Thumbprint $tp `
            -StoreName ([System.Security.Cryptography.X509Certificates.StoreName]::My) `
            -StoreLocation ([System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
        Remove-CertByThumbprintFromStore `
            -Thumbprint $tp `
            -StoreName ([System.Security.Cryptography.X509Certificates.StoreName]::Root) `
            -StoreLocation ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    }
    if (Test-Path -LiteralPath $scratch) {
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
}
