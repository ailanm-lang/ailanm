$ErrorActionPreference = "Stop"

$Repo = "ailanm-lang/ailanm"
$BinName = "ailanm.exe"
$InstallDir = if ($env:AILANM_INSTALL_DIR) { $env:AILANM_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\ailanm\bin" }
$Version = if ($env:AILANM_VERSION) { $env:AILANM_VERSION } else { "latest" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($Arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "Unsupported Windows architecture: $Arch (x64 required)"
}

$Archive = "ailanm-x86_64-pc-windows-msvc.zip"
if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    if (-not $Version.StartsWith("v")) { $Version = "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ailanm-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "[INFO] Downloading AILanm ($Version) for Windows x64..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        $Parts = $Line.Trim() -split "\s+"
        if ($Parts.Length -ge 2 -and $Parts[1].TrimStart("*") -eq $Archive) {
            $Expected = $Parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) { throw "Checksum for $Archive not found in SHA256SUMS.txt" }

    $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) { throw "SHA256 mismatch! expected=$Expected actual=$Actual" }
    Write-Host "[OK] SHA256 verified ($Actual)."

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $TmpDir $BinName) -Destination (Join-Path $InstallDir $BinName) -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = if ([string]::IsNullOrWhiteSpace($UserPath)) { @() } else { $UserPath -split ';' | ForEach-Object { $_.TrimEnd('\') } }
    if ($PathEntries -notcontains $InstallDir.TrimEnd('\')) {
        $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "[OK] Added $InstallDir to user PATH."
    }

    Write-Host "[OK] Installed AILanm to $(Join-Path $InstallDir $BinName)"
    & (Join-Path $InstallDir $BinName) --version
} finally {
    if (Test-Path $TmpDir) { Remove-Item -Recurse -Force $TmpDir }
}
