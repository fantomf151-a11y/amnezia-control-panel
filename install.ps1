param(
    [string]$InstallDir = "",
    [switch]$NoLaunch,
    [switch]$UpdateOnly
)

$ErrorActionPreference = "Stop"
$RepoUrl = "https://github.com/fantomf151-a11y/amnezia-control-panel.git"
$ZipUrl = "https://github.com/fantomf151-a11y/amnezia-control-panel/archive/refs/heads/main.zip"
$AppName = "Amnezia Panel"

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "[*] $Text" -ForegroundColor Cyan
}

function Write-Ok([string]$Text) {
    Write-Host "[OK] $Text" -ForegroundColor Green
}

function Write-Warn([string]$Text) {
    Write-Host "[!] $Text" -ForegroundColor Yellow
}

function Write-Err([string]$Text) {
    Write-Host "[ERROR] $Text" -ForegroundColor Red
}

function Test-AppDir([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return (Test-Path (Join-Path $Path "app.py")) -and (Test-Path (Join-Path $Path "requirements.txt"))
}

function Find-Git {
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallbacks = @(
        "C:\Program Files\Git\cmd\git.exe",
        "C:\Program Files (x86)\Git\cmd\git.exe",
        "$env:LOCALAPPDATA\Programs\Git\cmd\git.exe"
    )
    foreach ($p in $fallbacks) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

function Test-PythonCandidate([string]$Exe, [string[]]$PrefixArgs) {
    if ([string]::IsNullOrWhiteSpace($Exe)) { return $false }
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "SilentlyContinue"
        $allArgs = @()
        if ($PrefixArgs) { $allArgs += $PrefixArgs }
        $allArgs += @("-c", "import sys, venv; print('ACP_PY_OK' if sys.version_info >= (3,10) else 'NO')")
        $out = (& $Exe @allArgs 2>$null | Out-String).Trim()
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        return ($code -eq 0 -and $out -eq "ACP_PY_OK")
    } catch {
        return $false
    }
}

function Find-Python310 {
    # Prefer direct real python.exe installations first (fast, avoids Store stubs)
    $searchSpecs = @(
        @{ Root = "$env:LOCALAPPDATA\Programs\Python"; Filter = "Python3*" },
        @{ Root = "$env:LOCALAPPDATA\Python";          Filter = "pythoncore-3*" },
        @{ Root = "C:\Program Files";                  Filter = "Python3*" },
        @{ Root = "C:\";                               Filter = "Python3*" }
    )
    $found = @()
    foreach ($spec in $searchSpecs) {
        if (Test-Path $spec.Root) {
            $dirs = Get-ChildItem -Path $spec.Root -Directory -Filter $spec.Filter -ErrorAction SilentlyContinue
            foreach ($d in $dirs) {
                $exe = Join-Path $d.FullName "python.exe"
                if (Test-Path $exe) { $found += $exe }
            }
        }
    }
    $found = $found | Sort-Object -Descending -Unique
    foreach ($exe in $found) {
        if (Test-PythonCandidate $exe @()) {
            return @{ Exe = $exe; PrefixArgs = @() }
        }
    }

    # Check PATH candidates (supports py.exe launcher & Python Install Manager)
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pyCmd -and (Test-PythonCandidate $pyCmd.Source @("-3"))) {
        return @{ Exe = $pyCmd.Source; PrefixArgs = @("-3") }
    }

    $pythonCmds = @(Get-Command python -All -ErrorAction SilentlyContinue)
    foreach ($c in $pythonCmds) {
        if ($c.Source -and (Test-PythonCandidate $c.Source @())) {
            return @{ Exe = $c.Source; PrefixArgs = @() }
        }
    }
    return $null
}

function Download-RepoZip([string]$TargetDir) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("acp_dl_" + [guid]::NewGuid().ToString("N"))
    $zipPath = Join-Path $tmpRoot "repo.zip"
    $extractPath = Join-Path $tmpRoot "extract"
    New-Item -ItemType Directory -Force -Path $extractPath | Out-Null
    try {
        Write-Host "Downloading ZIP from GitHub..." -ForegroundColor Gray
        Invoke-WebRequest -Uri $ZipUrl -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force
        $inner = Get-ChildItem -Path $extractPath -Directory | Select-Object -First 1
        if (-not $inner) {
            throw "Archive is empty or could not be extracted."
        }
        New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
        $skipNames = @("data", ".venv")
        Get-ChildItem -Path $inner.FullName -Force | ForEach-Object {
            if ($skipNames -contains $_.Name) { return }
            $dest = Join-Path $TargetDir $_.Name
            if ($_.PSIsContainer) {
                Copy-Item -Path $_.FullName -Destination $TargetDir -Recurse -Force
            } else {
                Copy-Item -Path $_.FullName -Destination $dest -Force
            }
        }
    } finally {
        if (Test-Path $tmpRoot) {
            Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host ""
Write-Host "===============================================" -ForegroundColor Blue
Write-Host "   Amnezia Control Panel - Installer / Updater " -ForegroundColor White
Write-Host "===============================================" -ForegroundColor Blue

# 1. Resolve target directory
if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    $TargetDir = $InstallDir.Trim().TrimEnd('\')
} elseif ($PSScriptRoot -and (Test-AppDir $PSScriptRoot)) {
    $TargetDir = $PSScriptRoot.TrimEnd('\')
} elseif (Test-AppDir (Get-Location).Path) {
    $TargetDir = (Get-Location).Path.TrimEnd('\')
} else {
    $TargetDir = Join-Path $HOME "AmneziaControlPanel"
}
Write-Step "Install directory: $TargetDir"

# 2. Fetch or update repository files
$hasApp = Test-Path (Join-Path $TargetDir "app.py")
if ((-not $hasApp) -or $UpdateOnly) {
    $gitExe = Find-Git
    if ((Test-Path (Join-Path $TargetDir ".git")) -and $gitExe) {
        Write-Step "Updating repository via git pull..."
        & $gitExe -C $TargetDir pull --ff-only
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "git pull returned code $LASTEXITCODE. Keeping existing local files."
        } else {
            Write-Ok "Repository updated."
        }
    } elseif ((-not $hasApp) -and $gitExe) {
        Write-Step "Cloning repository from GitHub..."
        $parent = Split-Path -Parent $TargetDir
        if ($parent -and -not (Test-Path $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        & $gitExe clone $RepoUrl $TargetDir
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "git clone failed, falling back to ZIP download..."
            Download-RepoZip $TargetDir
        }
        Write-Ok "Repository downloaded."
    } else {
        Write-Step "Downloading latest files via ZIP archive..."
        Download-RepoZip $TargetDir
        Write-Ok "Files updated (data/ and .venv/ preserved)."
    }
}

$TargetDir = (Resolve-Path $TargetDir).Path.TrimEnd('\')

if (-not (Test-AppDir $TargetDir)) {
    Write-Err "app.py or requirements.txt not found in $TargetDir"
    exit 1
}

# 3. Find or install Python 3.10+
Write-Step "Checking Python 3.10+..."
$pyInfo = Find-Python310
if (-not $pyInfo) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Warn "Python 3.10+ not found. Installing Python 3.12 via winget..."
        & $winget.Source install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
        Start-Sleep -Seconds 2
        $pyInfo = Find-Python310
    }
}
if (-not $pyInfo) {
    Write-Err "Python 3.10 or newer is required!"
    Write-Host "Download it from: https://www.python.org/downloads/" -ForegroundColor Yellow
    Write-Host "Important: check 'Add Python to PATH' during setup, then re-run this installer." -ForegroundColor Yellow
    exit 1
}

$pyVerArgs = @()
if ($pyInfo.PrefixArgs) { $pyVerArgs += $pyInfo.PrefixArgs }
$pyVerArgs += @("-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')")
$pyVer = (& $pyInfo.Exe @pyVerArgs)
Write-Ok "Found Python $pyVer ($($pyInfo.Exe))"

# 4. Create .venv & install/update dependencies
$venvDir = Join-Path $TargetDir ".venv"
$venvPy = Join-Path $venvDir "Scripts\python.exe"
$venvPyw = Join-Path $venvDir "Scripts\pythonw.exe"
$reqFile = Join-Path $TargetDir "requirements.txt"

if (-not (Test-Path $venvPy)) {
    Write-Step "Creating virtual environment (.venv)..."
    $venvArgs = @()
    if ($pyInfo.PrefixArgs) { $venvArgs += $pyInfo.PrefixArgs }
    $venvArgs += @("-m", "venv", $venvDir)
    & $pyInfo.Exe @venvArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPy)) {
        Write-Err "Failed to create virtual environment."
        exit 1
    }
    Write-Ok "Virtual environment created."
}

Write-Step "Installing / updating dependencies..."
& $venvPy -m pip install --upgrade --disable-pip-version-check -r $reqFile
if ($LASTEXITCODE -ne 0) {
    Write-Err "Failed to install packages from requirements.txt."
    exit 1
}
Write-Ok "Dependencies are up to date."

# 5. Create Desktop & Start Menu windowless shortcuts
Write-Step "Creating shortcuts (Desktop & Start Menu)..."
$ws = New-Object -ComObject WScript.Shell
$iconPath = (Join-Path $TargetDir "static\app.ico") + ",0"
$appPy = Join-Path $TargetDir "app.py"
$shortcutTargets = @(
    @{ Name = "Desktop"; Path = Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk" },
    @{ Name = "Start Menu"; Path = Join-Path ([Environment]::GetFolderPath("Programs")) "$AppName.lnk" }
)
foreach ($item in $shortcutTargets) {
    try {
        $dirName = Split-Path -Parent $item.Path
        if ($dirName -and -not (Test-Path $dirName)) {
            New-Item -ItemType Directory -Force -Path $dirName | Out-Null
        }
        $sc = $ws.CreateShortcut($item.Path)
        $sc.TargetPath = $venvPyw
        $sc.Arguments = '"' + $appPy + '"'
        $sc.WorkingDirectory = $TargetDir
        $sc.IconLocation = $iconPath
        $sc.Description = "Amnezia Control Panel"
        $sc.WindowStyle = 7
        $sc.Save()
        Write-Ok "$($item.Name) shortcut created: $($item.Path)"
    } catch {
        Write-Warn "Could not create $($item.Name) shortcut: $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "===============================================" -ForegroundColor Green
Write-Host "   Done! Amnezia Control Panel is ready.       " -ForegroundColor Green
Write-Host "   Folder:    $TargetDir" -ForegroundColor White
Write-Host "   Shortcuts: Desktop & Start Menu ($AppName)" -ForegroundColor White
Write-Host "===============================================" -ForegroundColor Green
Write-Host ""

# 6. Launch panel unless disabled
if (-not $NoLaunch -and ($env:ACP_NO_LAUNCH -ne "1")) {
    Write-Step "Launching $AppName..."
    Start-Process -FilePath $venvPyw -ArgumentList ('"' + $appPy + '"') -WorkingDirectory $TargetDir
}
