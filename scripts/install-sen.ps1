<#
.SYNOPSIS
    Trình cài đặt và cập nhật `sen.exe` an toàn cho Windows (không cần quyền Quản trị viên / UAC).
.DESCRIPTION
    Mặc định tải bản dựng sẵn từ GitLab Releases (kho chính developer.fs.0110/Sen-VN) kèm checksums.txt. Dùng `-FromClone <thư mục clone>`
    (setup.cmd tự truyền) để biên dịch `sen.exe` bằng Go vào `<clone>\.cache\bin` và liên kết plugin Antigravity từ chính bản clone đó.
    Cài đặt hoặc cập nhật (`-Update`) `sen.exe` vào `%LOCALAPPDATA%\Programs\sen\bin`, xác thực chữ ký SHA-256,
    chặn giao thức HTTP không mã hóa, cập nhật User PATH, hợp nhất Antigravity Lifecycle Hooks vào `~/.gemini/config/hooks.json`
    (giữ nguyên các hook khác của người dùng, bật/tắt qua `-ConfigureHooks:$true/$false`), và tùy chọn khởi tạo không gian làm việc (`-Workspace`).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [Alias("Source")]
    [string]$BinarySource = "",

    [Parameter(Mandatory = $false)]
    [string]$FromClone = "",

    [Parameter(Mandatory = $false)]
    [string]$Repo = "developer.fs.0110/Sen-VN",

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSha256 = "",

    [Parameter(Mandatory = $false)]
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\sen\bin"),

    [Parameter(Mandatory = $false)]
    [string]$Workspace = "",

    [Parameter(Mandatory = $false)]
    [switch]$InitWorkspaceLayout,

    [Parameter(Mandatory = $false)]
    [string]$Packs = "",

    [Parameter(Mandatory = $false)]
    [switch]$SkipCompanions,

    [Parameter(Mandatory = $false)]
    [switch]$Update,

    [Parameter(Mandatory = $false)]
    [switch]$SkipUserPath,

    [Parameter(Mandatory = $false)]
    [bool]$ConfigureHooks = $true,

    [Parameter(Mandatory = $false)]
    [string]$HooksConfigPath = (Join-Path $HOME ".gemini\config\hooks.json")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# Hợp nhất khóa "sen-vn" vào tệp hooks.json của Antigravity mà không ghi đè các khóa hook khác sẵn có.
function Merge-SenAntigravityHooks {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$ExePath
    )
    $parentDir = Split-Path -Parent $ConfigPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir))) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    $rootObj = [ordered]@{}
    if (Test-Path -LiteralPath $ConfigPath) {
        $rawJson = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrWhiteSpace($rawJson)) {
            $parsed = $rawJson | ConvertFrom-Json
            foreach ($prop in $parsed.PSObject.Properties) {
                if ($prop.Name -ne "sen-mvp") {
                    $rootObj[$prop.Name] = $prop.Value
                }
            }
        }
    }
    $cmdExe = $ExePath
    if ($cmdExe -match '\s') {
        try {
            $fso = New-Object -ComObject Scripting.FileSystemObject
            $short = $fso.GetFile($cmdExe).ShortPath
            if (-not [string]::IsNullOrWhiteSpace($short) -and $short -notmatch '\s') {
                $cmdExe = $short
            }
            else {
                $cmdExe = '"' + $cmdExe + '"'
            }
        }
        catch {
            $cmdExe = '"' + $cmdExe + '"'
        }
    }
    $rootObj["sen-vn"] = [ordered]@{
        SessionStart  = @(@{ type = "command"; command = "$cmdExe brief --hook SessionStart" })
        PreInvocation = @(@{ type = "command"; command = "$cmdExe brief --hook PreInvocation" })
        PreToolUse    = @(@{
                matcher = "*"
                hooks   = @(@{ type = "command"; command = "$cmdExe brief --hook PreToolUse" })
            })
        Stop          = @(@{ type = "command"; command = "$cmdExe brief --hook Stop" })
    }
    $jsonText = ($rootObj | ConvertTo-Json -Depth 10) + "`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ConfigPath, $jsonText, $utf8NoBom)
    Write-Host "Registered Antigravity lifecycle hooks ('sen-vn') in: $ConfigPath"
}

# Từ chối đường dẫn trong bản clone nếu nó là reparse point (junction/symlink) hoặc chủ sở hữu không phải người dùng hiện tại
# (hay nhóm Administrators). Quyền ghi rộng (Everyone/Authenticated Users/Users) chỉ cảnh báo: ổ đĩa phụ trên Windows cấp sẵn quyền đó.
function Assert-SenTrustedClonePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "-FromClone: $Path is a junction or symbolic link; refusing to build or link it."
    }
    # Đọc ACL bằng .NET trực tiếp (không dùng Get-Acl): Windows PowerShell 5.1 gọi từ pwsh có thể không nạp được module Security.
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
    $acl = if ($item -is [System.IO.DirectoryInfo]) {
        New-Object System.Security.AccessControl.DirectorySecurity($item.FullName, $sections)
    } else {
        New-Object System.Security.AccessControl.FileSecurity($item.FullName, $sections)
    }
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $admins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    if (($owner -ne $me) -and ($owner -ne $admins)) {
        throw "-FromClone: $Path is owned by $owner, not by the current user; refusing to build or link it."
    }
    $broad = @("S-1-1-0", "S-1-5-11", "S-1-5-32-545")
    $writeBits = [System.Security.AccessControl.FileSystemRights]::WriteData -bor [System.Security.AccessControl.FileSystemRights]::AppendData
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if (($rule.AccessControlType -eq "Allow") -and ($broad -contains $rule.IdentityReference.Value) -and (($rule.FileSystemRights -band $writeBits) -ne 0)) {
            Write-Warning "-FromClone: other local users can write to $Path ($($rule.IdentityReference.Value)). Only build from a clone that nobody else can change."
            return
        }
    }
}

# Chỉ build từ mã nguồn và liên kết plugin khi người dùng tự chỉ ra bản clone bằng -FromClone <thư mục> (setup.cmd tự truyền).
# Script không bao giờ tự đoán bản clone từ vị trí của chính nó: mọi cách đoán đều bị đánh lừa được.
# Không có cờ thì luôn tải bản phát hành kèm kiểm SHA-256. Không dùng sen.exe ở gốc repo và không tái dùng .cache\bin\sen.exe có sẵn.
$explicitSource = $PSBoundParameters.ContainsKey("BinarySource") -and (-not [string]::IsNullOrWhiteSpace($BinarySource))
$verifiedCloneRoot = $null
if (-not [string]::IsNullOrWhiteSpace($FromClone)) {
    # Bước 1: không cho trộn với các nguồn khác để tránh mơ hồ về bản nào được cài.
    if ($explicitSource -or $Update -or $PSBoundParameters.ContainsKey("Repo")) {
        throw "-FromClone cannot be combined with -BinarySource, -Update or -Repo."
    }
    # Bước 2: phân giải đường dẫn thật rồi kiểm module, reparse point và chủ sở hữu.
    if (-not (Test-Path -LiteralPath $FromClone -PathType Container)) {
        throw "-FromClone: folder not found: $FromClone"
    }
    $cloneRoot = (Resolve-Path -LiteralPath $FromClone).ProviderPath
    $goMod = Join-Path $cloneRoot "go.mod"
    $isSenClone = (Test-Path -LiteralPath $goMod -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $cloneRoot "cmd\sen") -PathType Container) -and
        ($null -ne (Select-String -LiteralPath $goMod -Pattern '^module\s+github\.com/developerfs0110/Sen-VN\s*$' -CaseSensitive))
    if (-not $isSenClone) {
        throw "-FromClone: $cloneRoot is not a Sen-VN clone (go.mod must declare the Sen-VN Go module and cmd\sen must exist)."
    }
    foreach ($rel in @("", "go.mod", "cmd", "cmd\sen", "plugin.json", "hooks.json")) {
        $p = if ($rel -eq "") { $cloneRoot } else { Join-Path $cloneRoot $rel }
        if (Test-Path -LiteralPath $p) {
            Assert-SenTrustedClonePath -Path $p
        }
    }
    # Bước 3: tìm go.exe theo đường dẫn tuyệt đối trước khi vào thư mục clone.
    $goCmd = Get-Command go -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $goCmd) {
        throw "-FromClone needs Go on PATH to build sen.exe from source."
    }
    $cachedExe = Join-Path $cloneRoot ".cache\bin\sen.exe"
    # Bước 4: build vào .cache\bin.
    Write-Host "Building sen.exe from source into $cachedExe ..."
    New-Item -ItemType Directory -Path (Split-Path -Parent $cachedExe) -Force | Out-Null
    $previousCgo = $env:CGO_ENABLED
    $previousGoWork = $env:GOWORK
    $previousGoFlags = $env:GOFLAGS
    Push-Location -LiteralPath $cloneRoot
    try {
        # GOWORK=off và -mod=readonly: không để go.work hay GOFLAGS bên ngoài thay thế mã phụ thuộc khi build.
        $env:CGO_ENABLED = "0"
        $env:GOWORK = "off"
        $env:GOFLAGS = "-mod=readonly"
        & $goCmd.Source build -trimpath -ldflags="-s -w" -o $cachedExe ./cmd/sen
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed with exit code $LASTEXITCODE; not installing a stale binary."
        }
    }
    finally {
        $env:CGO_ENABLED = $previousCgo
        $env:GOWORK = $previousGoWork
        $env:GOFLAGS = $previousGoFlags
        Pop-Location
    }
    $BinarySource = $cachedExe
    $explicitSource = $true
    $verifiedCloneRoot = $cloneRoot
}

# Chặn tuyệt đối kết nối HTTP thuần và đường dẫn HTTPS trực tiếp thiếu mã băm đối chứng.
if ($explicitSource -and $BinarySource -match '^http://') {
    throw "Insecure HTTP URL is forbidden for BinarySource ($BinarySource); use https:// with -ExpectedSha256."
}
if ($explicitSource -and $BinarySource -match '^https://' -and [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
    throw "-ExpectedSha256 is required when downloading sen.exe from a remote HTTPS URL ($BinarySource)."
}

if (-not (Test-Path -Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$targetExe = Join-Path $InstallDir "sen.exe"
$tempDownload = $null
$tempChecksums = $null

try {
    if (-not $explicitSource) {
        # Tải tự động checksums.txt và gói thực thi kiến trúc tương ứng từ bản phát hành mới nhất trên GitLab (cần kho công khai và release có gắn tệp).
        $arch = if ($env:PROCESSOR_ARCHITECTURE -match 'ARM64') { "arm64" } else { "amd64" }
        $assetName = "sen-windows-$arch.exe"
        $baseUrl = "https://gitlab.com/$Repo/-/releases/permalink/latest/downloads"
        $tempChecksums = Join-Path ([System.IO.Path]::GetTempPath()) ("sen-checksums-" + [guid]::NewGuid().ToString("N") + ".txt")
        $tempDownload = Join-Path ([System.IO.Path]::GetTempPath()) ("sen-download-" + [guid]::NewGuid().ToString("N") + ".exe")
        Write-Host "Fetching $baseUrl/checksums.txt and $assetName ..."
        Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -OutFile $tempChecksums -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/$assetName" -OutFile $tempDownload -UseBasicParsing
        foreach ($line in (Get-Content -LiteralPath $tempChecksums)) {
            if ($line -match "^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($assetName))$") {
                $ExpectedSha256 = $Matches[1]
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($ExpectedSha256)) {
            throw "Could not find SHA-256 entry for $assetName in checksums.txt."
        }
        $sourceFile = $tempDownload
    }
    elseif ($BinarySource -match '^https://') {
        $tempDownload = Join-Path ([System.IO.Path]::GetTempPath()) ("sen-download-" + [guid]::NewGuid().ToString("N") + ".exe")
        Write-Host "Downloading sen.exe from $BinarySource ..."
        Invoke-WebRequest -Uri $BinarySource -OutFile $tempDownload -UseBasicParsing
        $sourceFile = $tempDownload
    }
    else {
        $sourceFile = (Resolve-Path -Path $BinarySource -ErrorAction Stop).Path
        if ([string]::IsNullOrWhiteSpace($ExpectedSha256) -and (Test-Path -LiteralPath "$sourceFile.sha256")) {
            $ExpectedSha256 = (((Get-Content -LiteralPath "$sourceFile.sha256" -Raw).Trim()) -split '\s+')[0]
        }
    }

    # Kiểm chứng mã băm SHA-256 trước khi sao chép tệp vào thư mục đích (dùng .NET SHA256 trực tiếp để không phụ thuộc module Get-FileHash).
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($sourceFile)
        try {
            $hashBytes = $sha.ComputeHash($fs)
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
    $actualHash = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $wantHash = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($actualHash -ne $wantHash) {
            throw "SHA-256 verification FAILED! Expected $wantHash, got $actualHash."
        }
        Write-Host "SHA-256 verified: $actualHash"
    }
    else {
        Write-Host "Computed SHA-256: $actualHash"
    }

    Copy-Item -LiteralPath $sourceFile -Destination $targetExe -Force
    Unblock-File -LiteralPath $targetExe -ErrorAction SilentlyContinue

    # Bổ sung thư mục cài đặt vào biến PATH cấp độ User nếu chưa tồn tại.
    if (-not $SkipUserPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $entries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        $present = $false
        foreach ($e in $entries) {
            if ($e.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) { $present = $true; break }
        }
        if (-not $present) {
            [Environment]::SetEnvironmentVariable("Path", (($entries + $InstallDir) -join ';'), "User")
            Write-Host "Added $InstallDir to User PATH."
        }
    }
    Write-Host "Installed sen.exe successfully at: $targetExe"

    # Hợp nhất Antigravity Lifecycle Hooks vào ~/.gemini/config/hooks.json khi được bật (-ConfigureHooks:$true).
    if ($ConfigureHooks -and (-not [string]::IsNullOrWhiteSpace($HooksConfigPath))) {
        Merge-SenAntigravityHooks -ConfigPath $HooksConfigPath -ExePath $targetExe
    }

    # Liên kết plugin Sen-VN toàn cục vào Antigravity (~/.gemini/config/plugins/sen-vn) chỉ khi đã build từ -FromClone.
    # Junction cũ trỏ sang thư mục khác (ví dụ do bản cài đặt cũ tạo) bị thay; một thư mục thật ở đó thì giữ nguyên và cảnh báo.
    $localRepoRoot = $verifiedCloneRoot
    if (($null -ne $localRepoRoot) -and (Test-Path -LiteralPath (Join-Path $localRepoRoot "plugin.json"))) {
        $globalPluginDir = Join-Path $HOME ".gemini\config\plugins\sen-vn"
        $pluginsParent = Split-Path -Parent $globalPluginDir
        if (-not (Test-Path -LiteralPath $pluginsParent)) {
            New-Item -ItemType Directory -Path $pluginsParent -Force | Out-Null
        }
        $existing = Get-Item -LiteralPath $globalPluginDir -Force -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $currentTarget = [string](@($existing.Target)[0])
                $currentTarget = ($currentTarget -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', '').TrimEnd('\')
                if (-not [string]::Equals($currentTarget, $localRepoRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
                    Write-Warning "$globalPluginDir pointed to '$currentTarget'; relinking it to $localRepoRoot."
                    [System.IO.Directory]::Delete($globalPluginDir)
                }
            }
            else {
                Write-Warning "$globalPluginDir exists and is not a link; left untouched. Check what it contains."
            }
        }
        if ($null -eq (Get-Item -LiteralPath $globalPluginDir -Force -ErrorAction SilentlyContinue)) {
            try {
                New-Item -ItemType Junction -Path $globalPluginDir -Target $localRepoRoot -Force | Out-Null
                Write-Host "Linked Sen-VN plugin into Antigravity global plugins: $globalPluginDir"
            } catch {
                Write-Host "Note: Could not create junction for global plugin ($($_.Exception.Message))"
            }
        }
    }

    # Khởi tạo hoặc cập nhật ngay không gian làm việc và gói kỹ năng nếu truyền tham số -Workspace.
    if (-not [string]::IsNullOrWhiteSpace($Workspace)) {
        if (-not (Test-Path -LiteralPath $Workspace)) {
            New-Item -ItemType Directory -Path $Workspace -Force | Out-Null
        }
        $wsPath = (Resolve-Path -LiteralPath $Workspace).Path
        $initArgs = @("init")
        if ($InitWorkspaceLayout) {
            $initArgs += "--workspace-layout"
            if (-not $SkipCompanions) { $initArgs += "--install-companions" }
            if (-not [string]::IsNullOrWhiteSpace($Packs)) { $initArgs += @("--packs", $Packs) }
        }
        elseif ($Update -and (Test-Path -LiteralPath (Join-Path $wsPath ".sen\state.db")) -and [string]::IsNullOrWhiteSpace($Packs)) {
            $initArgs += "--update"
        }
        else {
            if (-not $SkipCompanions) { $initArgs += "--install-companions" }
            if (-not [string]::IsNullOrWhiteSpace($Packs)) { $initArgs += @("--packs", $Packs) }
            if ($Update) { $initArgs += "--update" }
        }
        Push-Location -LiteralPath $wsPath
        try {
            & $targetExe @initArgs
            if ($LASTEXITCODE -ne 0) {
                throw "Workspace command 'sen $($initArgs -join ' ')' failed with exit code $LASTEXITCODE."
            }
        }
        finally {
            Pop-Location
        }
    }
}
finally {
    if ($null -ne $tempDownload -and (Test-Path -LiteralPath $tempDownload)) { Remove-Item -LiteralPath $tempDownload -Force -ErrorAction SilentlyContinue }
    if ($null -ne $tempChecksums -and (Test-Path -LiteralPath $tempChecksums)) { Remove-Item -LiteralPath $tempChecksums -Force -ErrorAction SilentlyContinue }
}
