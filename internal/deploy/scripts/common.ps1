# Shared helpers prepended to every Certsmith deploy script.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Opt([string]$Name, [string]$Default = '') {
    $v = [Environment]::GetEnvironmentVariable("CERTSMITH_OPT_$($Name.ToUpper())")
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim()
}

function Test-Opt([string]$Name, [bool]$Default = $false) {
    $v = Get-Opt $Name ''
    if ($v -eq '') { return $Default }
    return @('1', 'true', 'yes', 'on') -contains $v.ToLower()
}

# Imports the PFX into Cert:\LocalMachine\<Store> unless already present.
function Import-CertsmithCert([string]$Store = 'My') {
    $thumb = $env:CERTSMITH_THUMBPRINT
    $path = "Cert:\LocalMachine\$Store\$thumb"
    if (Test-Path $path) {
        Write-Host "Certificate $thumb already in LocalMachine\$Store"
        return Get-Item $path
    }
    $pfxPass = ConvertTo-SecureString $env:CERTSMITH_PFX_PASSWORD -AsPlainText -Force
    $exportable = Test-Opt 'exportable' $false
    if ($exportable) {
        $c = Import-PfxCertificate -FilePath $env:CERTSMITH_PFX_PATH -CertStoreLocation "Cert:\LocalMachine\$Store" -Password $pfxPass -Exportable
    } else {
        $c = Import-PfxCertificate -FilePath $env:CERTSMITH_PFX_PATH -CertStoreLocation "Cert:\LocalMachine\$Store" -Password $pfxPass
    }
    $c.FriendlyName = "$($env:CERTSMITH_PRIMARY_DOMAIN) (Certsmith, expires $($env:CERTSMITH_NOT_AFTER.Substring(0,10)))"
    Write-Host "Imported certificate $thumb into LocalMachine\$Store"
    return $c
}

# Grants an account read access to the certificate's private key file.
function Grant-CertsmithKeyRead($Cert, [string]$Account) {
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    if ($null -eq $key) {
        $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Cert)
    }
    $file = $null
    if ($key -is [System.Security.Cryptography.RSACng] -or $key -is [System.Security.Cryptography.ECDsaCng]) {
        $name = $key.Key.UniqueName
        $file = Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" $name
        if (-not (Test-Path $file)) { $file = Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $name }
    } elseif ($null -ne $Cert.PrivateKey -and $Cert.PrivateKey.CspKeyContainerInfo) {
        $file = Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $Cert.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName
    }
    if (-not $file -or -not (Test-Path $file)) {
        Write-Warning "Could not locate private key file to grant $Account access"
        return
    }
    $acl = Get-Acl $file
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($Account, 'Read', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl $file $acl
    Write-Host "Granted $Account read access to the private key"
}

function Remove-CertsmithPrevious([string]$Store = 'My') {
    $prev = $env:CERTSMITH_PREV_THUMBPRINT
    if ([string]::IsNullOrWhiteSpace($prev) -or $prev -eq $env:CERTSMITH_THUMBPRINT) { return }
    $p = "Cert:\LocalMachine\$Store\$prev"
    if (Test-Path $p) {
        Remove-Item $p
        Write-Host "Removed previous certificate $prev from LocalMachine\$Store"
    }
}
