# Options:
#   site            IIS site name to bind (optional if replacePrevious is used)
#   hostname        host header for the binding (enables SNI). Default: none
#   port            default 443
#   ip              default * (all unassigned)
#   store           My or WebHosting. Default: My
#   replacePrevious true: also move every https binding using the previous certificate. Default: true
#   removePrevious  delete the previous certificate from the store afterwards. Default: false
Import-Module WebAdministration
$store = Get-Opt 'store' 'My'
$null = Import-CertsmithCert $store
$thumb = $env:CERTSMITH_THUMBPRINT
$prev = $env:CERTSMITH_PREV_THUMBPRINT
$updated = 0

if ((Test-Opt 'replacePrevious' $true) -and -not [string]::IsNullOrWhiteSpace($prev) -and $prev -ne $thumb) {
    foreach ($b in (Get-WebBinding -Protocol https)) {
        if ($b.certificateHash -eq $prev) {
            $b.AddSslCertificate($thumb, $store)
            Write-Output "Rebound $($b.bindingInformation) to new certificate"
            $updated++
        }
    }
}

$site = Get-Opt 'site'
if ($site -ne '') {
    if (-not (Get-Website -Name $site)) { throw "IIS site '$site' not found" }
    $port = [int](Get-Opt 'port' '443')
    $ip = Get-Opt 'ip' '*'
    $hostName = Get-Opt 'hostname'
    $b = Get-WebBinding -Name $site -Protocol https -Port $port -IPAddress $ip -HostHeader $hostName | Select-Object -First 1
    if (-not $b) {
        $sslFlags = 0
        if ($hostName -ne '') { $sslFlags = 1 }
        New-WebBinding -Name $site -Protocol https -Port $port -IPAddress $ip -HostHeader $hostName -SslFlags $sslFlags
        Write-Output "Created https binding ${ip}:${port}:$hostName on '$site'"
        $b = Get-WebBinding -Name $site -Protocol https -Port $port -IPAddress $ip -HostHeader $hostName | Select-Object -First 1
    }
    if ($b.certificateHash -ne $thumb) {
        $b.AddSslCertificate($thumb, $store)
        Write-Output "Bound certificate to $($b.bindingInformation) on '$site'"
        $updated++
    } else {
        Write-Output "Binding $($b.bindingInformation) already uses this certificate"
    }
}
if ($updated -eq 0 -and $site -eq '') { Write-Warning 'No IIS bindings were updated (no site set and no bindings used the previous certificate)' }
if (Test-Opt 'removePrevious') { Remove-CertsmithPrevious $store }
