# Options:
#   listener          true: set the RDP listener (RDP-Tcp) certificate on this host. Default: true
#   gateway           true: set the certificate on a standalone RD Gateway on this host and restart it. Default: false
#   roles             comma-separated RDS deployment roles for Set-RDCertificate:
#                     RDGateway, RDWebAccess, RDRedirector, RDPublishing. Default: none
#   connectionBroker  FQDN of the RD Connection Broker (for roles). Default: this computer
#   removePrevious    delete the previous certificate from the store afterwards. Default: false
$cert = Import-CertsmithCert 'My'
$thumb = $env:CERTSMITH_THUMBPRINT

if (Test-Opt 'listener' $true) {
    Grant-CertsmithKeyRead $cert 'NT AUTHORITY\NETWORK SERVICE'
    $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
    Set-CimInstance -InputObject $ts -Property @{ SSLCertificateSHA1Hash = $thumb }
    Write-Output 'Updated RDP listener certificate'
}

if (Test-Opt 'gateway') {
    Import-Module RemoteDesktopServices
    Set-Item -Path RDS:\GatewayServer\SSLCertificate\Thumbprint -Value $thumb
    Restart-Service TSGateway -Force
    Write-Output 'Updated RD Gateway certificate and restarted the TSGateway service'
}

$roles = Get-Opt 'roles'
if ($roles -ne '') {
    Import-Module RemoteDesktop
    $cb = Get-Opt 'connectionBroker' ([System.Net.Dns]::GetHostByName($env:COMPUTERNAME).HostName)
    $pfxPass = ConvertTo-SecureString $env:CERTSMITH_PFX_PASSWORD -AsPlainText -Force
    foreach ($r in ($roles -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        Set-RDCertificate -Role $r -ImportPath $env:CERTSMITH_PFX_PATH -Password $pfxPass -ConnectionBroker $cb -Force
        Write-Output "Set-RDCertificate $r on $cb"
    }
}
if (Test-Opt 'removePrevious') { Remove-CertsmithPrevious 'My' }
