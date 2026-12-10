# Options: store (My), exportable (false), removePrevious (false)
$store = Get-Opt 'store' 'My'
$null = Import-CertsmithCert $store
if (Test-Opt 'removePrevious') { Remove-CertsmithPrevious $store }
