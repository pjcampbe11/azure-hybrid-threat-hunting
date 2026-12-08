<#
.SYNOPSIS
    (Runs INSIDE adfs01.) Installs a single-node LAB AD FS farm with a gMSA and Verbose auditing.

.DESCRIPTION
    LAB ONLY: the SSL/service-communications certificate is self-signed. Production AD FS needs a
    publicly trusted certificate, a WAP/proxy in the DMZ and at least two farm nodes.

    Steps:
      1. KDS root key (needed once per forest before any gMSA). The -EffectiveTime 10 hours in the
         past trick is for labs only - in production wait the real 10 hours for replication.
      2. Self-signed cert for sts.<domain>, plus a DNS A record on the DC.
      3. Install-AdfsFarm with a gMSA (no service account password to steal or rotate).
      4. Set-AdfsProperties -AuditLevel Verbose and auditpol "Application Generated" on, so
         1200/1202/1203 events land in the Security log -> SecurityEvent in Sentinel.
#>
param(
    [Parameter(Mandatory)][string]$DomainName,
    [Parameter(Mandatory)][string]$FederationServiceName,
    [Parameter(Mandatory)][string]$AdminUser,
    [Parameter(Mandatory)][string]$AdminPassword
)
$ErrorActionPreference = 'Stop'
$cred = [pscredential]::new($AdminUser, (ConvertTo-SecureString $AdminPassword -AsPlainText -Force))
$netbios = $DomainName.Split('.')[0]

Install-WindowsFeature ADFS-Federation, RSAT-AD-PowerShell, RSAT-DNS-Server -IncludeManagementTools | Out-Null

# 1. KDS root key + gMSA (run against the DC with domain admin credentials).
# Use the DC's FQDN, not its IP: WinRM with an IP would need NTLM + TrustedHosts changes.
$dc = @((Get-ADDomainController -Discover -DomainName $DomainName).HostName)[0]
Invoke-Command -ComputerName $dc -Credential $cred -ScriptBlock {
    if (-not (Get-KdsRootKey)) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null }
}
Start-Sleep -Seconds 30
$gmsa = 'gmsaADFS'
if (-not (Get-ADServiceAccount -Filter "Name -eq '$gmsa'" -Credential $cred -Server $DomainName)) {
    New-ADServiceAccount -Name $gmsa -DNSHostName "$gmsa.$DomainName" -PrincipalsAllowedToRetrieveManagedPassword "$env:COMPUTERNAME$" `
        -ServicePrincipalNames "http/$FederationServiceName" -Credential $cred -Server $DomainName
}

# 2. Certificate + DNS record.
$cert = New-SelfSignedCertificate -DnsName $FederationServiceName, "certauth.$FederationServiceName" `
        -CertStoreLocation Cert:\LocalMachine\My -KeyLength 2048 -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(1)
$myIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.50.*' } | Select-Object -First 1).IPAddress
Invoke-Command -ComputerName $dc -Credential $cred -ScriptBlock {
    param($zone, $fqdn, $ip)
    $rec = $fqdn.Replace(".$zone", '')    # ($host is a reserved automatic variable)
    if (-not (Get-DnsServerResourceRecord -ZoneName $zone -Name $rec -ErrorAction SilentlyContinue)) {
        Add-DnsServerResourceRecordA -ZoneName $zone -Name $rec -IPv4Address $ip
    }
} -ArgumentList $DomainName, $FederationServiceName, $myIp

# 3. Farm. A machine reboot after install isn't required for a new farm.
Import-Module ADFS
Install-AdfsFarm -CertificateThumbprint $cert.Thumbprint -FederationServiceName $FederationServiceName `
    -FederationServiceDisplayName 'Hunt Lab STS' -GroupServiceAccountIdentifier "$netbios\$gmsa$" `
    -Credential $cred -OverwriteConfiguration | Out-Null

# 4. Auditing.
Set-AdfsProperties -AuditLevel Verbose
& auditpol.exe /set /subcategory:"Application Generated" /success:enable /failure:enable | Out-Null
Write-Output "AD FS farm $FederationServiceName installed (lab). AuditLevel: $((Get-AdfsProperties).AuditLevel)"
