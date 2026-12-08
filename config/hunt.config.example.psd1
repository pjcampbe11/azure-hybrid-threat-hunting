# Copy this file to hunt.config.psd1 and fill in your values.
# hunt.config.psd1 is listed in .gitignore so tenant IDs never get committed.
#
# Where to find each value:
#   TenantId        Entra admin center > Overview > Tenant ID
#   SubscriptionId  Azure portal > Subscriptions
#   WorkspaceId     Log Analytics workspace > Overview > Workspace ID (the "customer ID" GUID)
#   WorkspaceName / WorkspaceResourceGroup  the Sentinel-enabled Log Analytics workspace
@{
    TenantId               = '00000000-0000-0000-0000-000000000000'
    SubscriptionId         = '00000000-0000-0000-0000-000000000000'
    WorkspaceId            = '00000000-0000-0000-0000-000000000000'
    WorkspaceName          = 'law-sentinel-prod'
    WorkspaceResourceGroup = 'rg-secops'

    # Optional: app registration used for unattended hunts (certificate auth only, never secrets).
    # Leave blank to sign in interactively.
    HuntAppId              = ''
    HuntCertThumbprint     = ''

    # Default lookback applied to every .kql file unless a script is given -Lookback.
    DefaultLookback        = '7d'

    # Where case folders are written. Relative paths are resolved from the repo root.
    OutputRoot             = './output'

    # Hybrid servers. Used by the 05-hybrid and 06-remote scripts as default targets.
    AdfsServers            = @('adfs01.corp.example.com')
    EntraConnectServers    = @('aadc01.corp.example.com')
    ExchangeServers        = @('exch01.corp.example.com')
    DomainControllers      = @('dc01.corp.example.com')

    # Lab build defaults (07-lab). Use a separate subscription for labs if you can.
    Lab = @{
        Location       = 'eastus2'
        ResourceGroup  = 'rg-huntlab'
        AddressSpace   = '10.50.0.0/16'
        VmSize         = 'Standard_D2s_v5'
        AutoShutdownAt = '1900'               # 24h clock, local to TimeZone below
        TimeZone       = 'Central Standard Time'
        Owner          = 'pat.campbell'       # written to the Owner tag on every resource
    }
}
