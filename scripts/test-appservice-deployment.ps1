Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Substitute both commands in this script's scope. No cloud CLI or credentials are required.
$simulation = @{
    FailBuild = $false
    AzureCalls = 0
    Deployments = 0
    Settings = @()
}

function dotnet {
    $global:LASTEXITCODE = [int]$simulation.FailBuild
    if ($simulation.FailBuild) { return }
    $output = $args[[array]::IndexOf($args, '-o') + 1]
    foreach ($extension in @('dll', 'runtimeconfig.json', 'deps.json')) {
        Set-Content -LiteralPath (Join-Path $output "SekuraShare.$extension") -Value 'test'
    }
}

function az {
    $global:LASTEXITCODE = 0
    $simulation.AzureCalls++
    $command = $args -join ' '
    switch -Wildcard ($command) {
        'group exists *' { return 'true' }
        'webapp list *' { return 'test-app' }
        'webapp config appsettings list *' { return ConvertTo-Json -InputObject $simulation.Settings -Compress }
        'webapp config appsettings set *' {
            $simulation.Settings = ($input -join '') | ConvertFrom-Json
            return
        }
        'webapp deploy *' {
            if ($command -notmatch '--clean false') { throw 'Deployment attempted to clean the target.' }
            $simulation.Deployments++
            return
        }
        'webapp show *' { return 'test-app.invalid' }
    }
}

$directory = [IO.Directory]::CreateTempSubdirectory('sekura-deployment-')
try {
    $parameters = @{
        SubscriptionId = 'test'
        ResourceGroupName = 'test'
        Location = 'test'
        AppServicePlanName = 'test'
        WebAppName = 'test-app'
        EnvFile = Join-Path $directory.FullName 'settings'
        OutputDirectory = Join-Path $directory.FullName 'output'
        ProjectPath = Join-Path $PSScriptRoot '../SekuraShare/SekuraShare.csproj'
    }
    $deploy = Join-Path $PSScriptRoot 'deploy-appservice.ps1'
    Set-Content -LiteralPath $parameters.EnvFile -Value 'Storage__Backend=sqlite'
    try {
        & $deploy @parameters
        throw 'Unsafe SQLite storage accepted.'
    }
    catch {
        if ($_.Exception.Message -notlike 'App Service requires external*') { throw }
    }

    Set-Content -LiteralPath $parameters.EnvFile -Value @(
        'Storage__Backend=postgresql'
        "PostgresqlStorage__ConnectionString=$([Guid]::NewGuid())"
        "AdminAuth__PasswordHash=$([Guid]::NewGuid())"
        "Encryption__Passphrase=$([Guid]::NewGuid())"
    )
    $simulation.FailBuild = $true
    try {
        & $deploy @parameters
        throw 'A failed publish did not stop deployment.'
    }
    catch {
        if ($_.Exception.Message -notlike 'Command failed*') { throw }
    }
    if ($simulation.AzureCalls -ne 0) { throw 'Azure contacted before package verification.' }

    $simulation.FailBuild = $false
    $simulation.Settings = @(@{ name = 'Storage__Backend'; value = 'sqlite' })
    try {
        & $deploy @parameters
        throw 'Existing SQLite installation was not protected.'
    }
    catch {
        if ($_.Exception.Message -notlike 'App Service requires external*') { throw }
    }
    if ($simulation.Deployments -ne 0) { throw 'Existing SQLite application was overwritten.' }

    $simulation.Settings = @()
    & $deploy @parameters
    & $deploy @parameters
    if ($simulation.Deployments -ne 2) { throw 'The simulated redeployment failed.' }
}
finally {
    $directory.Delete($true)
}
