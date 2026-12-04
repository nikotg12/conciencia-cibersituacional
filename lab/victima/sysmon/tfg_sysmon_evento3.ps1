<#
.SYNOPSIS
    Añade la ampliación propia del evento 3 (NetworkConnect) al perfil de sysmon-modular.

.DESCRIPTION
    Registra toda conexión con destino en la red del
    laboratorio (10.10.10.0/24), que cubre las salientes de la víctima hacia el
    laboratorio y las entrantes a la víctima, salvo el tráfico del agente de Wazuh
    (10.10.10.10:1514/1515) y el NTP (10.10.10.10:123). Tras la primera prueba se
    excluyen también el mDNS de svchost.exe (5353) y el NetBIOS de System (137, 138).

    El guion inserta una regla en el grupo «include» de NetworkConnect y otra en el grupo
    «exclude». Falla si no encuentra exactamente un grupo de cada tipo, para no aplicar
    el cambio a un perfil con otra estructura sin darse cuenta.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tfg_sysmon_evento3.ps1 `
        -Entrada sysmonconfig-15.21.xml -Salida sysmonconfig-tfg.xml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Entrada,
    [Parameter(Mandatory = $true)][string]$Salida
)

$ErrorActionPreference = 'Stop'

# Rutas absolutas: los métodos de .NET no usan el directorio actual de PowerShell.
$rutaEntrada = (Resolve-Path -LiteralPath $Entrada).Path
$rutaSalida = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Salida)

$xml = New-Object System.Xml.XmlDocument
$xml.PreserveWhitespace = $true   # conserva el formato original para que el diff sea mínimo
$xml.Load($rutaEntrada)

function Get-GrupoUnico([string]$onmatch) {
    $nodos = $xml.SelectNodes("/Sysmon/EventFiltering/RuleGroup/NetworkConnect[@onmatch='$onmatch']")
    if ($nodos.Count -ne 1) {
        throw "Se esperaba un único NetworkConnect onmatch='$onmatch' y hay $($nodos.Count)."
    }
    return $nodos[0]
}

function Add-Fragmento($grupo, [string]$fragmento) {
    # Se inserta al principio del grupo, con la misma sangría que el resto de reglas.
    $temporal = New-Object System.Xml.XmlDocument
    $temporal.PreserveWhitespace = $true
    $temporal.LoadXml("<r>$fragmento</r>")
    $referencia = $grupo.FirstChild
    foreach ($hijo in @($temporal.DocumentElement.ChildNodes)) {
        $grupo.InsertBefore($xml.ImportNode($hijo, $true), $referencia) | Out-Null
    }
}

$sangria = "`n        "

$incluir = Get-GrupoUnico 'include'
Add-Fragmento $incluir ($sangria + '<!--tfg: destino en la red del laboratorio (10.10.10.0/24)-->' +
    $sangria + '<DestinationIp condition="begin with" name="tfg_evento3_laboratorio">10.10.10.</DestinationIp>')

$excluir = Get-GrupoUnico 'exclude'
Add-Fragmento $excluir ($sangria + '<!--tfg: sin el agente de Wazuh (1514, 1515) ni NTP (123) hacia el SOC-->' +
    $sangria + '<Rule groupRelation="and" name="tfg_evento3_agente_ntp">' +
    $sangria + '  <DestinationIp condition="is">10.10.10.10</DestinationIp>' +
    $sangria + '  <DestinationPort condition="is any">1514;1515;123</DestinationPort>' +
    $sangria + '</Rule>' +
    # Ruido de la red local (2026-11-03): mDNS de svchost (que sysmon-modular marca como
    # T1571 por el puerto 5353) y NetBIOS de System. Se acota al proceso para seguir viendo
    # el puerto 5353 si lo usa otro programa.
    $sangria + '<!--tfg: sin mDNS de svchost ni NetBIOS de System (ruido de la red local)-->' +
    $sangria + '<Rule groupRelation="and" name="tfg_evento3_mdns">' +
    $sangria + '  <Image condition="end with">\svchost.exe</Image>' +
    $sangria + '  <DestinationPort condition="is">5353</DestinationPort>' +
    $sangria + '</Rule>' +
    $sangria + '<Rule groupRelation="and" name="tfg_evento3_netbios">' +
    $sangria + '  <Image condition="is">System</Image>' +
    $sangria + '  <DestinationPort condition="is any">137;138</DestinationPort>' +
    $sangria + '</Rule>')

# UTF-8 sin BOM. El original es ASCII puro, y el texto insertado también lo es
# (sin tildes a propósito), así que el resultado sigue siendo ASCII.
$ajustes = New-Object System.Xml.XmlWriterSettings
$ajustes.Encoding = New-Object System.Text.UTF8Encoding($false)
$ajustes.NewLineHandling = [System.Xml.NewLineHandling]::None   # conserva los LF del original
$ajustes.OmitXmlDeclaration = ($xml.FirstChild.NodeType -ne [System.Xml.XmlNodeType]::XmlDeclaration)
$escritor = [System.Xml.XmlWriter]::Create($rutaSalida, $ajustes)
try { $xml.Save($escritor) } finally { $escritor.Close() }

Write-Host "Generado: $rutaSalida"
