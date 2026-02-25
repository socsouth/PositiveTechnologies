# Эта команда подключается к удаленному компьютеру и собирает все события
# неудачного входа (ID 4625) за последние N часов.
$компьютер = "ИМЯ_АТАКУЕМОГО_ПК"
$времяНазад = (Get-Date).AddHours(-48)

Invoke-Command -ComputerName $компьютер -ScriptBlock {
    param($startTime)
    Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625; StartTime=$startTime} -ErrorAction SilentlyContinue | ForEach-Object {
        $xml = [xml]$_.ToXml()
        [PSCustomObject]@{
            TimeCreated = $_.TimeCreated
            TargetUserName = $xml.Event.EventData.Data | Where-Object {$_.Name -eq 'TargetUserName'} | Select-Object -ExpandProperty '#text'
            WorkstationName = $xml.Event.EventData.Data | Where-Object {$_.Name -eq 'WorkstationName'} | Select-Object -ExpandProperty '#text'
            IpAddress = $xml.Event.EventData.Data | Where-Object {$_.Name -eq 'IpAddress'} | Select-Object -ExpandProperty '#text'
            ProcessId = $xml.Event.EventData.Data | Where-Object {$_.Name -eq 'ProcessId'} | Select-Object -ExpandProperty '#text'
        }
    }
} -ArgumentList $времяНазад | Export-Csv -Path C:\temp\login_failures.csv -NoTypeInformation