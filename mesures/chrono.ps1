# Chronometre de tri : ajoute une ligne par alerte dans mesures\chrono-tri.csv
# Usage (PowerShell, dans le dossier du projet) :
#   powershell -ExecutionPolicy Bypass -File mesures\chrono.ps1 -Mode assiste
#   powershell -ExecutionPolicy Bypass -File mesures\chrono.ps1 -Mode manuel
# Fichier volontairement sans accents : PowerShell 5.1 les affiche mal.
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('manuel', 'assiste')]
  [string]$Mode
)

$csv = Join-Path $PSScriptRoot 'chrono-tri.csv'
if (-not (Test-Path $csv)) {
  'n,scenario,regle_wazuh,mode,debut_hhmmss,fin_hhmmss,duree_s,decision,alert_id,commentaire' | Set-Content -Path $csv -Encoding ASCII
}
$scenarios = @{ '1' = 'brute force SSH'; '2' = 'echecs puis succes'; '3' = 'creation utilisateur' }
$decisions = @{ '1' = 'faux_positif'; '2' = 'vrai_positif_benin'; '3' = 'escalade' }
$n = @(Import-Csv $csv).Count + 1

Write-Host "Mode : $Mode. Fichier : $csv" -ForegroundColor Cyan
while ($true) {
  Write-Host ''
  $s = Read-Host "Alerte $n - scenario [1] brute force  [2] echecs puis succes  [3] creation utilisateur  [q] quitter"
  if ($s -eq 'q') { break }
  if (-not $scenarios.ContainsKey($s)) { Write-Host 'Choix invalide.' -ForegroundColor Yellow; continue }
  $regle = (Read-Host 'Numero de regle Wazuh (ex. 5712)') -replace '[^0-9]', ''

  Read-Host 'Entree = DEBUT (au moment ou tu ouvres l alerte)' | Out-Null
  $debut = Get-Date
  Write-Host "Chrono lance a $($debut.ToString('HH:mm:ss')). Trie l'alerte." -ForegroundColor Green
  Read-Host 'Entree = FIN (decision prise)' | Out-Null
  $fin = Get-Date

  do { $d = Read-Host 'Decision : [1] faux positif  [2] vrai positif benin  [3] escalade' } until ($decisions.ContainsKey($d))
  $id = ''
  if ($Mode -eq 'assiste') { $id = (Read-Host 'Id de l alerte (code en bas du message, Entree si illisible)') -replace '[^0-9a-f-]', '' }
  $com = (Read-Host 'Commentaire (optionnel)') -replace '[,"\r\n]', ' '

  $duree = [math]::Round(($fin - $debut).TotalSeconds, 1).ToString([cultureinfo]::InvariantCulture)
  $ligne = @($n, $scenarios[$s], $regle, $Mode, $debut.ToString('HH:mm:ss'), $fin.ToString('HH:mm:ss'), $duree, $decisions[$d], $id, $com) -join ','
  Add-Content -Path $csv -Value $ligne -Encoding ASCII
  Write-Host "Enregistre : $duree s" -ForegroundColor Green
  $n++
}
Write-Host "Termine. $($n - 1) lignes dans $csv"
