<?php
// Outils système (fixture sec.exec-commande) : POSITIF doit être signalé, SAIN jamais.
function sauvegarder($dossier) {
    passthru("tar czf /tmp/sauvegarde.tgz " . $dossier); // POSITIF majeure
}

passthru("uptime"); // SAIN : littéral
$utilisateur = `whoami`; // SAIN : backticks sans variable
exec('ls -la', $lignes); // SAIN : commande littérale
$pdo->exec("DELETE FROM sessions WHERE expire < NOW()"); // SAIN : PDO

$hote = $_GET['hote'];
system("ping -c 1 " . $hote); // POSITIF critique
echo shell_exec("ls " . $_POST['dossier']); // POSITIF critique
$liste = `ls -la $hote`; // POSITIF critique : backticks
