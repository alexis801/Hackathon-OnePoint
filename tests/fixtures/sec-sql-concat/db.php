<?php
// Mini-script PHP piégé pour sec.sql-concat (jamais exécuté).
$pdo = new PDO($dsn);
$id = $_GET['id'];
$res = $pdo->query("SELECT * FROM users WHERE id = $id");
$res = $pdo->query("SELECT * FROM users WHERE id = " . $_GET['id']);
$res = $pdo->query(sprintf("SELECT * FROM users WHERE nom = '%s'", $_POST['nom']));

// Sain : requête préparée, chaîne entre apostrophes (pas d'interpolation), %d.
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$id]);
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$sql = sprintf("SELECT * FROM users WHERE id = %d", $id);
# $pdo->query("SELECT * FROM users WHERE id = $id");
