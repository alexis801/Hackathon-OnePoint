<?php
// Recherche (fixture sec.xss)
echo "<p>Recherche : " . $_GET['q'] . "</p>";
echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');
?>
<p><?= $_POST['nom'] ?></p>
<p><?= htmlspecialchars($_POST['nom']) ?></p>
