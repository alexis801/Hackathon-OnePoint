<?php
include($_GET['page'] . '.php');
$f = $_POST['fichier'];
echo file_get_contents('uploads/' . $f);
require_once 'config.php';
include __DIR__ . '/header.php';
