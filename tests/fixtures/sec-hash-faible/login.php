<?php
$mot_de_passe = $_POST['mot_de_passe'];
$hash = md5($mot_de_passe);
if ($user['password'] == $_POST['password']) {
    echo "ok";
}
