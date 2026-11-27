<?php
include "lib/db.php";
$id = $_GET['id'];
$sql = "SELECT * FROM board WHERE id = " . $id;
$r = mysqli_query($conn, $sql);
echo $_GET['msg'];
