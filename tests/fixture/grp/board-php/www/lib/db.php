<?php
$conn = mysqli_connect("db", "u", "p");
function run_q($q) { global $conn; return mysqli_query($conn, $q); }
