<?php
// Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
$id = $_GET['id'];
mysqli_query($con, "SELECT * FROM usuarios WHERE id = " . $id);
mysqli_query($con, "SELECT * FROM usuarios");
system("ping " . $_GET['host']);
include($_GET['pagina']);
echo $_GET['nome'];
echo htmlspecialchars($_GET['nome']);
unserialize($_COOKIE['carrinho']);
md5($password);
