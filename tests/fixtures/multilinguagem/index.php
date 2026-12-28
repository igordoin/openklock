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
$busca = $_POST['q'];
$r = $db->query("SELECT * FROM produtos WHERE nome = '$busca'");
$alvo = $_REQUEST['alvo'];
shell_exec("nslookup " . $alvo);
$pagina = $_GET['p'];
require $pagina;
$html .= '<pre>' . $_GET['msg'] . '</pre>';
header("Location: " . $_GET['volta']);
move_uploaded_file($_FILES['arquivo']['tmp_name'], "uploads/" . $_FILES['arquivo']['name']);
$num = intval($_GET['n']); mysqli_query($con, "SELECT * FROM t WHERE id = " . $num); // seguro
$nome = htmlspecialchars($_GET['nome']); echo $nome; // seguro
header("Location: /painel"); // seguro
