// Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
package main

import (
	"crypto/tls"
	"fmt"
	"os/exec"
)

func buscar(nome string) {
	db.Query(fmt.Sprintf("SELECT * FROM produtos WHERE nome = '%s'", nome))
	db.Query("SELECT * FROM produtos WHERE nome = $1", nome)
	exec.Command("sh", "-c", "ping "+nome)
	_ = &tls.Config{InsecureSkipVerify: true}
}
