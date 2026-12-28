import sqlite3

def buscar_cliente(conexao: sqlite3.Connection, nome: str):
    cursor = conexao.cursor()
    cursor.execute("SELECT id, nome FROM clientes WHERE nome = ?", (nome,))
    return cursor.fetchall()
