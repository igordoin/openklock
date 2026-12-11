// Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
public class Busca {
    public void Buscar(string nome) {
        var cmd = new SqlCommand("SELECT * FROM produtos WHERE nome = '" + nome + "'", con);
        new BinaryFormatter().Deserialize(fluxo);
    }
}
