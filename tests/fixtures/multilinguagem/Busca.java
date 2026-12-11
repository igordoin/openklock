// Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
import java.security.MessageDigest;
import java.sql.Statement;

@CrossOrigin(origins = "*")
public class Busca {
    public void buscar(Statement st, String nome) throws Exception {
        st.executeQuery("SELECT * FROM produtos WHERE nome = '" + nome + "'");
        Runtime.getRuntime().exec("ping " + nome);
        MessageDigest.getInstance("MD5");
    }
}

class Leitura {
    Object ler(java.io.InputStream entrada) throws Exception {
        return new java.io.ObjectInputStream(entrada).readObject();
    }
}
