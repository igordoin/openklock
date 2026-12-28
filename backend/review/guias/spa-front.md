---
id: spa-front
titulo: Aplicação só de front (React, Vue, Vite)
aplica: somente_front
---
Quando o projeto é só de front (comum em apps criados no Lovable, Bolt ou v0), todo o
código chega ao navegador de quem visita. Qualquer regra que exista só no front pode ser
ignorada por quem abre as ferramentas do navegador.

- **Tudo em src/ é público.** Chaves, URLs internas, regras de negócio e listas de e-mails de administradores escritas no código ficam visíveis para qualquer visitante.
- **Variáveis de build não são segredo.** `VITE_`, `REACT_APP_` e afins são embutidas no pacote. Só a chave anon do Supabase ou a configuração do Firebase podem ficar ali, porque já são públicas por desenho.
- **Controle de acesso por tela.** Esconder um botão ou uma rota para quem não é admin não impede a chamada direta à API ou ao banco. A regra precisa existir no backend ou nas políticas do BaaS.
- **Preço, desconto e limite calculados no navegador.** Valores enviados pelo cliente para checkout ou para o banco precisam ser recalculados no servidor.
- **Chamadas diretas a APIs pagas.** Chamar OpenAI, Stripe ou serviços de e-mail a partir do navegador exige expor a chave. Essas chamadas passam por uma função no servidor.
- **HTML montado com dados do usuário.** `innerHTML`, `v-html` e `dangerouslySetInnerHTML` com conteúdo vindo do banco ou da URL abrem espaço para XSS.
- **Tokens no localStorage.** Qualquer XSS lê o localStorage. Prefira cookies `HttpOnly` quando houver servidor; quando não houver, reduza a duração da sessão.
- **Source maps em produção.** Mapas de código publicados entregam o código-fonte original com comentários.
- **Dependências do lado do cliente.** Bibliotecas de markdown, editores ricos e renderizadores de PDF têm histórico de XSS; mantenha atualizadas.
