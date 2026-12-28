---
id: node-api
titulo: API em Node.js (Express, Fastify, Koa, Hono, NestJS)
aplica: frameworks=Express,Fastify,Koa,Hono,NestJS
---
Em APIs Node.js, a ordem dos middlewares decide o que é protegido. Uma rota registrada
antes do middleware de autenticação fica pública sem ninguém perceber.

- **Ordem de registro.** Rotas declaradas antes de `app.use(auth)` não passam pela autenticação. Conferir o arquivo principal e cada router.
- **Rotas sem middleware de login.** Em `app.get('/x', handler)`, a ausência de um middleware como `requireAuth` ou `isLoggedIn` entre o caminho e o handler merece conferência, salvo rotas públicas por natureza.
- **Dono do recurso não conferido.** `findById(req.params.id)` sem comparar com o usuário da sessão é IDOR.
- **Mass assignment.** `Model.create(req.body)` ou `update(req.body)` aceitam campos como `role` e `isAdmin`. Selecione os campos permitidos.
- **SQL montado com template string.** `` query(`... ${req.query.x}`) `` ou concatenação abre SQL injection; use parâmetros (`$1`, `?`) ou o ORM.
- **NoSQL injection.** Objetos de `req.body` repassados direto a consultas do MongoDB permitem operadores como `$gt` e `$where`. Valide os tipos.
- **Execução de comando e código.** `child_process.exec`, `eval`, `new Function` e `vm` com dados da requisição permitem executar código no servidor.
- **Caminho de arquivo vindo do usuário.** `res.sendFile(req.query.f)` e `fs.readFile` com dado externo permitem path traversal. Normalize e confira a pasta base.
- **CORS refletindo qualquer origem com credenciais.** `origin: true` ou refletir o cabeçalho Origin junto com `credentials: true` permite que outro site leia respostas autenticadas.
- **JWT mal verificado.** `jwt.decode` não verifica assinatura; use `jwt.verify` com algoritmo fixo e segredo forte, nunca o segredo padrão do tutorial.
- **Sem limite de requisições.** Login, cadastro, recuperação de senha e rotas que chamam serviços pagos precisam de rate limit.
- **Helmet e cabeçalhos.** Sem `helmet` ou equivalente, faltam cabeçalhos básicos de proteção.
- **Erros com pilha.** Handler de erro que devolve `err.stack` em produção.
- **Upload sem limite.** `multer` sem `limits` e sem filtro de tipo aceita arquivos enormes e executáveis.
