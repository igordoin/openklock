---
id: php
titulo: PHP e Laravel
aplica: linguagem=PHP;frameworks=Laravel
---
Em PHP sem framework, cada arquivo costuma ser um ponto de entrada próprio, que lê
`$_GET` e `$_POST` direto. No Laravel, as falhas mais comuns estão em consultas cruas e
em campos liberados para preenchimento em massa.

- **Superglobais em consultas.** `$_GET`, `$_POST`, `$_REQUEST` e `$_COOKIE` concatenados em `mysqli_query` ou `query()` abrem SQL injection. Use prepared statements com `bind_param` ou PDO com parâmetros.
- **Saída sem escape.** `echo $_GET[...]` ou dados do banco impressos sem `htmlspecialchars` abrem XSS. No Blade, `{!! !!}` desliga o escape.
- **Inclusão de arquivo dinâmica.** `include`, `require` e `file_get_contents` com caminho vindo do usuário permitem ler arquivos do servidor ou executar código.
- **Execução de comando.** `system`, `exec`, `shell_exec`, `passthru`, crases e `eval` com dados externos.
- **Upload sem validação.** `move_uploaded_file` com o nome original e sem conferir a extensão permite enviar um `.php` e executá-lo.
- **Senhas com hash fraco.** `md5` e `sha1` para senha; o certo é `password_hash` e `password_verify`.
- **Sessão sem regeneração.** Após o login, `session_regenerate_id(true)` evita fixação de sessão.
- **Laravel: mass assignment.** `$guarded = []` ou `$fillable` com campos como `is_admin` e `role` permite que o usuário altere o próprio papel.
- **Laravel: consultas cruas.** `DB::raw`, `whereRaw` e `selectRaw` com variáveis interpoladas.
- **Laravel: APP_DEBUG e APP_KEY.** Debug ligado em produção expõe variáveis de ambiente; a APP_KEY nunca vai para o repositório.
- **Rotas sem middleware auth.** Rotas em `routes/web.php` e `routes/api.php` fora de grupos com `auth` ou `auth:sanctum` que alteram dados.
- **CSRF.** Formulários sem token e rotas excluídas em `VerifyCsrfToken`.
