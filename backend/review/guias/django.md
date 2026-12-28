---
id: django
titulo: Django
aplica: frameworks=Django
---
O Django protege bastante por padrão. As falhas aparecem quando alguém desliga uma
proteção ou sai do ORM.

- **DEBUG em produção.** `DEBUG = True` mostra configurações, consultas e trechos de código nas páginas de erro.
- **SECRET_KEY no repositório.** A chave de `settings.py` assina sessões e tokens de redefinição de senha; vem do ambiente.
- **ALLOWED_HOSTS com curinga.** `['*']` facilita ataques de cabeçalho Host, inclusive em links de redefinição de senha.
- **csrf_exempt.** Views marcadas com `@csrf_exempt` que alteram dados com sessão de cookie ficam expostas a CSRF.
- **SQL cru.** `raw()`, `extra()` e `cursor.execute` com f-string ou concatenação abrem injeção. Use parâmetros.
- **mark_safe e |safe.** Marcar como seguro um conteúdo que veio do usuário desliga o escape automático e abre XSS.
- **Views sem login.** Views de função sem `@login_required` e views de classe sem `LoginRequiredMixin` que mostram ou alteram dados de usuários.
- **IDOR.** `Model.objects.get(pk=pk)` sem filtrar pelo dono (`owner=request.user`).
- **Admin exposto.** O `/admin/` no caminho padrão, sem limite de tentativas e sem segundo fator, é alvo frequente.
- **Cookies sem flags.** `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE` e `SECURE_HSTS_SECONDS` precisam estar ligados em produção.
- **Upload servido como estático.** `MEDIA_ROOT` servido pelo mesmo domínio sem conferir o tipo do arquivo permite publicar HTML e scripts.
