---
id: supabase
titulo: Supabase
aplica: baas=Supabase
---
No Supabase, o navegador fala direto com o banco usando a chave anon. A única coisa entre
um visitante e as tabelas são as políticas de Row Level Security (RLS) e as permissões do
Storage. Por isso a revisão começa pelas migrações SQL, não pelo código da tela.

- **RLS ligado em toda tabela do schema public.** Cada `create table` em `supabase/migrations` precisa de `alter table ... enable row level security` na mesma migração ou em outra. Tabela sem RLS fica legível e gravável por qualquer pessoa com a chave anon, que é pública por definição.
- **Política que libera tudo.** `using (true)` ou `with check (true)` em política de `select`, `update` ou `delete` equivale a não ter RLS para aquela operação. Políticas devem comparar a linha com `auth.uid()`.
- **Política de insert sem with check.** Sem `with check (auth.uid() = user_id)`, um usuário consegue gravar linhas em nome de outro.
- **Coluna de papel ou plano gravável pelo próprio usuário.** Se a política de update da tabela de perfis permite mudar `role`, `is_admin`, `plan` ou `credits`, o usuário se promove sozinho. Essas colunas só mudam pelo servidor.
- **service_role fora do servidor.** A chave service_role ignora todo RLS. Ela nunca aparece em arquivo que vai para o navegador, em variável com prefixo `NEXT_PUBLIC_`, `VITE_` ou `EXPO_PUBLIC_`, nem em repositório.
- **Funções SQL com security definer.** Uma função `security definer` roda com o dono dela, acima do RLS. Ela precisa conferir `auth.uid()` por conta própria e fixar `search_path`.
- **Views que furam o RLS.** View criada sem `security_invoker = true` usa as permissões de quem a criou. Conferir as views expostas pela API.
- **Buckets públicos.** Bucket com `public = true` serve qualquer arquivo pela URL. Documentos de usuários vão em bucket privado, com URL assinada e política em `storage.objects` que confere o dono.
- **Edge Functions sem verificação de usuário.** Funções em `supabase/functions` que fazem algo em nome do usuário precisam validar o JWT recebido (`auth.getUser`) antes de agir, principalmente se usam a service_role dentro delas.
- **Filtro de dono só no front.** `.eq('user_id', user.id)` no código da tela não protege nada: o visitante pode montar a própria consulta. A regra precisa estar na política.
- **RPC exposta sem controle.** Toda função no schema public pode ser chamada por `/rest/v1/rpc`. Funções administrativas ficam em outro schema ou conferem o papel do chamador.
- **Dados sensíveis em tabelas de leitura pública.** Mesmo com RLS, uma política de select ampla demais (por exemplo, perfis visíveis para todos) pode expor e-mail, telefone ou CPF. Separar colunas públicas das privadas.
