---
id: nextjs
titulo: Next.js
aplica: frameworks=Next.js
---
No Next.js, o mesmo projeto mistura código que roda no servidor e código que vai para o
navegador. Muitas falhas vêm de confundir os dois lados e de confiar no middleware como
única barreira.

- **Rotas de API sem checagem de sessão.** Cada `route.ts` em `app/api` e cada arquivo em `pages/api` responde a qualquer requisição. A verificação de usuário (`auth()`, `getServerSession`, `getUser`) precisa estar dentro do handler, não só na tela que chama a rota.
- **Middleware como única proteção.** O `middleware.ts` pode ser contornado em versões vulneráveis e costuma ter `matcher` incompleto. Rotas sensíveis conferem a sessão de novo no próprio handler.
- **Server Actions sem autorização.** Funções com `"use server"` viram endpoints públicos. Cada ação confere quem está chamando e se essa pessoa pode alterar aquele registro.
- **Segredo em variável pública.** Tudo que começa com `NEXT_PUBLIC_` vai para o pacote do navegador. Chaves de serviço, de pagamento e de IA nunca levam esse prefixo.
- **Dados do servidor vazando para o cliente.** Props passadas de Server Component para Client Component são serializadas na página. Não passe o objeto inteiro do usuário ou do banco; selecione os campos.
- **IDOR em rotas dinâmicas.** Em `app/api/pedidos/[id]/route.ts`, buscar pelo id sem conferir o dono permite ler pedidos de outras pessoas trocando o número.
- **Redirecionamento aberto.** `redirect(searchParams.get('next'))` sem validar o destino leva o usuário para outro site depois do login.
- **SSRF em rotas que buscam URLs.** Rotas de pré-visualização, proxy de imagem ou importação que fazem `fetch` de uma URL enviada pelo usuário precisam de lista de destinos permitidos e bloqueio de endereços internos.
- **dangerouslySetInnerHTML com conteúdo do usuário.** Só com sanitização (por exemplo, DOMPurify) e de preferência nunca.
- **Cabeçalhos de segurança.** `next.config.js` ou o middleware devem definir CSP, `X-Frame-Options` ou `frame-ancestors` e HSTS.
- **Configuração de imagens ampla.** `images.remotePatterns` com curinga permite usar o otimizador de imagens como proxy para qualquer site.
- **Mensagens de erro detalhadas.** Handlers que devolvem `error.message` ou a pilha de erro expõem detalhes internos.
