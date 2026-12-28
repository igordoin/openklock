---
id: sessao-jwt
titulo: Sessões e tokens JWT
aplica: auth=JWT (jsonwebtoken),JWT (jose),JWT (PyJWT),Passport,Lucia,NextAuth,Auth.js,Better Auth
---
Login feito à mão tem muitos detalhes. Cada um deles, esquecido, vira uma forma de entrar
na conta de outra pessoa.

- **Token sem verificação.** Decodificar o JWT (`jwt.decode`, `atob` no payload) não confere a assinatura. Toda leitura de token no servidor usa a função de verificação.
- **Algoritmo aberto.** A verificação fixa o algoritmo esperado (por exemplo `algorithms: ['HS256']`); aceitar `none` ou trocar RS256 por HS256 permite forjar tokens.
- **Segredo fraco.** Segredos como `secret`, `changeme` ou o do tutorial são quebrados em minutos. Use pelo menos 32 bytes aleatórios vindos do ambiente.
- **Token sem expiração.** `jwt.sign` sem `expiresIn` gera um token que vale para sempre. Defina validade curta e renovação.
- **Papel dentro do token aceito sem conferir.** Se o servidor confia no campo `role` do token e o token é emitido com dados enviados pelo cliente, o usuário escolhe o próprio papel.
- **Senha com hash fraco.** Senhas são guardadas com bcrypt, scrypt ou argon2, nunca com md5, sha1 ou sha256 simples.
- **Recuperação de senha.** Tokens de redefinição precisam ser aleatórios, de uso único e com prazo curto, e a resposta não deve revelar se o e-mail existe.
- **Cookie de sessão sem flags.** `HttpOnly`, `Secure` e `SameSite` em cookies de sessão.
- **Logout que não invalida.** Com JWT puro, sair só apaga o token no navegador. Para revogar de verdade, é preciso lista de revogação ou sessões no servidor.
- **Sem limite de tentativas.** Login, segundo fator e recuperação de senha sem rate limit permitem adivinhação por força bruta.
