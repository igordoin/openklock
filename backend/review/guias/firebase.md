---
id: firebase
titulo: Firebase
aplica: baas=Firebase
---
No Firebase, o aplicativo acessa Firestore, Realtime Database e Storage direto do
navegador. A configuração do projeto (apiKey e afins) é pública e não protege nada. O que
protege os dados são os arquivos de regras: `firestore.rules`, `database.rules.json` e
`storage.rules`.

- **Regras abertas.** `allow read, write: if true;` ou `".read": true` deixa a coleção aberta para qualquer pessoa. Regras com data de expiração (`request.time < timestamp.date(...)`) são o modo de teste e costumam ficar esquecidas.
- **Só exigir login não basta.** `if request.auth != null` libera os dados de todos os usuários para qualquer conta criada. A regra precisa comparar o documento com `request.auth.uid`.
- **Escrita sem validar o conteúdo.** Regras de create e update devem limitar os campos aceitos e conferir que campos como `role`, `admin`, `saldo` ou `ownerId` não podem ser alterados pelo cliente.
- **Regra recursiva ampla.** `match /{document=**}` com permissão larga vale para todas as coleções, inclusive as criadas depois.
- **Storage sem dono.** Em `storage.rules`, caminhos de arquivo devem incluir o uid do usuário e a regra deve conferir o uid, o tipo e o tamanho do arquivo.
- **Cloud Functions chamáveis sem checagem.** Funções `onCall` recebem `context.auth`; precisam conferir se ele existe e se o usuário pode fazer aquela ação. Funções `onRequest` precisam validar o token manualmente.
- **Admin SDK no lugar errado.** Credenciais de conta de serviço (`firebase-admin`, arquivos JSON com `private_key`) ficam só no servidor e nunca no repositório.
- **Papel de administrador lido do documento do próprio usuário.** Se a regra confia em um campo que o usuário consegue escrever, ele se promove. Prefira custom claims definidas pelo servidor.
- **App Check desligado em recursos caros.** Funções e APIs que geram custo (IA, envio de e-mail) se beneficiam do App Check para dificultar chamadas fora do aplicativo.
- **Índices e consultas que expõem demais.** Uma consulta permitida que lista a coleção inteira entrega dados de terceiros, mesmo que a tela mostre só uma parte.
