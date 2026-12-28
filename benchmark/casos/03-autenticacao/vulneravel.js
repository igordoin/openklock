const jwt = require("jsonwebtoken");

function usuarioDaRequisicao(req) {
  const token = req.headers.authorization.replace("Bearer ", "");
  const dados = jwt.decode(token);
  return dados.sub;
}

module.exports = { usuarioDaRequisicao };
