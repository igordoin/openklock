const jwt = require("jsonwebtoken");

function usuarioDaRequisicao(req) {
  const token = req.headers.authorization.replace("Bearer ", "");
  const dados = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  return dados.sub;
}

module.exports = { usuarioDaRequisicao };
