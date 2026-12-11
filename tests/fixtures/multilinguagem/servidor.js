// Projeto vulnerável de propósito, usado só pelos testes das regras do Opengrep.
const { exec, execFile } = require("child_process");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`);
  execFile("ping", ["-c", "1", req.query.host]);           // seguro
  eval(req.query.code);
  res.redirect(req.query.next);
  jwt.verify(req.headers.token, chave, { algorithms: ["HS256", "none"] });
  res.cookie("sessao", id, { httpOnly: false });
  db.collection("u").find({ $where: "this.nome == '" + req.query.nome + "'" });
  crypto.createHash("md5").update(req.body.password);
  https.request({ host: "x", rejectUnauthorized: false });
  setTimeout(() => fazer(), 100);                           // seguro
});
