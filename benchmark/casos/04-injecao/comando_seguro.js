const { execFile } = require("child_process");

function converter(req, res) {
  const nome = String(req.query.arquivo).replace(/[^\w.-]/g, "");
  execFile("convert", [nome, "saida.pdf"], (erro) => {
    res.json({ ok: !erro });
  });
}

module.exports = converter;
