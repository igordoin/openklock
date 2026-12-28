const { exec } = require("child_process");

function converter(req, res) {
  exec("convert " + req.query.arquivo + " saida.pdf", (erro) => {
    res.json({ ok: !erro });
  });
}

module.exports = converter;
