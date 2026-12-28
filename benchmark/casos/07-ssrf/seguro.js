const express = require("express");
const router = express.Router();
const PERMITIDOS = new Set(["https://api.exemplo.com.br/status"]);

router.get("/previa", async (req, res) => {
  if (!PERMITIDOS.has(req.query.url)) return res.status(400).end();
  const resposta = await fetch(req.query.url);
  res.send(await resposta.text());
});

module.exports = router;
