const express = require("express");
const router = express.Router();

router.get("/previa", async (req, res) => {
  const resposta = await fetch(req.query.url);
  res.send(await resposta.text());
});

module.exports = router;
