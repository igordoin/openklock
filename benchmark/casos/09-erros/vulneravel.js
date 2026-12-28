module.exports = function tratarErro(err, req, res, next) {
  res.status(500).json({ erro: err.message, pilha: err.stack });
};
