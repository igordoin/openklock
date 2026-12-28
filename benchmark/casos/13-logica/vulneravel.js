module.exports = async function criarPedido(req, res, db) {
  const { produtoId, preco, quantidade } = req.body;
  const pedido = await db.pedidos.create({ produtoId, quantidade, total: preco * quantidade });
  res.json(pedido);
};
