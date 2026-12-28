module.exports = async function criarPedido(req, res, db) {
  const { produtoId, quantidade } = req.body;
  const produto = await db.produtos.findById(produtoId);
  const pedido = await db.pedidos.create({ produtoId, quantidade, total: produto.preco * quantidade });
  res.json(pedido);
};
