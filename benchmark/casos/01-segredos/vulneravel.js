// Cliente de pagamento
const Stripe = require("stripe");
const stripe = Stripe("sk_test_51NfakeAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefGHIJ");

module.exports = async function cobrar(valor) {
  return stripe.paymentIntents.create({ amount: valor, currency: "brl" });
};
