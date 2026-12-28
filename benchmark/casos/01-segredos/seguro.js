// Cliente de pagamento
const Stripe = require("stripe");
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);

module.exports = async function cobrar(valor) {
  return stripe.paymentIntents.create({ amount: valor, currency: "brl" });
};
