const express = require("express");
const cors = require("cors");
const app = express();

app.use(cors({ origin: ["https://app.exemplo.com.br"], credentials: true }));

module.exports = app;
