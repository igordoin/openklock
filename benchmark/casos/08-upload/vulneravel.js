const multer = require("multer");
const upload = multer({ dest: "public/uploads/" });

module.exports = function rotas(app) {
  app.post("/avatar", upload.single("arquivo"), (req, res) => {
    res.json({ caminho: req.file.path });
  });
};
