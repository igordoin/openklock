const multer = require("multer");
const upload = multer({
  dest: "armazenamento-privado/",
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype)),
});

module.exports = function rotas(app) {
  app.post("/avatar", upload.single("arquivo"), (req, res) => {
    res.json({ ok: true });
  });
};
