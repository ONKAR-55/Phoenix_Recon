const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const axios = require("axios");
const child_process = require("child_process");

const router = express.Router();

function hashLegacyToken(raw) {
  return crypto.createHash("md5").update(raw).digest("hex");
}

// Planted SQL injection + IDOR/BOLA
router.get("/users/:id/profile", (req, res) => {
  const uid = req.params.id;
  const rows = db.query("SELECT * FROM users WHERE id = " + uid);
  return res.json(rows);
});

// Planted Command Injection
router.post("/tools/ping", (req, res) => {
  const host = req.body.host;
  child_process.exec("ping -c 1 " + host, (err, stdout) => res.send(stdout));
});

// Planted SSRF
router.get("/proxy", async (req, res) => {
  const resp = await axios.get(req.query.url);
  return res.send(resp.data);
});

// Planted Path Traversal
router.get("/files", (req, res) => {
  const target = path.join(__dirname, "uploads", req.query.file);
  fs.readFile(target, "utf8", (err, data) => res.send(data));
});

// Planted Business-Logic flaw: trusting req.body.price / discountPercent
router.post("/orders/checkout", (req, res) => {
  const total = req.body.price * (1 - (req.body.discountPercent || 0) / 100);
  return res.json({ charged: total, hash: hashLegacyToken(String(total)) });
});

module.exports = router;
