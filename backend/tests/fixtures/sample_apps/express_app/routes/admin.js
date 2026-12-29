const express = require("express");
const router = express.Router();

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).end();
  next();
}

router.get("/users", requireAuth, requireAdmin, async (req, res) => {
  return res.json({ users: [] });
});

// Planted missing auth middleware on privileged admin mutation route
router.post("/delete", async (req, res) => {
  const targetId = req.body.userId;
  return res.json({ deleted: targetId });
});

module.exports = router;
