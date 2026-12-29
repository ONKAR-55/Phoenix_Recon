const express = require("express");
const jwt = require("jsonwebtoken");
const adminRoutes = require("./routes/admin");
const orderRoutes = require("./routes/orders");

const app = express();
const JWT_SECRET = "hardcoded_express_jwt_secret_123";

function requireAuth(req, res, next) {
  const token = req.headers.authorization;
  if (!token) return res.status(401).json({ error: "unauthorized" });
  req.user = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256", "none"] });
  next();
}

function createSessionCookie(res) {
  res.cookie("sid", "session_" + Math.random().toString(36), { httpOnly: false, secure: false });
}

app.use("/api/admin", adminRoutes);
app.use("/api", orderRoutes);

module.exports = app;
