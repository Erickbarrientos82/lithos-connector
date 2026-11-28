
const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const BASE_URL =
  "https://handsome-mindfulness-production-5c3911a7.up.railway.app";

const REDIRECT_URI = `${BASE_URL}/connect/lithos/callback`;
const AUTH_URL = "https://oauth.lithospos.com/authorize";

// Temporary OAuth state storage
const pendingStates = new Map();

app.get("/", (req, res) => {
  res.json({
    status: "online",
    message: "Lithos Connector is running"
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

function authenticate(req, res, next) {
  const apiKey = process.env.CONNECTOR_API_KEY;

  if (!apiKey) {
    return res.status(503).json({
      error: "Connector API key not configured"
    });
  }

  const providedKey = req.headers["x-api-key"];

  if (providedKey !== apiKey) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();
}

app.get("/api/status", authenticate, (req, res) => {
  res.json({
    status: "authenticated",
    message: "Connector API is ready"
  });
});

// Begin Lithos authorization test
app.get("/connect/lithos", (req, res) => {
  const state = crypto.randomBytes(32).toString("hex");

  pendingStates.set(state, Date.now());

  const loginUrl = new URL(AUTH_URL);
  loginUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  loginUrl.searchParams.set("state", state);

  res.redirect(loginUrl.toString());
});

// Lithos OAuth callback test
app.get("/connect/lithos/callback", (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).json({
      status: "authorization_failed",
      error: String(error)
    });
  }

  if (!state || !pendingStates.has(state)) {
    return res.status(400).json({
      status: "invalid_state",
      message: "Invalid or expired authorization state"
    });
  }

  const createdAt = pendingStates.get(state);
  pendingStates.delete(state);

  if (Date.now() - createdAt > 10 * 60 * 1000) {
    return res.status(400).json({
      status: "expired",
      message: "Authorization attempt expired"
    });
  }

  if (!code) {
    return res.status(400).json({
      status: "missing_code",
      message: "Authorization code was not received"
    });
  }

  res.json({
    status: "callback_received",
    message:
      "Lithos returned an authorization code. Token exchange is not implemented yet."
  });
});

// Protected placeholder for future Lithos data integration
app.post("/api/lithos", authenticate, (req, res) => {
  res.status(501).json({
    status: "pending",
    message: "Lithos data integration is not configured yet"
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running on port ${PORT}`);
});
