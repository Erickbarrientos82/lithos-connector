
const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const BASE_URL = process.env.BASE_URL || "https://handsome-mindfulness-production-5c3911a7.up.railway.app";
const REDIRECT_URI = `${BASE_URL}/connect/lithos/callback`;
const AUTH_URL = "https://my.lithospos.com/oauth/authorize";
const TOKEN_URL = "https://api.lithospos.com/v1/oauth/token";

const pendingStates = new Map();

app.get("/", (_req, res) => res.json({ status: "online", message: "Lithos Connector is running" }));

app.get("/health", (_req, res) => res.json({ status: "ok" }));

function authenticate(req, res, next) {
  const apiKey = process.env.CONNECTOR_API_KEY;
  if (!apiKey) {
    return res.status(503).json({ error: "Connector API key not configured" });
  }
  if (req.headers["x-api-key"] !== apiKey) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

app.get("/api/status", authenticate, (_req, res) => {
  res.json({ status: "authenticated", message: "Connector API is ready" });
});

app.get("/connect/lithos", (req, res) => {
  const clientId = process.env.LITHOS_CLIENT_ID;

  if (!clientId) {
    return res.status(503).json({
      status: "configuration_required",
      message: "Set LITHOS_CLIENT_ID in Railway variables."
    });
  }

  const state = crypto.randomBytes(32).toString("hex");
  pendingStates.set(state, Date.now());

  const authorizeUrl = new URL(AUTH_URL);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", clientId);
  authorizeUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authorizeUrl.searchParams.set("state", state);

  res.redirect(authorizeUrl.toString());
});

app.get("/connect/lithos/callback", async (req, res) => {
  const { code, state, error, error_description } = req.query;

  if (error) {
    return res.status(400).json({
      status: "authorization_failed",
      error: String(error),
      error_description: error_description ? String(error_description) : undefined
    });
  }

  if (typeof state !== "string" || !pendingStates.has(state)) {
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

  if (typeof code !== "string" || !code) {
    return res.status(400).json({
      status: "missing_code",
      message: "Authorization code was not received"
    });
  }

  const clientId = process.env.LITHOS_CLIENT_ID;
  const clientSecret = process.env.LITHOS_CLIENT_SECRET;

  if (!clientId || !clientSecret) {
    return res.status(503).json({
      status: "configuration_required",
      message: "OAuth client credentials are missing from Railway variables."
    });
  }

  try {
    const tokenResponse = await fetch(TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json"
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: clientId,
        client_secret: clientSecret
      })
    });

    const tokenData = await tokenResponse.json().catch(() => ({}));

    if (!tokenResponse.ok) {
      return res.status(tokenResponse.status).json({
        status: "token_exchange_failed",
        error: tokenData.error || "token_exchange_failed",
        error_description: tokenData.error_description || "Lithos rejected the token exchange."
      });
    }

    if (!tokenData.access_token) {
      return res.status(502).json({
        status: "invalid_token_response",
        message: "Lithos response did not contain an access token."
      });
    }

    return res.json({
      status: "oauth_token_received",
      message: "OAuth authorization succeeded and an access token was received. Secure token storage is not yet configured.",
      expires_in: tokenData.expires_in || null,
      next_step: "Configure encrypted token persistence before querying POS data."
    });

  } catch (_err) {
    return res.status(502).json({
      status: "token_exchange_error",
      message: "Could not reach the Lithos token service."
    });
  }
});

app.post("/api/lithos", authenticate, (_req, res) => {
  res.status(501).json({
    status: "pending",
    message: "Secure token storage and Lithos data queries are not configured yet."
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("Server running on port " + PORT);
});
