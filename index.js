const express = require("express");

const app = express();
app.use(express.json());

app.get("/", (req, res) => {
  res.json({
    status: "online",
    message: "Lithos Connector is running"
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok"
  });
});

// Authentication for protected routes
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

// Protected test endpoint
app.get("/api/status", authenticate, (req, res) => {
  res.json({
    status: "authenticated",
    message: "Connector API is ready"
  });
});

// Lithos data endpoint (not implemented yet)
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
