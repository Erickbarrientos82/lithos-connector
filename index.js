const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
app.use(express.json());

const BASE_URL =
  process.env.BASE_URL ||
  "https://handsome-mindfulness-production-5c3911a7.up.railway.app";

const REDIRECT_URI = `${BASE_URL}/connect/lithos/callback`;
const AUTH_URL = "https://my.lithospos.com/oauth/authorize";
const TOKEN_URL = "https://api.lithospos.com/v1/oauth/token";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 30000,
  max: 5
});

const refreshLocks = new Map();

function getEncryptionKey() {
  const key = process.env.TOKEN_ENCRYPTION_KEY;
  if (!key || !/^[a-f0-9]{64}$/i.test(key)) {
    throw new Error("Invalid TOKEN_ENCRYPTION_KEY");
  }
  return Buffer.from(key, "hex");
}

function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [
    iv.toString("hex"),
    cipher.getAuthTag().toString("hex"),
    encrypted.toString("hex")
  ].join(":");
}

function decrypt(value) {
  const [ivHex, tagHex, encryptedHex] = value.split(":");
  if (!ivHex || !tagHex || !encryptedHex) {
    throw new Error("Invalid encrypted token");
  }
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    getEncryptionKey(),
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return Buffer.concat([
    decipher.update(Buffer.from(encryptedHex, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function authenticate(req, res, next) {
  const apiKey = process.env.CONNECTOR_API_KEY;
  if (!apiKey) {
    return res.status(503).json({ error: "API key not configured" });
  }
  if (req.headers["x-api-key"] !== apiKey) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

async function initializeDatabase() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is missing");
  }
  await pool.query("SELECT NOW()");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS lithos_oauth_states (
      state_hash TEXT PRIMARY KEY,
      verifier_encrypted TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS lithos_connections (
      merchant_id TEXT PRIMARY KEY,
      refresh_token_encrypted TEXT NOT NULL,
      access_token_encrypted TEXT NOT NULL,
      access_expires_at TIMESTAMPTZ NOT NULL,
      refresh_expires_at TIMESTAMPTZ,
      api_base_url TEXT NOT NULL,
      scope TEXT,
      status TEXT NOT NULL DEFAULT 'connected',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  console.log("PostgreSQL connected and tables verified");
}

async function exchangeCode(code, verifier) {
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json"
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: process.env.LITHOS_CLIENT_ID,
      client_secret: process.env.LITHOS_CLIENT_SECRET,
      code_verifier: verifier
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(
      `Lithos token exchange failed: ${data.code || data.error || response.status}`
    );
  }
  return data;
}

async function saveConnection(merchantId, data) {
  if (!merchantId || !data.access_token || !data.refresh_token) {
    throw new Error("Incomplete token response from Lithos");
  }
  await pool.query(
    `
    INSERT INTO lithos_connections (
      merchant_id, refresh_token_encrypted, access_token_encrypted,
      access_expires_at, refresh_expires_at, api_base_url, scope,
      status, updated_at
    )
    VALUES (
      $1, $2, $3,
      NOW() + ($4 * INTERVAL '1 second'),
      CASE WHEN $5::bigint IS NULL THEN NULL
        ELSE NOW() + ($5 * INTERVAL '1 second') END,
      $6, $7, 'connected', NOW()
    )
    ON CONFLICT (merchant_id) DO UPDATE SET
      refresh_token_encrypted = EXCLUDED.refresh_token_encrypted,
      access_token_encrypted = EXCLUDED.access_token_encrypted,
      access_expires_at = EXCLUDED.access_expires_at,
      refresh_expires_at = EXCLUDED.refresh_expires_at,
      api_base_url = EXCLUDED.api_base_url,
      scope = EXCLUDED.scope,
      status = 'connected',
      updated_at = NOW()
    `,
    [
      String(merchantId),
      encrypt(data.refresh_token),
      encrypt(data.access_token),
      Number(data.expires_in || 900),
      data.refresh_token_expires_in ? Number(data.refresh_token_expires_in) : null,
      data.api_base_url || "https://api.lithospos.com/v1/",
      data.scope || null
    ]
  );
}

async function getValidAccessToken(merchantId) {
  const id = String(merchantId);
  if (refreshLocks.has(id)) return refreshLocks.get(id);
  const operation = refreshAccessToken(id);
  refreshLocks.set(id, operation);
  try {
    return await operation;
  } finally {
    refreshLocks.delete(id);
  }
}

async function refreshAccessToken(merchantId) {
  const client = await pool.connect();
  let lockAcquired = false;
  try {
    await client.query("SELECT pg_advisory_lock(hashtext($1))", [merchantId]);
    lockAcquired = true;

    const result = await client.query(
      `SELECT * FROM lithos_connections
       WHERE merchant_id = $1 AND status = 'connected'`,
      [merchantId]
    );
    if (!result.rows.length) throw new Error("Merchant is not connected");

    const connection = result.rows[0];
    if (new Date(connection.access_expires_at).getTime() > Date.now() + 60000) {
      return {
        accessToken: decrypt(connection.access_token_encrypted),
        apiBaseUrl: connection.api_base_url
      };
    }

    const refreshToken = decrypt(connection.refresh_token_encrypted);
    const response = await fetch(TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: process.env.LITHOS_CLIENT_ID,
        client_secret: process.env.LITHOS_CLIENT_SECRET
      })
    });
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      if (data.error === "invalid_grant") {
        await client.query(
          `UPDATE lithos_connections
           SET status = 'disconnected', updated_at = NOW()
           WHERE merchant_id = $1`,
          [merchantId]
        );
      }
      throw new Error(
        `Token refresh failed: ${data.code || data.error || response.status}`
      );
    }

    if (!data.access_token || !data.refresh_token) {
      throw new Error("Lithos did not return renewed tokens");
    }

    await client.query(
      `
      UPDATE lithos_connections SET
        refresh_token_encrypted = $2,
        access_token_encrypted = $3,
        access_expires_at = NOW() + ($4 * INTERVAL '1 second'),
        refresh_expires_at = CASE WHEN $5::bigint IS NULL
          THEN refresh_expires_at
          ELSE NOW() + ($5 * INTERVAL '1 second') END,
        api_base_url = $6,
        scope = $7,
        updated_at = NOW()
      WHERE merchant_id = $1
      `,
      [
        merchantId,
        encrypt(data.refresh_token),
        encrypt(data.access_token),
        Number(data.expires_in || 900),
        data.refresh_token_expires_in ? Number(data.refresh_token_expires_in) : null,
        data.api_base_url || connection.api_base_url,
        data.scope || connection.scope
      ]
    );
    return {
      accessToken: data.access_token,
      apiBaseUrl: data.api_base_url || connection.api_base_url
    };
  } finally {
    if (lockAcquired) {
      try {
        await client.query("SELECT pg_advisory_unlock(hashtext($1))", [merchantId]);
      } catch (error) {
        console.error("Database lock release error:", error.message);
      }
    }
    client.release();
  }
}

function guatemalaDate(date) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Guatemala",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function isValidDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }
  const date = new Date(`${value}T12:00:00Z`);
  return !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value;
}

app.get("/", (_req, res) => {
  res.json({ status: "online", message: "Lithos Connector is running" });
});

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected" });
  } catch (error) {
    console.error("Health check error:", error.message);
    res.status(503).json({ status: "error", database: "unavailable" });
  }
});

/* DiagnÃ³stico y prueba de lectura de LithosPOS */
app.get("/diagnostics", authenticate, async (_req, res) => {
  try {
    const merchantId = process.env.LITHOS_MERCHANT_ID;
    if (!merchantId) {
      return res.status(503).json({
        status: "error",
        message: "Merchant ID is not configured"
      });
    }

    const connection = await getValidAccessToken(merchantId);
    async function readLithos(resource) {
      const url = new URL(resource, connection.apiBaseUrl);
      url.searchParams.set("page", "1");
      url.searchParams.set("limit", "5");
      const response = await fetch(url, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${connection.accessToken}`,
          Accept: "application/json"
        }
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const error = new Error(
          `${resource}: ${data.code || data.error || response.status}`
        );
        error.status = response.status;
        throw error;
      }
      return data;
    }

    const [stores, items, categories] = await Promise.all([
      readLithos("stores"),
      readLithos("items"),
      readLithos("categories")
    ]);

    res.json({
      status: "success",
      merchant_id: String(merchantId),
      api_connection: "connected",
      tests: {
        stores: {
          success: true,
          total: stores.meta?.total ?? stores.data?.length ?? null
        },
        items: {
          success: true,
          total: items.meta?.total ?? items.data?.length ?? null
        },
        categories: {
          success: true,
          total: categories.meta?.total ?? categories.data?.length ?? null
        }
      },
      message: "LithosPOS read-only tests completed"
    });
  } catch (error) {
    console.error("Lithos read test error:", error.message);
    res.status(502).json({
      status: "error",
      message: "Lithos API read test failed",
      http_status: error.status || null
    });
  }
});

/*
 * Prueba de reportes de ventas, solo lectura y solo Sandbox.
 * Rechaza cualquier comercio distinto del merchant 15010.
 * ParÃ¡metros opcionales: ?from=YYYY-MM-DD&to=YYYY-MM-DD&storeId=123
 */
app.get("/sandbox-sales-test", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");
  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "This test endpoint is restricted to Sandbox merchant 15010."
    });
  }

  const today = guatemalaDate(new Date());
  const firstDay = new Date(`${today}T12:00:00Z`);
  firstDay.setUTCDate(firstDay.getUTCDate() - 29);
  const from = req.query.from || firstDay.toISOString().slice(0, 10);
  const to = req.query.to || today;

  if (!isValidDate(from) || !isValidDate(to) || from > to) {
    return res.status(400).json({
      status: "error",
      message: "Use valid dates in YYYY-MM-DD format and ensure from is not after to."
    });
  }

  const storeId = req.query.storeId;
  if (storeId !== undefined && !/^\d+$/.test(String(storeId))) {
    return res.status(400).json({
      status: "error",
      message: "storeId must be numeric."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);

    async function readReport(endpoint, paginated) {
      const base = connection.apiBaseUrl.endsWith("/")
        ? connection.apiBaseUrl
        : `${connection.apiBaseUrl}/`;
      const url = new URL(`reports/${endpoint}`, base);
      url.searchParams.set("from", from);
      url.searchParams.set("to", to);
      if (storeId !== undefined) {
        url.searchParams.set("storeId", String(storeId));
      }
      if (paginated) {
  const page = String(req.query.page || "1");
  const limit = String(req.query.limit || "10");

  if (!/^\d+$/.test(page) || Number(page) < 1 ||
      !/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > 100) {
    throw new Error("Invalid page or limit.");
  }

  url.searchParams.set("page", page);
  url.searchParams.set("limit", limit);
}
      const response = await fetch(url, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${connection.accessToken}`,
          Accept: "application/json"
        }
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        return {
          success: false,
          http_status: response.status,
          error: body.code || body.error || body.message ||
            "Lithos report request failed"
        };
      }
      return {
        success: true,
        data: body.data ?? body,
        meta: body.meta ?? null
      };
    }

    const definitions = [
      ["business_summary", "business-summary", false],
      ["items", "items", true],
      ["payment_types", "pay-types", true],
      ["sales", "sales", true]
    ];

    const reports = {};
    for (const [key, endpoint, paginated] of definitions) {
      try {
        reports[key] = await readReport(endpoint, paginated);
      } catch (error) {
        console.error(`Sandbox report ${key} error:`, error.message);
        reports[key] = {
          success: false,
          error: "Could not complete this report request."
        };
      }
    }

    const succeeded = Object.values(reports).filter(report => report.success).length;
    res.json({
      status: succeeded === definitions.length ? "success" :
        succeeded > 0 ? "partial_success" : "error",
      environment: "Sandbox",
      merchant_id: merchantId,
      period: { from, to },
      store_id: storeId === undefined ? null : String(storeId),
      note: "Read-only test. Row reports return page 1 with up to 10 records; use meta for pagination.",
      reports
    });
  } catch (error) {
    console.error("Sandbox sales test error:", error.message);
    res.status(502).json({
      status: "error",
      message: "Could not run the Sandbox sales reports."
    });
  }
});

app.get("/api/status", authenticate, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT COUNT(*)::int AS connections
       FROM lithos_connections
       WHERE status = 'connected'`
    );
    res.json({
      status: "authenticated",
      database: "connected",
      connected_merchants: result.rows[0].connections
    });
  } catch (error) {
    console.error("Status query error:", error.message);
    res.status(500).json({ error: "Database query failed" });
  }
});

app.get("/connect/lithos", async (_req, res) => {
  try {
    if (!process.env.LITHOS_CLIENT_ID || !process.env.LITHOS_CLIENT_SECRET) {
      return res.status(503).json({
        error: "Lithos credentials are not configured"
      });
    }

    const state = crypto.randomBytes(32).toString("hex");
    const verifier = crypto.randomBytes(48).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const stateHash = crypto.createHash("sha256").update(state).digest("hex");

    await pool.query(
      `INSERT INTO lithos_oauth_states
       (state_hash, verifier_encrypted, expires_at)
       VALUES ($1, $2, NOW() + INTERVAL '10 minutes')`,
      [stateHash, encrypt(verifier)]
    );

    const url = new URL(AUTH_URL);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", process.env.LITHOS_CLIENT_ID);
    url.searchParams.set("redirect_uri", REDIRECT_URI);
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    res.redirect(url.toString());
  } catch (error) {
    console.error("OAuth start error:", error.message);
    res.status(500).json({ error: "Could not start Lithos authorization" });
  }
});

app.get("/connect/lithos/callback", async (req, res) => {
  const { code, state, error } = req.query;
  if (typeof state !== "string") {
    return res.status(400).json({ error: "Invalid authorization state" });
  }

  try {
    const stateHash = crypto.createHash("sha256").update(state).digest("hex");
    const stateResult = await pool.query(
      `DELETE FROM lithos_oauth_states
       WHERE state_hash = $1 AND expires_at > NOW()
       RETURNING verifier_encrypted`,
      [stateHash]
    );
    if (!stateResult.rows.length) {
      return res.status(400).json({
        error: "Invalid, expired, or already used authorization state"
      });
    }
    if (error) {
      return res.status(400).json({
        status: "authorization_denied",
        error: String(error)
      });
    }
    if (typeof code !== "string" || !code) {
      return res.status(400).json({ error: "Authorization code missing" });
    }

    const verifier = decrypt(stateResult.rows[0].verifier_encrypted);
    const tokenData = await exchangeCode(code, verifier);
    const merchantId = tokenData.merchant_id || req.query.merchant_id;
    if (!merchantId) {
      return res.status(502).json({
        error: "Lithos did not return a merchant ID"
      });
    }

    await saveConnection(merchantId, tokenData);
    res.json({
      status: "connected",
      message: "Lithos authorization succeeded. Tokens saved securely.",
      merchant_id: String(merchantId)
    });
  } catch (error) {
    console.error("OAuth callback error:", error.message);
    res.status(502).json({
      status: "connection_error",
      message: "Could not complete or save the Lithos connection"
    });
  }
});

app.get("/api/lithos/connections", authenticate, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT merchant_id, status, api_base_url, scope,
              access_expires_at, refresh_expires_at, updated_at
       FROM lithos_connections
       ORDER BY updated_at DESC`
    );
    res.json({ connections: result.rows });
  } catch (error) {
    console.error("Connections query error:", error.message);
    res.status(500).json({ error: "Could not read connections" });
  }
});

app.post("/api/lithos/refresh/:merchantId", authenticate, async (req, res) => {
  try {
    const result = await getValidAccessToken(req.params.merchantId);
    res.json({
      status: "ready",
      merchant_id: req.params.merchantId,
      api_base_url: result.apiBaseUrl,
      message: "A valid Lithos access token is available"
    });
  } catch (error) {
    console.error("Refresh endpoint error:", error.message);
    res.status(502).json({
      status: "refresh_failed",
      message: "Could not obtain a valid Lithos access token"
    });
  }
});

/*
 * Auditoría integral de lectura, solo Sandbox merchant 15010.
 * Recupera páginas de los recursos documentados del Full API.
 */
app.get("/sandbox-full-audit", authenticate, async (_req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "This audit endpoint is restricted to Sandbox merchant 15010."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const resources = [
      "stores",
      "items",
      "categories",
      "brands",
      "units",
      "kitchens",
      "variant-attributes",
      "modifiers",
      "menus",
      "combo-slots",
      "stock-adjustments",
      "stock-transfers",
      "recipes",
      "productions",
      "purchase-orders",
      "customers",
      "reservations",
      "taxes",
      "online-orders"
    ];

    async function readAll(resource) {
      const rows = [];
      let page = 1;
      let reportedTotal = null;
      const limit = 100;

      while (page <= 100) {
        const url = new URL(resource, base);
        url.searchParams.set("page", String(page));
        url.searchParams.set("limit", String(limit));

        const response = await fetch(url, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${connection.accessToken}`,
            Accept: "application/json"
          }
        });

        const body = await response.json().catch(() => ({}));

        if (!response.ok) {
          return {
            success: false,
            http_status: response.status,
            error: body.code || body.error || body.message ||
              "Lithos API read failed",
            rows_read: rows.length,
            data: rows
          };
        }

        const batch = Array.isArray(body.data) ? body.data : [];
        rows.push(...batch);

        if (body.meta && Number.isFinite(Number(body.meta.total))) {
          reportedTotal = Number(body.meta.total);
        }

        if (!body.meta || batch.length === 0 ||
            (reportedTotal !== null && rows.length >= reportedTotal) ||
            batch.length < limit) {
          break;
        }

        page += 1;
      }

      return {
        success: true,
        rows_read: rows.length,
        reported_total: reportedTotal,
        complete: reportedTotal !== null
          ? rows.length >= reportedTotal
          : page <= 100 && (rows.length === 0 || rows.length % limit !== 0),
        data: rows
      };
    }

    const results = await Promise.all(
      resources.map(async resource => {
        try {
          return [resource, await readAll(resource)];
        } catch (error) {
          console.error(`Sandbox audit ${resource} error:`, error.message);
          return [resource, {
            success: false,
            error: "Request failed before a response was received."
          }];
        }
      })
    );

    const checks = Object.fromEntries(results);
    const succeeded = Object.values(checks).filter(x => x.success).length;

    res.json({
      status: succeeded === resources.length ? "success" :
        succeeded > 0 ? "partial_success" : "error",
      environment: "Sandbox",
      merchant_id: merchantId,
      read_only: true,
      resources_tested: resources.length,
      resources_succeeded: succeeded,
      note: "No data was created, updated, or deleted. A successful empty list means the endpoint responded but returned no records.",
      checks
    });
  } catch (error) {
    console.error("Sandbox full audit error:", error.message);
    res.status(502).json({
      status: "error",
      message: "Could not run the Sandbox full API audit."
    });
  }
});

/*
 * Auditoría de ajustes y transferencias.
 * Solo GET. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-stock-movements-audit", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Restricted to Sandbox merchant 15010."
    });
  }

  const { fromDate, toDate, search, sort, order } = req.query;

  const validDate = value =>
    !value || /^\d{4}-\d{2}-\d{2}$/.test(value);

  if (!validDate(fromDate) || !validDate(toDate)) {
    return res.status(400).json({
      status: "error",
      message: "Dates must use YYYY-MM-DD."
    });
  }

  if (fromDate && toDate && fromDate > toDate) {
    return res.status(400).json({
      status: "error",
      message: "fromDate cannot be after toDate."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    async function readResource(resource) {
      const rows = [];
      let page = 1;
      let reportedTotal = null;
      const limit = 100;

      while (page <= 100) {
        const url = new URL(resource, base);
        url.searchParams.set("page", String(page));
        url.searchParams.set("limit", String(limit));

        if (fromDate) url.searchParams.set("fromDate", fromDate);
        if (toDate) url.searchParams.set("toDate", toDate);
        if (search) url.searchParams.set("search", String(search));
        if (sort) url.searchParams.set("sort", String(sort));
        if (order) url.searchParams.set("order", String(order));

        const response = await fetch(url, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${connection.accessToken}`,
            Accept: "application/json"
          }
        });

        const body = await response.json().catch(() => ({}));

        if (!response.ok) {
          return {
            success: false,
            http_status: response.status,
            error: body.code || body.error || body.message ||
              "Lithos API read failed",
            rows_read: rows.length,
            data: rows
          };
        }

        const batch = Array.isArray(body.data) ? body.data : [];
        rows.push(...batch);

        if (body.meta && Number.isFinite(Number(body.meta.total))) {
          reportedTotal = Number(body.meta.total);
        }

        if (!body.meta || batch.length === 0 ||
            (reportedTotal !== null && rows.length >= reportedTotal) ||
            batch.length < limit) {
          break;
        }

        page++;
      }

      return {
        success: true,
        rows_read: rows.length,
        reported_total: reportedTotal,
        complete: reportedTotal !== null
          ? rows.length >= reportedTotal
          : page <= 100 && (rows.length === 0 || rows.length % limit !== 0),
        data: rows
      };
    }

    const [adjustments, transfers] = await Promise.all([
      readResource("stock-adjustments"),
      readResource("stock-transfers")
    ]);

    res.json({
      status: adjustments.success && transfers.success
        ? "success" : "partial_success",
      environment: "Sandbox",
      merchant_id: merchantId,
      read_only: true,
      filters: { fromDate, toDate, search, sort, order },
      adjustments,
      transfers,
      note: "GET requests only. No business records were modified."
    });
  } catch (error) {
    console.error("Stock movements audit error:", error.message);
    res.status(502).json({
      status: "error",
      message: "Could not run stock movements audit."
    });
  }
});

/*
 * Diagnóstico de modificadores.
 * Solo lectura y exclusivamente Sandbox merchant 15010.
 */
/*
 * Consulta completa de un modificador y sus opciones.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-modifier-detail/:id", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const modifierId = String(req.params.id || "");

  if (!/^\d+$/.test(modifierId) || Number(modifierId) <= 0) {
    return res.status(400).json({
      status: "error",
      message: "Invalid modifier ID."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);

    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const url = new URL(`modifiers/${modifierId}/full`, base);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${connection.accessToken}`,
        Accept: "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(response.status).json({
        status: "error",
        environment: "Sandbox",
        merchant_id: merchantId,
        modifier_id: Number(modifierId),
        read_only: true,
        http_status: response.status,
        error: body.code || body.error || body.message ||
          "LithosPOS modifier detail request failed."
      });
    }

    const data = body.data ?? body;

    return res.json({
      status: "success",
      environment: "Sandbox",
      merchant_id: merchantId,
      modifier_id: Number(modifierId),
      read_only: true,
      options_count: Array.isArray(data.Options)
        ? data.Options.length
        : null,
      data,
      note: "Read-only query. No modifier data was changed."
    });

  } catch (error) {
    console.error("Modifier detail error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not retrieve modifier details."
    });
  }
});
/*
 * Auditoría de catálogo, precios y existencias.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-catalogue-audit", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const storeId = String(req.query.storeId || "1");

  if (!/^\d+$/.test(storeId)) {
    return res.status(400).json({
      status: "error",
      message: "Invalid storeId."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    async function getJson(path) {
      const url = new URL(path, base);

      const response = await fetch(url, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${connection.accessToken}`,
          Accept: "application/json"
        }
      });

      const body = await response.json().catch(() => ({}));

      if (!response.ok) {
        return {
          success: false,
          http_status: response.status,
          error: body.code || body.error || body.message || "API error"
        };
      }

      return {
        success: true,
        data: body.data ?? body,
        meta: body.meta ?? null
      };
    }

    // Consultar todos los artículos de la tienda.
    const items = [];
    let page = 1;
    let reportedTotal = null;
    const limit = 100;

    while (page <= 100) {
      const url = new URL("items", base);
      url.searchParams.set("storeId", storeId);
      url.searchParams.set("page", String(page));
      url.searchParams.set("limit", String(limit));

      const response = await fetch(url, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${connection.accessToken}`,
          Accept: "application/json"
        }
      });

      const body = await response.json().catch(() => ({}));

      if (!response.ok) {
        return res.status(502).json({
          status: "error",
          environment: "Sandbox",
          http_status: response.status,
          message: "Could not retrieve catalogue."
        });
      }

      const batch = Array.isArray(body.data) ? body.data : [];
      items.push(...batch);

      if (body.meta && Number.isFinite(Number(body.meta.total))) {
        reportedTotal = Number(body.meta.total);
      }

      if (
        !body.meta ||
        batch.length === 0 ||
        (reportedTotal !== null && items.length >= reportedTotal) ||
        batch.length < limit
      ) {
        break;
      }

      page++;
    }

    // Consultar detalle y definición de cada artículo.
    const details = new Array(items.length);
    let nextIndex = 0;

    async function worker() {
      while (true) {
        const index = nextIndex++;

        if (index >= items.length) return;

        const item = items[index];
        const id = Number(item.id);

        if (!Number.isInteger(id) || id <= 0) {
          details[index] = {
            id: item.id ?? null,
            list_row: item,
            store_detail: {
              success: false,
              error: "Invalid item ID"
            },
            full_definition: {
              success: false,
              error: "Invalid item ID"
            }
          };
          continue;
        }

        const [storeDetail, fullDefinition] = await Promise.all([
          getJson(`items/${id}?storeId=${encodeURIComponent(storeId)}`),
          getJson(`items/${id}/full`)
        ]);

        details[index] = {
          id,
          list_row: item,
          store_detail: storeDetail,
          full_definition: fullDefinition
        };
      }
    }

    await Promise.all(
      Array.from(
        { length: Math.min(5, items.length) },
        () => worker()
      )
    );

    const storeOk = details.filter(
      item => item.store_detail?.success
    ).length;

    const fullOk = details.filter(
      item => item.full_definition?.success
    ).length;

    const paginationComplete = reportedTotal !== null
      ? items.length >= reportedTotal
      : page <= 100 && (items.length === 0 || items.length % limit !== 0);


    // Clasificación automática del catálogo LithosPOS.
    function getField(obj, names) {
      if (!obj || typeof obj !== "object") return undefined;

      for (const [key, value] of Object.entries(obj)) {
        if (names.includes(key.toLowerCase())) return value;
      }

      for (const value of Object.values(obj)) {
        if (value && typeof value === "object") {
          const found = getField(value, names);
          if (found !== undefined) return found;
        }
      }

      return undefined;
    }

    function toBoolean(value) {
      if (value === true || value === 1 || value === "1" || value === "true") return true;
      if (value === false || value === 0 || value === "0" || value === "false") return false;
      return null;
    }

    const classifiedItems = details.map(item => {
      const definition = item.full_definition?.success
        ? item.full_definition.data
        : null;

      const isService = toBoolean(getField(definition, ["isservice"]));
      const canSale = toBoolean(getField(definition, ["cansale"]));
      const stockable = toBoolean(getField(definition, ["stockable"]));

      let classification = "unknown";

      if (isService === true) classification = "service";
      else if (isService === false && canSale === true) classification = "sale_product";
      else if (isService === false && stockable === true) classification = "inventory_item";
      else if (isService === false && canSale === false) classification = "non_sale_item";

      return {
        ...item,
        classification,
        catalogue_flags: {
          is_service: isService,
          can_sale: canSale,
          stockable
        }
      };
    });

    const classificationSummary = {
      services: classifiedItems.filter(x => x.classification === "service").length,
      sale_products: classifiedItems.filter(x => x.classification === "sale_product").length,
      inventory_items: classifiedItems.filter(x => x.classification === "inventory_item").length,
      non_sale_items: classifiedItems.filter(x => x.classification === "non_sale_item").length,
      unknown: classifiedItems.filter(x => x.classification === "unknown").length
    };
    res.json({
      status:
        paginationComplete &&
        storeOk === items.length &&
        fullOk === items.length
          ? "success"
          : "partial_success",

      environment: "Sandbox",
      merchant_id: merchantId,
      store_id: storeId,
      read_only: true,

      items_listed: items.length,
      reported_total: reportedTotal,
      pagination_complete: paginationComplete,

      store_details_succeeded: storeOk,
      full_definitions_succeeded: fullOk,

      note: "Read-only audit. No records were created, updated or deleted.",

      classification_summary: classificationSummary,
items: classifiedItems
    });

  } catch (error) {
    console.error("Sandbox catalogue audit error:", error.message);

    res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not complete catalogue audit."
    });
  }
});
/*
 * Auditoría de reportes de ventas.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-sales-audit", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const { from, to, storeId } = req.query;

  const validDate = value =>
    typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}$/.test(value) &&
    !Number.isNaN(Date.parse(value + "T00:00:00Z"));

  if (!validDate(from) || !validDate(to) || from > to) {
    return res.status(400).json({
      status: "error",
      message: "Provide valid from and to dates (YYYY-MM-DD)."
    });
  }

  if (storeId && !/^\d+$/.test(String(storeId))) {
    return res.status(400).json({
      status: "error",
      message: "Invalid storeId."
    });
  }

  const days =
    (Date.parse(to + "T00:00:00Z") -
     Date.parse(from + "T00:00:00Z")) / 86400000 + 1;

  if (days > 31) {
    return res.status(400).json({
      status: "error",
      message: "Maximum period for this audit is 31 days."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    async function readReport(name, paginated) {
      const rows = [];
      let page = 1;
      let total = null;

      while (page <= 100) {
        const url = new URL(`reports/${name}`, base);

        url.searchParams.set("from", from);
        url.searchParams.set("to", to);

        if (storeId) {
          url.searchParams.set("storeId", String(storeId));
        }

        if (paginated) {
          url.searchParams.set("page", String(page));
          url.searchParams.set("limit", "100");
        }

        const response = await fetch(url, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${connection.accessToken}`,
            Accept: "application/json"
          }
        });

        const body = await response.json().catch(() => ({}));

        if (!response.ok) {
          return {
            success: false,
            http_status: response.status,
            error: body.code || body.error || body.message ||
              "Lithos API error",
            data: rows
          };
        }

        if (!paginated) {
          return {
            success: true,
            data: body.data ?? body
          };
        }

        const batch = Array.isArray(body.data) ? body.data : [];
        rows.push(...batch);

        if (body.meta && Number.isFinite(Number(body.meta.total))) {
          total = Number(body.meta.total);
        }

        if (
          !body.meta ||
          batch.length === 0 ||
          batch.length < 100 ||
          (total !== null && rows.length >= total)
        ) {
          break;
        }

        page++;
      }

      return {
        success: true,
        rows_read: rows.length,
        reported_total: total,
        pagination_complete: total !== null
          ? rows.length >= total
          : page <= 100 && (rows.length === 0 || rows.length % 100 !== 0),
        data: rows
      };
    }

    const reports = [
      ["business-summary", false],
      ["items", true],
      ["pay-types", true],
      ["sales", true],
      ["daily-sales", false]
    ];

    const results = await Promise.all(
      reports.map(async ([name, paginated]) => {
        try {
          return [
            name,
            await readReport(name, paginated)
          ];
        } catch (error) {
          return [
            name,
            {
              success: false,
              error: "Request failed."
            }
          ];
        }
      })
    );

    const checks = Object.fromEntries(results);
    const succeeded = Object.values(checks)
      .filter(result => result.success).length;

    res.json({
      status: succeeded === reports.length
        ? "success"
        : succeeded > 0
          ? "partial_success"
          : "error",

      environment: "Sandbox",
      merchant_id: merchantId,
      store_id: storeId || null,
      period: { from, to, days },
      read_only: true,
      reports_tested: reports.length,
      reports_succeeded: succeeded,
      note: "No records were created, updated or deleted.",
      checks
    });

  } catch (error) {
    console.error("Sandbox sales audit error:", error.message);

    res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not complete sales audit."
    });
  }
});
/*
 * Consulta individual de una orden de compra.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-purchase-order-detail/:id", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const purchaseOrderId = String(req.params.id || "");

  if (!/^\d+$/.test(purchaseOrderId) || Number(purchaseOrderId) <= 0) {
    return res.status(400).json({
      status: "error",
      message: "Invalid purchase order ID."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const url = new URL(`purchase-orders/${purchaseOrderId}`, base);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${connection.accessToken}`,
        Accept: "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(response.status).json({
        status: "error",
        environment: "Sandbox",
        merchant_id: merchantId,
        purchase_order_id: Number(purchaseOrderId),
        read_only: true,
        http_status: response.status,
        error: body.code || body.error || body.message ||
          "Lithos purchase order detail request failed."
      });
    }

    return res.json({
      status: "success",
      environment: "Sandbox",
      merchant_id: merchantId,
      purchase_order_id: Number(purchaseOrderId),
      read_only: true,
      data: body.data ?? body,
      note: "Read-only query. No purchase order or inventory data was changed."
    });
  } catch (error) {
    console.error("Sandbox purchase order detail error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not retrieve purchase order detail."
    });
  }
});
/*
 * Consulta individual de clientes.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-customer-detail/:id", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const customerId = String(req.params.id || "");

  if (!/^\d+$/.test(customerId) || Number(customerId) <= 0) {
    return res.status(400).json({
      status: "error",
      message: "Invalid customer ID."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const url = new URL(`customers/${customerId}`, base);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${connection.accessToken}`,
        Accept: "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(response.status).json({
        status: "error",
        environment: "Sandbox",
        merchant_id: merchantId,
        customer_id: Number(customerId),
        read_only: true,
        http_status: response.status,
        error: body.code || body.error || body.message ||
          "Lithos customer detail request failed."
      });
    }

    return res.json({
      status: "success",
      environment: "Sandbox",
      merchant_id: merchantId,
      customer_id: Number(customerId),
      read_only: true,
      data: body.data ?? body,
      note: "Read-only query. No customer data was changed."
    });
  } catch (error) {
    console.error("Sandbox customer detail error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not retrieve customer detail."
    });
  }
});
/*
 * Auditoría de compras por proveedor.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-supplier-purchases/:id", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const supplierId = String(req.params.id || "");

  if (!/^\d+$/.test(supplierId) || Number(supplierId) <= 0) {
    return res.status(400).json({
      status: "error",
      message: "Invalid supplier ID."
    });
  }

  const fromDate = String(req.query.fromDate || "");
  const toDate = String(req.query.toDate || "");
  const datePattern = /^\d{4}-\d{2}-\d{2}$/;

  if (
    (fromDate && !datePattern.test(fromDate)) ||
    (toDate && !datePattern.test(toDate))
  ) {
    return res.status(400).json({
      status: "error",
      message: "Dates must use YYYY-MM-DD."
    });
  }

  if (fromDate && toDate && fromDate > toDate) {
    return res.status(400).json({
      status: "error",
      message: "fromDate cannot be later than toDate."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const url = new URL("purchase-orders", base);
    url.searchParams.set("supplierId", supplierId);
    url.searchParams.set("page", "1");
    url.searchParams.set("limit", "100");

    if (fromDate) url.searchParams.set("fromDate", fromDate);
    if (toDate) url.searchParams.set("toDate", toDate);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${connection.accessToken}`,
        Accept: "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(response.status).json({
        status: "error",
        environment: "Sandbox",
        merchant_id: merchantId,
        supplier_id: Number(supplierId),
        read_only: true,
        http_status: response.status,
        error: body.code || body.error || body.message ||
          "Lithos supplier purchase query failed."
      });
    }

    return res.json({
      status: "success",
      environment: "Sandbox",
      merchant_id: merchantId,
      supplier_id: Number(supplierId),
      read_only: true,
      filters: {
        fromDate: fromDate || null,
        toDate: toDate || null,
        page: 1,
        limit: 100
      },
      data: body.data ?? body,
      meta: body.meta ?? null,
      note: "Purchase orders filtered by supplierId. No supplier data was changed."
    });

  } catch (error) {
    console.error("Sandbox supplier purchases error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not retrieve supplier purchase history."
    });
  }
});

/*
 * Detalle completo de menú.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-menu-detail/:id", authenticate, async (req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  const menuId = String(req.params.id || "");

  if (!/^\d+$/.test(menuId) || Number(menuId) <= 0) {
    return res.status(400).json({
      status: "error",
      message: "Invalid menu ID."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);

    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

    const url = new URL(`menus/${menuId}/full`, base);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${connection.accessToken}`,
        Accept: "application/json"
      }
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(response.status).json({
        status: "error",
        environment: "Sandbox",
        merchant_id: merchantId,
        menu_id: Number(menuId),
        read_only: true,
        http_status: response.status,
        error: body.code || body.error || body.message || "Lithos API error"
      });
    }

    return res.json({
      status: "success",
      environment: "Sandbox",
      merchant_id: merchantId,
      menu_id: Number(menuId),
      read_only: true,
      data: body.data ?? body,
      note: "Read-only query. No menu data was changed."
    });

  } catch (error) {
    console.error("Sandbox menu detail error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not retrieve menu details."
    });
  }
});

const PORT = process.env.PORT || 3000;
/*
 * Diagnóstico de detalle de recetas y producciones.
 * Solo lectura. Exclusivamente Sandbox merchant 15010.
 */
app.get("/sandbox-recipe-production-diagnostic", authenticate, async (_req, res) => {
  const merchantId = String(process.env.LITHOS_MERCHANT_ID || "");

  if (merchantId !== "15010") {
    return res.status(403).json({
      status: "blocked",
      message: "Only Sandbox merchant 15010 is allowed."
    });
  }

  try {
    const connection = await getValidAccessToken(merchantId);
    const base = connection.apiBaseUrl.endsWith("/")
      ? connection.apiBaseUrl
      : `${connection.apiBaseUrl}/`;

async function readDetail(path) {
  const url = new URL(path, base);

      try {
        const response = await fetch(url, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${connection.accessToken}`,
            Accept: "application/json"
          }
        });

        const body = await response.json().catch(() => null);

        return {
          success: response.ok,
          http_status: response.status,
          data: body
        };
      } catch (error) {
        return {
          success: false,
          http_status: null,
          error: error.message
        };
      }
    }

const [recipe, production] = await Promise.all([
  readDetail("recipes/9001/full"),
  readDetail("productions/9001")
]);

    return res.json({
      status: recipe.success && production.success
        ? "success"
        : "partial_success",
      environment: "Sandbox",
      merchant_id: merchantId,
      read_only: true,
      tests: {
        recipe_9001: recipe,
        production_9001: production
      },
      note: "GET requests only. No business data was modified."
    });

  } catch (error) {
    console.error("Recipe/production diagnostic error:", error.message);

    return res.status(502).json({
      status: "error",
      environment: "Sandbox",
      message: "Could not complete recipe and production diagnostic."
    });
  }
});
async function startServer() {
  try {
    await initializeDatabase();
    app.listen(PORT, "0.0.0.0", () => {
      console.log("Lithos Connector running on port " + PORT);
    });
  } catch (error) {
    console.error("DATABASE STARTUP ERROR:", {
      message: error.message,
      code: error.code || null,
      detail: error.detail || null,
      hint: error.hint || null
    });
    process.exit(1);
  }
}

startServer();
