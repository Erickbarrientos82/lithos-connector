/*
 * Auditoría integral de lectura, solo Sandbox merchant 15010.
 * Recupera páginas de los recursos documentados del Full API.
 */
app.get("/sandbox-full-audit", async (_req, res) => {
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

    // Recursos GET documentados en LithosPOS Full API.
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
        complete: reportedTotal === null || rows.length >= reportedTotal,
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
