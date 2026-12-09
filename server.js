"use strict";

const express = require("express");
const admin = require("firebase-admin");
const { getFirestore, FieldValue, Timestamp } = require("firebase-admin/firestore");
const { createFamGatewayService, HttpError } = require("./famgatewayService");

function initFirebaseAdmin() {
  if (!admin.apps.length) {
    const projectId = process.env.FIREBASE_PROJECT_ID || "gen-lang-client-0605850539";
    admin.initializeApp({ projectId });
  }
  const app = admin.app();
  const databaseId =
    process.env.FIREBASE_DATABASE_ID || "ai-studio-android-zynex-1a2d6fe6-fcb6-4441-8edf-506a100281dc";
  const db = getFirestore(app, databaseId);
  const auth = admin.auth(app);
  return { db, auth };
}

function createApp(service) {
  const app = express();
  app.disable("x-powered-by");

  // Webhook route uses raw JSON body so HMAC-SHA256 matches exact payload bytes
  app.post(
    "/api/famgateway/webhook",
    express.raw({ type: "*/*", limit: "64kb" }),
    async (req, res, next) => {
      try {
        const signature = req.get("X-FamGateway-Signature") || "";
        const rawBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.from(String(req.body || ""), "utf8");
        const result = await service.handleWebhook(rawBuf, signature);
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  app.use(express.json({ limit: "64kb" }));

  app.get("/health", (_req, res) => {
    res.status(200).json({ ok: true, service: "zynex-famgateway-backend" });
  });

  app.post("/api/deposits/create", async (req, res, next) => {
    try {
      const result = await service.createDepositOrder(req.get("Authorization"), req.body);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post("/api/deposits/check-status", async (req, res, next) => {
    try {
      const result = await service.checkDepositStatus(req.get("Authorization"), req.body);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post("/api/admin/famgateway/settings", async (req, res, next) => {
    try {
      const result = await service.saveAndTestSettings(req.get("Authorization"), req.body);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post("/api/admin/famgateway/test", async (req, res, next) => {
    try {
      const result = await service.testConnectionOnly(req.get("Authorization"));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.use((err, _req, res, _next) => {
    if (err instanceof HttpError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    console.error("Unhandled backend error:", err?.message || err);
    res.status(500).json({ error: "Internal server error." });
  });

  return app;
}

if (require.main === module) {
  const { db, auth } = initFirebaseAdmin();
  const service = createFamGatewayService({ db, auth, FieldValue, Timestamp });
  const app = createApp(service);
  const port = parseInt(process.env.PORT || "8080", 10);
  app.listen(port, () => {
    console.log(`ZYNEX FamGateway backend listening on port ${port}`);
  });
}

module.exports = { createApp, initFirebaseAdmin };
