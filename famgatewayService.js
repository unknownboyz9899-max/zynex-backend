"use strict";

const crypto = require("node:crypto");

const DEFAULT_FAM_BASE_URL = "https://famgateway.in";
const ORDER_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function maskApiKey(apiKey) {
  const clean = String(apiKey || "").trim();
  if (!clean) return "";
  if (clean.length <= 6) return "*".repeat(clean.length);
  return `${clean.slice(0, 4)}${"*".repeat(Math.min(12, clean.length - 8))}${clean.slice(-4)}`;
}

function generateOrderCode() {
  const bytes = crypto.randomBytes(10);
  let suffix = "";
  for (let i = 0; i < 10; i++) {
    suffix += ORDER_ALPHABET[bytes[i] % ORDER_ALPHABET.length];
  }
  return `ZYNDEP${suffix}`;
}

function isDisallowedPrivateHost(hostname) {
  const host = String(hostname || "").toLowerCase();
  if (!host) return true;
  if (host === "169.254.169.254" || host === "metadata.google.internal" || host === "0.0.0.0") {
    return true;
  }
  if (host.startsWith("169.254.") || host.startsWith("fe80:") || host === "::" || host === "[::]") {
    return true;
  }
  return false;
}

function validateUrl(rawUrl, { allowLocalHttp = false } = {}) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) return { valid: false, reason: "URL is required." };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Invalid URL format." };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: "URL must not contain embedded credentials." };
  }
  const host = parsed.hostname.toLowerCase();
  if (isDisallowedPrivateHost(host)) {
    return { valid: false, reason: "Disallowed private or metadata host." };
  }
  const isLocalHost =
    host === "localhost" || host === "127.0.0.1" || host === "10.0.2.2" || host === "[::1]";
  if (parsed.protocol === "https:") {
    return { valid: true, url: trimmed.replace(/\/+$/, "") };
  }
  if (allowLocalHttp && parsed.protocol === "http:" && isLocalHost) {
    return { valid: true, url: trimmed.replace(/\/+$/, "") };
  }
  return { valid: false, reason: "URL must use HTTPS." };
}

function verifyWebhookSignature(rawBodyBuffer, signatureHeader, secret) {
  const cleanSecret = String(secret || "").trim();
  const cleanSig = String(signatureHeader || "").trim();
  if (!cleanSecret || !cleanSig || !rawBodyBuffer) {
    return false;
  }
  const normalizedSig = cleanSig.toLowerCase().startsWith("sha256=")
    ? cleanSig.slice(7).trim().toLowerCase()
    : cleanSig.toLowerCase();
  const expectedHex = crypto
    .createHmac("sha256", cleanSecret)
    .update(rawBodyBuffer)
    .digest("hex")
    .toLowerCase();

  const sigBuf = Buffer.from(normalizedSig, "utf8");
  const expBuf = Buffer.from(expectedHex, "utf8");
  if (sigBuf.length !== expBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

function mapFamStatus(rawStatus) {
  const s = String(rawStatus || "").trim().toLowerCase();
  if (s === "paid" || s === "success" || s === "completed" || s === "captured") {
    return "SUCCESS";
  }
  if (s === "expired" || s === "timeout" || s === "timed_out") {
    return "EXPIRED";
  }
  if (s === "failed" || s === "error" || s === "cancelled" || s === "declined") {
    return "FAILED";
  }
  return "PENDING";
}

function sanitizeText(raw, maxLen = 160) {
  return String(raw || "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .trim()
    .slice(0, maxLen);
}

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

function createFamGatewayService({
  db,
  auth,
  FieldValue,
  Timestamp,
  fetchImpl = globalThis.fetch,
  ownerEmail = process.env.ZYNEX_OWNER_EMAIL || "unknownboyz9899@gmail.com",
  famBaseUrl = process.env.FAMGATEWAY_BASE_URL || DEFAULT_FAM_BASE_URL,
  defaultPublicBaseUrl = process.env.PUBLIC_BASE_URL || "",
  envApiKey = process.env.FAMGATEWAY_API_KEY || "",
  envWebhookSecret = process.env.FAMGATEWAY_WEBHOOK_SECRET || "",
}) {
  if (typeof fetchImpl !== "function") {
    throw new Error("A fetch implementation is required.");
  }

  const normalizedFamBase = String(famBaseUrl || DEFAULT_FAM_BASE_URL).replace(/\/+$/, "");

  async function requireAuthUser(authHeader) {
    const header = String(authHeader || "");
    if (!header.startsWith("Bearer ")) {
      throw new HttpError(401, "Missing or invalid Authorization Bearer token.");
    }
    const idToken = header.slice(7).trim();
    if (!idToken) {
      throw new HttpError(401, "Empty Firebase ID token.");
    }
    try {
      return await auth.verifyIdToken(idToken);
    } catch {
      throw new HttpError(401, "Invalid or expired Firebase ID token.");
    }
  }

  async function isOwnerToken(decoded) {
    if (!decoded || decoded.email_verified !== true) return false;
    if (decoded.email && decoded.email.toLowerCase() === ownerEmail.toLowerCase()) {
      return true;
    }
    const ownerSnap = await db.collection("appConfig").doc("owner").get();
    return ownerSnap.exists && ownerSnap.data()?.ownerUid === decoded.uid;
  }

  async function requireOwner(authHeader) {
    const decoded = await requireAuthUser(authHeader);
    const ok = await isOwnerToken(decoded);
    if (!ok) {
      throw new HttpError(403, "Verified ZYNEX Owner privileges are required.");
    }
    return decoded;
  }

  async function loadSecrets() {
    const snap = await db.collection("privateSecrets").doc("famgateway").get();
    const data = snap.exists ? snap.data() || {} : {};
    return {
      apiKey: String(data.apiKey || envApiKey || "").trim(),
      webhookSecret: String(data.webhookSecret || envWebhookSecret || "").trim(),
    };
  }

  async function testFamGatewayApiKey(apiKey) {
    const probeUrl = `${normalizedFamBase}/api/verify-order.php?order_id=ZYNEX_CONN_CHECK&api_key=${encodeURIComponent(apiKey)}`;
    let response;
    try {
      response = await fetchImpl(probeUrl, {
        method: "GET",
        headers: {
          "X-Api-Key": apiKey,
          Accept: "application/json",
        },
      });
    } catch (err) {
      return {
        connected: false,
        message: `Unable to reach FamGateway (${err.message || "network error"}).`,
      };
    }

    const rawText = await response.text();
    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }

    const msg = String(json?.message || json?.error || "").toLowerCase();
    if (
      response.status === 401 ||
      response.status === 403 ||
      msg.includes("invalid api") ||
      msg.includes("unauthorized") ||
      msg.includes("invalid key") ||
      msg.includes("api key required")
    ) {
      return {
        connected: false,
        message: json?.message || `FamGateway rejected the API key (HTTP ${response.status}).`,
      };
    }

    if (response.ok || json?.status === "error" || response.status === 404 || response.status === 400) {
      if (json && (msg.includes("not found") || json.status === "success" || json.status === "error")) {
        return {
          connected: true,
          message: "Connected to FamGateway successfully.",
        };
      }
      if (response.ok) {
        return {
          connected: true,
          message: "Connected to FamGateway successfully.",
        };
      }
    }

    return {
      connected: false,
      message: `Unexpected FamGateway response (HTTP ${response.status}).`,
    };
  }

  async function saveAndTestSettings(authHeader, body = {}) {
    const owner = await requireOwner(authHeader);

    const existingConfigSnap = await db.collection("appConfig").doc("paymentGateway").get();
    const existingConfig = existingConfigSnap.exists ? existingConfigSnap.data() || {} : {};
    const existingSecrets = await loadSecrets();

    const submittedApiKey = sanitizeText(body.apiKey || "", 256);
    const effectiveApiKey = submittedApiKey || existingSecrets.apiKey;
    if (!effectiveApiKey) {
      throw new HttpError(400, "FamGateway API Key is required.");
    }

    const submittedWebhookSecret =
      body.webhookSecret !== undefined ? sanitizeText(body.webhookSecret, 256) : existingSecrets.webhookSecret;

    const rawBackendUrl = sanitizeText(body.backendBaseUrl || existingConfig.backendBaseUrl || defaultPublicBaseUrl, 300);
    const backendCheck = rawBackendUrl
      ? validateUrl(rawBackendUrl, { allowLocalHttp: true })
      : { valid: true, url: "" };
    if (!backendCheck.valid) {
      throw new HttpError(400, `Backend URL invalid: ${backendCheck.reason}`);
    }

    const fallbackWebhook = backendCheck.url ? `${backendCheck.url}/api/famgateway/webhook` : "";
    const rawWebhookUrl = sanitizeText(body.webhookUrl || existingConfig.webhookUrl || fallbackWebhook, 300);
    let validatedWebhookUrl = "";
    if (rawWebhookUrl) {
      const whCheck = validateUrl(rawWebhookUrl, { allowLocalHttp: true });
      if (!whCheck.valid) {
        throw new HttpError(400, `Webhook URL invalid: ${whCheck.reason}`);
      }
      validatedWebhookUrl = whCheck.url;
    }

    const testResult = await testFamGatewayApiKey(effectiveApiKey);
    const nowServer = FieldValue.serverTimestamp();

    await db.collection("privateSecrets").doc("famgateway").set({
      apiKey: effectiveApiKey,
      webhookSecret: submittedWebhookSecret || "",
      updatedByUid: owner.uid,
      updatedAt: nowServer,
    });

    const publicGatewayDoc = {
      provider: "FAMGATEWAY",
      connected: Boolean(testResult.connected),
      backendBaseUrl: backendCheck.url,
      webhookUrl: validatedWebhookUrl,
      apiKeyMasked: maskApiKey(effectiveApiKey),
      hasWebhookSecret: Boolean(submittedWebhookSecret),
      lastTestedAt: nowServer,
      lastTestMessage: sanitizeText(testResult.message, 200),
      updatedByUid: owner.uid,
      updatedAt: nowServer,
    };

    await db.collection("appConfig").doc("paymentGateway").set(publicGatewayDoc);

    await db.collection("adminLogs").doc(`log_${crypto.randomBytes(6).toString("hex")}`).set({
      actorUid: owner.uid,
      actorEmail: owner.email || ownerEmail,
      actorRole: "OWNER",
      action: "UPDATE_FAMGATEWAY_SETTINGS",
      targetType: "appConfig",
      targetId: "paymentGateway",
      details: `Updated FamGateway settings (connected=${testResult.connected}, webhook=${validatedWebhookUrl || "none"})`,
      createdAt: nowServer,
    });

    return {
      status: testResult.connected ? "connected" : "disconnected",
      connected: Boolean(testResult.connected),
      message: testResult.message,
      apiKeyMasked: publicGatewayDoc.apiKeyMasked,
      backendBaseUrl: publicGatewayDoc.backendBaseUrl,
      webhookUrl: publicGatewayDoc.webhookUrl,
      hasWebhookSecret: publicGatewayDoc.hasWebhookSecret,
    };
  }

  async function testConnectionOnly(authHeader) {
    const owner = await requireOwner(authHeader);
    const secrets = await loadSecrets();
    if (!secrets.apiKey) {
      throw new HttpError(400, "No FamGateway API Key saved yet.");
    }
    const testResult = await testFamGatewayApiKey(secrets.apiKey);
    const nowServer = FieldValue.serverTimestamp();
    await db.collection("appConfig").doc("paymentGateway").set(
      {
        connected: Boolean(testResult.connected),
        lastTestedAt: nowServer,
        lastTestMessage: sanitizeText(testResult.message, 200),
        updatedByUid: owner.uid,
        updatedAt: nowServer,
      },
      { merge: true }
    );
    return {
      connected: Boolean(testResult.connected),
      message: testResult.message,
    };
  }

  async function createDepositOrder(authHeader, body = {}) {
    const decoded = await requireAuthUser(authHeader);
    const amount = Number(body.amount);
    if (!Number.isInteger(amount) || amount < 10 || amount > 100000) {
      throw new HttpError(400, "Deposit amount must be a whole number between ₹10 and ₹1,00,000.");
    }

    const secrets = await loadSecrets();
    if (!secrets.apiKey) {
      throw new HttpError(503, "FamGateway is not configured yet. Ask Admin to configure Payment Gateway Settings.");
    }

    const gatewaySnap = await db.collection("appConfig").doc("paymentGateway").get();
    const gatewayCfg = gatewaySnap.exists ? gatewaySnap.data() || {} : {};
    const webhookUrl = sanitizeText(
      gatewayCfg.webhookUrl || (defaultPublicBaseUrl ? `${defaultPublicBaseUrl.replace(/\/+$/, "")}/api/famgateway/webhook` : ""),
      300
    );

    const userSnap = await db.collection("users").doc(decoded.uid).get();
    const userPrivSnap = await db.collection("users").doc(decoded.uid).collection("private").doc("info").get();
    const userPublic = userSnap.exists ? userSnap.data() || {} : {};
    const userPrivate = userPrivSnap.exists ? userPrivSnap.data() || {} : {};

    const username = sanitizeText(userPublic.username || body.username || "Player", 40) || "Player";
    const inGameName = sanitizeText(userPublic.inGameName || body.inGameName || "IGN", 40) || "IGN";
    const customerName = sanitizeText(userPrivate.fullName || username, 60) || "ZYNEX Player";
    const customerEmail = sanitizeText(userPrivate.email || decoded.email || "player@zynex.app", 160);
    const customerPhone = sanitizeText(userPrivate.mobileNumber || "9999999999", 20).replace(/[^\d+]/g, "") || "9999999999";

    const internalOrderId = `dep_${crypto.randomBytes(8).toString("hex")}`;
    const orderCode = generateOrderCode();

    const famPayload = {
      amount: String(amount),
      customer_name: customerName,
      customer_email: customerEmail,
      customer_phone: customerPhone,
      redirect_url: `${normalizedFamBase}`,
      metadata: {
        internalOrderId,
        orderCode,
        userId: decoded.uid,
      },
    };
    if (webhookUrl) {
      famPayload.webhook_url = webhookUrl;
    }

    let famResponse;
    try {
      famResponse = await fetchImpl(`${normalizedFamBase}/api/create-order`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Api-Key": secrets.apiKey,
          Accept: "application/json",
        },
        body: JSON.stringify(famPayload),
      });
    } catch (err) {
      throw new HttpError(502, `Could not connect to FamGateway: ${err.message || "network error"}`);
    }

    const famJson = await famResponse.json().catch(() => null);
    if (!famResponse.ok || !famJson || famJson.status !== "success" || !famJson.data) {
      const reason = famJson?.message || famJson?.error || `FamGateway returned HTTP ${famResponse.status}`;
      throw new HttpError(502, `FamGateway rejected order creation: ${reason}`);
    }

    const data = famJson.data;
    const famOrderId = sanitizeText(data.order_id, 100);
    if (!famOrderId) {
      throw new HttpError(502, "FamGateway did not return an order_id.");
    }

    const qrUrl = sanitizeText(data.qr_url || "", 500);
    const upiIntent = sanitizeText(data.upi_intent || "", 700);
    const checkoutUrl = sanitizeText(data.checkout_url || "", 500);
    const expiresAt = sanitizeText(data.expires_at_ist || data.expires_at || "", 80);

    const nowServer = FieldValue.serverTimestamp();
    const orderRecord = {
      orderCode,
      famOrderId,
      userId: decoded.uid,
      username,
      inGameName,
      email: customerEmail,
      amount,
      qrUrl,
      upiIntent,
      checkoutUrl,
      utr: "",
      status: "PENDING",
      failureReason: "",
      expiresAt,
      createdAt: nowServer,
      updatedAt: nowServer,
    };

    await db.collection("depositOrders").doc(internalOrderId).set(orderRecord);

    return {
      id: internalOrderId,
      orderCode,
      famOrderId,
      userId: decoded.uid,
      username,
      inGameName,
      email: customerEmail,
      amount,
      qrUrl,
      upiIntent,
      checkoutUrl,
      utr: "",
      status: "PENDING",
      failureReason: "",
      expiresAt,
    };
  }

  async function creditDepositAtomically({
    internalOrderId,
    newStatus,
    utr = "",
    failureReason = "",
    verifiedAmount = null,
    source = "famgateway",
  }) {
    const orderRef = db.collection("depositOrders").doc(internalOrderId);
    const txId = `dep_${internalOrderId}`.slice(0, 120);
    const notifId = `depn_${internalOrderId}`.slice(0, 120);

    return db.runTransaction(async (tx) => {
      const orderSnap = await tx.get(orderRef);
      if (!orderSnap.exists) {
        throw new HttpError(404, `Deposit order ${internalOrderId} not found.`);
      }
      const order = orderSnap.data();
      if (order.status !== "PENDING") {
        return {
          alreadyProcessed: true,
          status: order.status,
          orderId: internalOrderId,
          orderCode: order.orderCode,
          famOrderId: order.famOrderId,
          utr: order.utr || "",
          amount: order.amount,
        };
      }

      if (verifiedAmount !== null && Number.isFinite(verifiedAmount)) {
        if (Math.round(verifiedAmount) !== Number(order.amount)) {
          throw new HttpError(
            400,
            `Amount mismatch for ${order.orderCode}: expected ₹${order.amount}, got ₹${verifiedAmount}.`
          );
        }
      }

      const nowServer = FieldValue.serverTimestamp();
      const cleanUtr = sanitizeText(utr, 100);
      const cleanReason = sanitizeText(failureReason, 240);

      if (newStatus !== "SUCCESS") {
        tx.update(orderRef, {
          status: newStatus,
          failureReason: cleanReason || (newStatus === "EXPIRED" ? "Payment window expired" : "Payment failed"),
          updatedAt: nowServer,
        });
        return {
          alreadyProcessed: false,
          status: newStatus,
          orderId: internalOrderId,
          orderCode: order.orderCode,
          famOrderId: order.famOrderId,
          utr: cleanUtr,
          amount: order.amount,
        };
      }

      const walletRef = db.collection("wallets").doc(order.userId);
      const userRef = db.collection("users").doc(order.userId);
      const walletSnap = await tx.get(walletRef);
      const userSnap = await tx.get(userRef);

      const walletData = walletSnap.exists ? walletSnap.data() : {};
      const curDep = Number(walletData.depositCoins || 0);
      const curBal = Number(walletData.balance || 0);
      const curWin =
        walletData.winningCoins !== undefined
          ? Number(walletData.winningCoins)
          : curDep === 0 && curBal > 0
            ? curBal
            : 0;
      const curDeposited = Number(walletData.totalDeposited || 0);
      const newDep = curDep + Number(order.amount);
      const newBal = newDep + curWin;

      tx.update(orderRef, {
        status: "SUCCESS",
        utr: cleanUtr,
        failureReason: "",
        updatedAt: nowServer,
      });

      if (walletSnap.exists) {
        tx.update(walletRef, {
          depositCoins: newDep,
          winningCoins: curWin,
          balance: newBal,
          totalDeposited: curDeposited + Number(order.amount),
          updatedAt: nowServer,
        });
      } else {
        tx.set(walletRef, {
          userId: order.userId,
          balance: newBal,
          depositCoins: newDep,
          winningCoins: curWin,
          totalEarned: 0,
          tournamentRewards: 0,
          referralRewards: 0,
          totalDeposited: Number(order.amount),
          totalWithdrawn: 0,
          updatedAt: nowServer,
        });
      }

      if (userSnap.exists) {
        tx.update(userRef, {
          zynCoins: newBal,
          updatedAt: nowServer,
        });
      }

      tx.set(db.collection("walletTransactions").doc(txId), {
        userId: order.userId,
        txType: "DEPOSIT_CREDIT",
        amount: Number(order.amount),
        description: cleanUtr
          ? `FamGateway Deposit (${order.orderCode}) • UTR ${cleanUtr}`
          : `FamGateway Deposit (${order.orderCode})`,
        status: "COMPLETED",
        orderCode: order.orderCode,
        awardedByUid: source,
        createdAt: nowServer,
      });

      tx.set(db.collection("notifications").doc(notifId), {
        userId: order.userId,
        category: "REWARDS",
        title: `Deposit Credited: +₹${order.amount}`,
        body: `${order.amount} Deposit Coins added automatically via FamGateway (Order ${order.orderCode}).`,
        read: false,
        createdAt: nowServer,
      });

      return {
        alreadyProcessed: false,
        status: "SUCCESS",
        orderId: internalOrderId,
        orderCode: order.orderCode,
        famOrderId: order.famOrderId,
        utr: cleanUtr,
        amount: order.amount,
      };
    });
  }

  async function fetchFamGatewayOrderStatus(famOrderId, apiKey) {
    // 1. Authenticated server-to-server verification endpoint
    if (apiKey) {
      try {
        const verifyUrl = `${normalizedFamBase}/api/verify-order.php?order_id=${encodeURIComponent(famOrderId)}&api_key=${encodeURIComponent(apiKey)}`;
        const res = await fetchImpl(verifyUrl, {
          method: "GET",
          headers: {
            "X-Api-Key": apiKey,
            Accept: "application/json",
          },
        });
        const json = await res.json().catch(() => null);
        if (json && (json.data || json.status)) {
          const payload = json.data || json;
          const rawStatus = payload.status || payload.payment_status || json.payment_status || (json.status === "success" ? payload.status : "");
          if (rawStatus) {
            return {
              mappedStatus: mapFamStatus(rawStatus),
              utr: sanitizeText(payload.utr || payload.bank_utr || payload.txn_id || "", 100),
              amount: payload.amount !== undefined ? Number(payload.amount) : null,
              failureReason: sanitizeText(payload.message || json.message || "", 200),
            };
          }
        }
      } catch {
        // Fall through to checkout-status endpoint
      }
    }

    // 2. Fallback lightweight checkout status endpoint
    const statusUrl = `${normalizedFamBase}/api/checkout-status.php?order_id=${encodeURIComponent(famOrderId)}`;
    const res = await fetchImpl(statusUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    const json = await res.json().catch(() => null);
    if (!res.ok || !json) {
      throw new HttpError(502, "Unable to check FamGateway payment status right now.");
    }
    const payload = json.data || json;
    const rawStatus = payload.payment_status || payload.order_status || payload.status || json.status;
    return {
      mappedStatus: mapFamStatus(rawStatus),
      utr: sanitizeText(payload.utr || payload.bank_utr || "", 100),
      amount: payload.amount !== undefined ? Number(payload.amount) : null,
      failureReason: sanitizeText(payload.message || json.message || "", 200),
    };
  }

  async function checkDepositStatus(authHeader, body = {}) {
    const decoded = await requireAuthUser(authHeader);
    const internalOrderId = sanitizeText(body.orderId || body.internalOrderId || "", 128);
    if (!internalOrderId) {
      throw new HttpError(400, "orderId is required.");
    }

    const orderSnap = await db.collection("depositOrders").doc(internalOrderId).get();
    if (!orderSnap.exists) {
      throw new HttpError(404, "Deposit order not found.");
    }
    const order = orderSnap.data();
    const isOwner = await isOwnerToken(decoded);
    if (order.userId !== decoded.uid && !isOwner) {
      throw new HttpError(403, "You are not authorized to access this deposit order.");
    }

    if (order.status !== "PENDING") {
      return {
        id: internalOrderId,
        orderCode: order.orderCode,
        famOrderId: order.famOrderId,
        amount: order.amount,
        status: order.status,
        utr: order.utr || "",
        failureReason: order.failureReason || "",
      };
    }

    const secrets = await loadSecrets();
    const remote = await fetchFamGatewayOrderStatus(order.famOrderId, secrets.apiKey);

    if (remote.mappedStatus === "PENDING") {
      return {
        id: internalOrderId,
        orderCode: order.orderCode,
        famOrderId: order.famOrderId,
        amount: order.amount,
        status: "PENDING",
        utr: "",
        failureReason: "",
      };
    }

    const result = await creditDepositAtomically({
      internalOrderId,
      newStatus: remote.mappedStatus,
      utr: remote.utr,
      failureReason: remote.failureReason,
      verifiedAmount: remote.amount,
      source: "famgateway_poll",
    });

    return {
      id: internalOrderId,
      orderCode: result.orderCode,
      famOrderId: result.famOrderId,
      amount: result.amount,
      status: result.status,
      utr: result.utr || "",
      failureReason: remote.mappedStatus === "SUCCESS" ? "" : remote.failureReason,
    };
  }

  async function handleWebhook(rawBodyBuffer, signatureHeader) {
    const secrets = await loadSecrets();
    const signingSecret = secrets.webhookSecret || secrets.apiKey;
    if (!signingSecret) {
      throw new HttpError(503, "FamGateway webhook verification key is not configured.");
    }

    if (!verifyWebhookSignature(rawBodyBuffer, signatureHeader, signingSecret)) {
      throw new HttpError(401, "Invalid X-FamGateway-Signature.");
    }

    let payload;
    try {
      payload = JSON.parse(rawBodyBuffer.toString("utf8"));
    } catch {
      throw new HttpError(400, "Invalid webhook JSON body.");
    }

    const famOrderId = sanitizeText(payload.order_id || payload.data?.order_id || "", 128);
    if (!famOrderId) {
      throw new HttpError(400, "Webhook missing order_id.");
    }

    const querySnap = await db
      .collection("depositOrders")
      .where("famOrderId", "==", famOrderId)
      .limit(1)
      .get();

    if (querySnap.empty) {
      throw new HttpError(404, `No deposit order matching FamGateway order_id=${famOrderId}.`);
    }

    const matchedDoc = querySnap.docs[0];
    const rawStatus = payload.status || payload.payment_status || payload.data?.status;
    const mappedStatus = mapFamStatus(rawStatus);
    if (mappedStatus === "PENDING") {
      return { received: true, orderId: matchedDoc.id, status: "PENDING" };
    }

    const utr = sanitizeText(payload.utr || payload.data?.utr || "", 100);
    const rawAmount = payload.amount !== undefined ? Number(payload.amount) : null;
    const reason = sanitizeText(payload.message || payload.reason || "", 200);

    const txRes = await creditDepositAtomically({
      internalOrderId: matchedDoc.id,
      newStatus: mappedStatus,
      utr,
      failureReason: reason,
      verifiedAmount: rawAmount,
      source: "famgateway_webhook",
    });

    return {
      received: true,
      orderId: txRes.orderId,
      famOrderId: txRes.famOrderId,
      status: txRes.status,
      alreadyProcessed: txRes.alreadyProcessed,
    };
  }

  return {
    saveAndTestSettings,
    testConnectionOnly,
    createDepositOrder,
    checkDepositStatus,
    handleWebhook,
    creditDepositAtomically,
  };
}

module.exports = {
  HttpError,
  maskApiKey,
  generateOrderCode,
  validateUrl,
  verifyWebhookSignature,
  mapFamStatus,
  createFamGatewayService,
};
