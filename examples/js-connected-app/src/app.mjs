// @ts-check
/**
 * Connected-app example: the I/O layer and the commands.
 *
 *   node src/app.mjs keys [--register]   generate the app owner's keypair (and register it)
 *   node src/app.mjs subscribe           deliver the connected user's chat.received to the webhook
 *   node src/app.mjs serve [--dry-run]   run the webhook receiver and reply as the app
 *
 * Configuration comes from environment variables (or a local .env); see
 * .env.example. All crypto is in connected-app.mjs.
 */
import { readFile } from "node:fs/promises";
import http from "node:http";

import { ConnectedApp, crcResponse, generateAppKeys, hasValidSignature } from "./connected-app.mjs";

/** @import { ChatApi } from "./connected-app.mjs" */

const API_BASE_URL = "https://api.x.com";
const MAX_BODY_BYTES = 1024 * 1024;

/**
 * The X API calls the example makes, with one OAuth 2.0 user access token.
 *
 * @implements {ChatApi}
 */
export class XApi {
  #accessToken;
  #dryRun;

  /**
   * @param {string} accessToken
   * @param {{ dryRun?: boolean }} [options] with `dryRun`, sendMessage logs the
   *   request instead of posting it
   */
  constructor(accessToken, { dryRun = false } = {}) {
    this.#accessToken = accessToken;
    this.#dryRun = dryRun;
  }

  /**
   * @param {string} method
   * @param {string} path
   * @param {unknown} [body]
   * @returns {Promise<any>}
   */
  async #request(method, path, body) {
    const resp = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.#accessToken}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await resp.text();
    if (!resp.ok) throw new Error(`${method} ${path}: HTTP ${resp.status} ${text}`);
    return text ? JSON.parse(text) : {};
  }

  async getMyUserId() {
    const resp = await this.#request("GET", "/2/users/me");
    return String(resp.data.id);
  }

  /** @param {string} userId */
  async getPublicKeys(userId) {
    const resp = await this.#request("GET", `/2/users/${encodeURIComponent(userId)}/public_keys`);
    const data = resp.data ?? [];
    return Array.isArray(data) ? data : [data];
  }

  /**
   * @param {string} conversationId
   * @param {string[]} keyVersions
   */
  async getConversationKeys(conversationId, keyVersions) {
    const query = keyVersions.length ? `?key_versions=${encodeURIComponent(keyVersions.join(","))}` : "";
    const resp = await this.#request(
      "GET",
      `/2/chat/conversations/${encodeURIComponent(conversationId)}/keys${query}`,
    );
    return resp.data ?? [];
  }

  /**
   * @param {string} restConversationId
   * @param {Record<string, unknown>} requestBody
   */
  async sendMessage(restConversationId, requestBody) {
    const path = `/2/chat/conversations/${encodeURIComponent(restConversationId)}/messages`;
    if (this.#dryRun) {
      console.log(`dry_run POST ${path}\n${JSON.stringify(requestBody, null, 2)}`);
      return {};
    }
    return this.#request("POST", path, requestBody);
  }

  /**
   * Register a public key on the token's own account. Rate limited to a few
   * writes per 24 hours.
   *
   * @param {string} userId
   * @param {unknown} registrationBody
   */
  registerPublicKey(userId, registrationBody) {
    return this.#request("POST", `/2/users/${encodeURIComponent(userId)}/public_keys`, registrationBody);
  }

  /** @param {unknown} subscription */
  createActivitySubscription(subscription) {
    return this.#request("POST", "/2/activity/subscriptions", subscription);
  }
}

/**
 * The webhook receiver: answers CRCs on GET and hands each signed POST's
 * event to `app.handleActivity`. Requests whose signature does not verify are
 * rejected before their body is parsed.
 *
 * @param {Pick<ConnectedApp, "handleActivity">} app
 * @param {string} clientSecret the app's OAuth 2.0 client secret
 * @param {string} [path]
 */
export function createWebhookServer(app, clientSecret, path = "/webhook") {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (url.pathname !== path) return respond(res, 404);
    const header = req.headers["x-twitter-webhooks-signature-oauth2"];
    const signature = typeof header === "string" ? header : undefined;

    if (req.method === "GET") {
      const crc = crcResponse(
        clientSecret,
        url.searchParams.get("crc_token") ?? "",
        url.searchParams.get("nonce") ?? "",
        signature,
      );
      return respond(res, crc.status, crc.body);
    }
    if (req.method !== "POST") return respond(res, 405);

    const raw = await readBody(req);
    if (!raw) return respond(res, 413);
    if (!hasValidSignature(clientSecret, raw, signature)) return respond(res, 401);
    let body;
    try {
      body = JSON.parse(raw.toString("utf8"));
    } catch {
      return respond(res, 400);
    }
    try {
      await app.handleActivity(body?.data);
    } catch (err) {
      console.error("delivery_failed", err);
    }
    respond(res, 200);
  });
}

/**
 * @param {http.IncomingMessage} req
 * @returns {Promise<Buffer | null>} the body, or null past MAX_BODY_BYTES
 */
async function readBody(req) {
  /** @type {Buffer[]} */
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/**
 * @param {http.ServerResponse} res
 * @param {number} status
 * @param {unknown} [body]
 */
function respond(res, status, body) {
  if (body === undefined) {
    res.writeHead(status).end();
  } else {
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(body));
  }
}

// -- Commands -------------------------------------------------------------------

/** @param {string} name */
function requireEnv(name) {
  const value = process.env[name];
  if (!value) {
    console.error(`Set ${name} (see .env.example).`);
    process.exit(1);
  }
  return value;
}

/** @param {boolean} register */
async function keysCommand(register) {
  const { registrationBody, privateKeysB64 } = await generateAppKeys();
  if (!register) {
    console.log("Generated the app owner's keypair. POST this body to /2/users/{APP_OWNER_USER_ID}/public_keys:");
    console.log(JSON.stringify(registrationBody, null, 2));
    console.log("\nKeep the private keys in your secret store, never in git:");
    console.log(`APP_OWNER_PRIVATE_KEYS_B64=${privateKeysB64}`);
    console.log("\nThen set APP_OWNER_KEY_VERSION to the public_key_version the X API returns.");
    return;
  }
  const ownerId = requireEnv("APP_OWNER_USER_ID");
  const api = new XApi(requireEnv("APP_OWNER_ACCESS_TOKEN"));
  const resp = await api.registerPublicKey(ownerId, registrationBody);
  const data = Array.isArray(resp.data) ? resp.data[0] : resp.data;
  console.log("Registered the app owner's public key. Keep these in your secret store, never in git:");
  console.log(`APP_OWNER_PRIVATE_KEYS_B64=${privateKeysB64}`);
  console.log(`APP_OWNER_KEY_VERSION=${data?.public_key_version ?? ""}`);
}

async function subscribeCommand() {
  const api = new XApi(requireEnv("CONNECTED_USER_ACCESS_TOKEN"));
  const userId = process.env.CONNECTED_USER_ID || (await api.getMyUserId());
  const resp = await api.createActivitySubscription({
    event_type: "chat.received",
    filter: { user_id: userId, qualifiers: { conversation_type: "direct" } },
    webhook_id: requireEnv("X_WEBHOOK_ID"),
    tag: "chat-xdk connected app",
  });
  console.log(JSON.stringify(resp, null, 2));
}

/** @param {boolean} dryRun */
async function serveCommand(dryRun) {
  const api = new XApi(requireEnv("CONNECTED_USER_ACCESS_TOKEN"), { dryRun });
  const connectedUserId = process.env.CONNECTED_USER_ID || (await api.getMyUserId());
  const app = await ConnectedApp.create({
    ownerId: requireEnv("APP_OWNER_USER_ID"),
    clientAppId: requireEnv("CLIENT_APP_ID"),
    privateKeysB64: requireEnv("APP_OWNER_PRIVATE_KEYS_B64"),
    keyVersion: requireEnv("APP_OWNER_KEY_VERSION"),
    connectedUserId,
    api,
  });
  const port = Number(process.env.PORT || 8080);
  createWebhookServer(app, requireEnv("X_CLIENT_SECRET")).listen(port, () => {
    console.log(
      `webhook_listening port=${port} path=/webhook connected_user=${connectedUserId}` +
        (dryRun ? " (dry run: replies are logged, not sent)" : ""),
    );
  });
}

/** Tiny .env loader so the example has no extra dependencies. */
async function loadDotenv() {
  try {
    const text = await readFile(new URL("../.env", import.meta.url), "utf8");
    for (const line of text.split("\n")) {
      const t = line.trim();
      if (!t || t.startsWith("#") || !t.includes("=")) continue;
      const [k, ...rest] = t.split("=");
      if (process.env[k.trim()] === undefined) process.env[k.trim()] = rest.join("=").trim();
    }
  } catch {
    /* no .env */
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await loadDotenv();
  const [command = "serve", ...flags] = process.argv.slice(2);
  switch (command) {
    case "keys":
      await keysCommand(flags.includes("--register"));
      break;
    case "subscribe":
      await subscribeCommand();
      break;
    case "serve":
      await serveCommand(flags.includes("--dry-run") || process.env.DRY_RUN === "1");
      break;
    default:
      console.error("usage: node src/app.mjs [keys [--register] | subscribe | serve [--dry-run]]");
      process.exit(1);
  }
}
