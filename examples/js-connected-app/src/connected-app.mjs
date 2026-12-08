// @ts-check
/**
 * Connected-app core: everything that touches the chat-xdk binding, plus the
 * webhook checks X requires (CRC and request signatures). It makes no network
 * calls of its own; the X API calls come in through the `api` object that
 * app.mjs passes (and the offline test replaces with in-memory records).
 *
 *   - app keypair    -> generateAppKeys (generateKeypairs + exportKeys)
 *   - session        -> ConnectedApp.create (importKeys + setIdentity with clientAppId)
 *   - receive        -> ConnectedApp.handleActivity (decryptEventsAsync on a chat.received payload)
 *   - reply          -> encryptReplyAsync, signed by the app for the connected user
 *   - webhook checks -> crcResponse, hasValidSignature
 */
import { createHmac, timingSafeEqual } from "node:crypto";

import { base64ToBytes, bytesToBase64, createChat } from "../../../crates/wasm/js-server/index.js";

/**
 * @import { ConversationKeyRecord, PublicKeyRecord, SendPayload, ServerChat } from "../../../crates/wasm/js-server/index.js"
 */

/**
 * The X API calls the app makes, each with the connected user's OAuth token.
 *
 * @typedef {object} ChatApi
 * @property {(userId: string) => Promise<PublicKeyRecord[]>} getPublicKeys
 *   `data` of GET /2/users/{id}/public_keys.
 * @property {(conversationId: string, keyVersions: string[]) => Promise<ConversationKeyRecord[]>} getConversationKeys
 *   `data` of GET /2/chat/conversations/{id}/keys; `conversationId` is already in its REST form.
 * @property {(restConversationId: string, requestBody: Record<string, unknown>) => Promise<unknown>} sendMessage
 *   POST /2/chat/conversations/{id}/messages.
 */

/**
 * Turn an incoming message into the reply the app sends.
 *
 * @param {string} text
 */
export function replyText(text) {
  return `Thanks, we got your message: "${text.trim()}"`;
}

/**
 * Generate the app owner's X Chat keypair.
 *
 * Returns the body to POST to /2/users/{appOwnerId}/public_keys (snake_case,
 * as the X API takes it) and the private-key blob to keep in the app's secret
 * store. Once a user authorizes the app, X lists this public key under the
 * user's `connected_apps`, and clients wrap a copy of each 1:1 conversation key
 * to it.
 */
export async function generateAppKeys() {
  const chat = await createChat();
  try {
    const key = chat.generateKeypairs().publicKey;
    return {
      registrationBody: {
        public_key: {
          public_key: key.publicKey,
          signing_public_key: key.signingPublicKey,
          identity_public_key_signature: key.identityPublicKeySignature,
          signing_public_key_signature: key.signingPublicKeySignature,
          registration_method: key.registrationMethod,
        },
      },
      privateKeysB64: bytesToBase64(chat.exportKeys()),
    };
  } finally {
    chat.free();
  }
}

export class ConnectedApp {
  #chat;
  #api;
  #connectedUserId;
  // In memory only: a restarted process may reply to a redelivery again.
  #seenDeliveries = new Set();
  #seenMessages = new Set();

  /**
   * @param {ServerChat} chat
   * @param {ChatApi} api
   * @param {string} connectedUserId
   */
  constructor(chat, api, connectedUserId) {
    this.#chat = chat;
    this.#api = api;
    this.#connectedUserId = connectedUserId;
  }

  /**
   * Load the app owner's keys into a chat in connected-app mode.
   *
   * The session holds only the app owner's keys; `clientAppId` makes every
   * 1:1 send sign as the app on behalf of the participant who authorized it.
   * The hooks let the SDK fetch the public keys and conversation keys a
   * delivery does not carry.
   *
   * @param {object} params
   * @param {string} params.ownerId the app owner's user id
   * @param {string} params.clientAppId the app's client application id
   * @param {string} params.privateKeysB64 the blob `generateAppKeys` returned
   * @param {string} params.keyVersion the `public_key_version` X returned for it
   * @param {string} params.connectedUserId the user who authorized the app
   * @param {ChatApi} params.api
   */
  static async create({ ownerId, clientAppId, privateKeysB64, keyVersion, connectedUserId, api }) {
    const chat = await createChat({
      resolvePublicKeys: async (userIds) => {
        /** @type {Record<string, PublicKeyRecord[]>} */
        const records = {};
        for (const userId of userIds) {
          try {
            records[userId] = await api.getPublicKeys(userId);
          } catch (err) {
            console.warn(`public_keys_fetch_failed user=${userId} err=${errorMessage(err)}`);
          }
        }
        return records;
      },
      resolveConversationKeys: (conversationId, keyVersions) =>
        api.getConversationKeys(conversationId, keyVersions),
    });
    const keys = base64ToBytes(privateKeysB64);
    if (!keys) throw new Error("APP_OWNER_PRIVATE_KEYS_B64 is not valid base64");
    chat.importKeys({ keys, signingKeyVersion: keyVersion });
    chat.setIdentity({ userId: ownerId, signingKeyVersion: keyVersion, clientAppId });
    return new ConnectedApp(chat, api, connectedUserId);
  }

  /**
   * Handle one X Activity API event (the `data` of a webhook delivery or a
   * stream line): decrypt a `chat.received` for the connected user and reply
   * to each verified message from the other participant.
   *
   * The payload's `conversation_key_change_event`, when present, carries the
   * app's copy of the conversation key; the SDK unwraps it with the app
   * owner's identity key. Without it, the SDK fetches the key change through
   * the conversation-keys hook.
   *
   * Resolves to the replies sent, as the SDK built them.
   *
   * @param {any} data
   * @returns {Promise<SendPayload[]>}
   */
  async handleActivity(data) {
    if (data?.event_type !== "chat.received") return [];
    if (String(data.filter?.user_id ?? "") !== this.#connectedUserId) return [];
    const deliveryId = String(data.event_uuid ?? "");
    if (!deliveryId || this.#seenDeliveries.has(deliveryId)) return [];
    this.#seenDeliveries.add(deliveryId);

    const payload = data.payload ?? {};
    const events = [payload.conversation_key_change_event, payload.encoded_event].filter(Boolean);
    const batch = await this.#chat.decryptEventsAsync({ events });
    for (const [index, error] of Object.entries(batch.errors)) {
      console.warn(`decrypt_failed delivery=${deliveryId} event=${index} err=${error}`);
    }

    /** @type {SendPayload[]} */
    const replies = [];
    for (const { event, originalB64 } of batch.events) {
      if (event.type !== "message" || !event.verified) continue;
      if (event.senderId === this.#connectedUserId) continue;
      const messageId = String(event.id ?? "");
      if (!messageId || this.#seenMessages.has(messageId)) continue;
      this.#seenMessages.add(messageId);
      const text = event.content?.text;
      if (!text) continue;

      const reply = await this.#chat.encryptReplyAsync({
        conversationId: event.conversationId ?? payload.conversation_id,
        text: replyText(text),
        replyToEvent: originalB64 ?? payload.encoded_event,
      });
      await this.#api.sendMessage(reply.restConversationId, reply.requestBody);
      console.log(`reply_sent conv=${reply.restConversationId} message=${reply.messageId}`);
      replies.push(reply);
    }
    return replies;
  }

  /** Clear the keys from memory. */
  close() {
    this.#chat.free();
  }
}

// -- Webhook checks -----------------------------------------------------------

/** X CRC tokens are always 48 URL-safe base64 characters. */
const CRC_TOKEN = /^[A-Za-z0-9_-]{48}$/;

/**
 * `sha256=` + base64 HMAC-SHA256 of `message`, the form of X's webhook
 * signatures and CRC response tokens.
 *
 * @param {string} secret
 * @param {string | Buffer} message
 */
export function sign(secret, message) {
  return `sha256=${createHmac("sha256", secret).update(message).digest("base64")}`;
}

/**
 * Check X's `X-Twitter-Webhooks-Signature-OAuth2` header over `message` (the
 * raw request body, or `crc_token=…&nonce=…` for a CRC), in constant time.
 *
 * @param {string} secret the app's OAuth 2.0 client secret
 * @param {string | Buffer} message
 * @param {string | undefined} header
 */
export function hasValidSignature(secret, message, header) {
  if (typeof header !== "string") return false;
  const expected = Buffer.from(sign(secret, message));
  const actual = Buffer.from(header);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/**
 * Answer a CRC (GET with `crc_token` and `nonce`). The token's format and the
 * request's signature are checked before anything is signed, so the endpoint
 * never signs attacker-chosen input with the secret that also verifies events.
 *
 * @param {string} secret the app's OAuth 2.0 client secret
 * @param {string} crcToken
 * @param {string} nonce
 * @param {string | undefined} signatureHeader
 * @returns {{ status: number, body?: { response_token: string } }}
 */
export function crcResponse(secret, crcToken, nonce, signatureHeader) {
  if (!CRC_TOKEN.test(crcToken)) return { status: 400 };
  if (!hasValidSignature(secret, `crc_token=${crcToken}&nonce=${nonce}`, signatureHeader)) {
    return { status: 401 };
  }
  return { status: 200, body: { response_token: sign(secret, crcToken) } };
}

/** @param {unknown} err */
function errorMessage(err) {
  return err instanceof Error ? err.message : String(err);
}
