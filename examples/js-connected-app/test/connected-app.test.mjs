/**
 * Offline test for the connected-app example. It drives the REAL chat-xdk
 * WASM binding: a peer starts a 1:1 with the connected user and sends a
 * message, the app receives it as a signed chat.received webhook, decrypts it
 * with its own copy of the conversation key, and replies; the peer then
 * decrypts and verifies the reply. Only the X API is replaced, by in-memory
 * public-key records and a recorder for sends.
 *
 *   node --test
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { delivered, deliveredAction } from "../../../crates/wasm/js/tests/frame.mjs";
import { base64ToBytes, createChat } from "../../../crates/wasm/js-server/index.js";
import { createWebhookServer } from "../src/app.mjs";
import { ConnectedApp, crcResponse, generateAppKeys, replyText, sign } from "../src/connected-app.mjs";

const CLIENT_SECRET = "test-oauth2-client-secret";
const CLIENT_APP_ID = "31337";
const PEER = "100";
const CONNECTED_USER = "200";
const APP_OWNER = "900";
const CONVERSATION = `${PEER}:${CONNECTED_USER}`;

/** An account with its own keys, and the record X would publish for it. */
async function account(userId) {
  const { registrationBody, privateKeysB64 } = await generateAppKeys();
  const key = registrationBody.public_key;
  return {
    userId,
    privateKeysB64,
    record: {
      public_key_version: "1",
      public_key: key.public_key,
      signing_public_key: key.signing_public_key,
      identity_public_key_signature: key.identity_public_key_signature,
    },
  };
}

/** A direct (non connected-app) chat for `who`, resolving keys from `records`. */
async function directChat(who, records) {
  const chat = await createChat({ resolvePublicKeys: async (ids) => pick(records, ids) });
  chat.importKeys({ keys: base64ToBytes(who.privateKeysB64), signingKeyVersion: "1" });
  chat.setIdentity({ userId: who.userId, signingKeyVersion: "1" });
  return chat;
}

function pick(records, ids) {
  return Object.fromEntries(ids.filter((id) => records[id]).map((id) => [id, records[id]]));
}

/**
 * The peer, the connected user, and the app, with the connected user's
 * record listing the app the way X publishes it once the user authorizes it.
 */
async function world({ authorized = true } = {}) {
  const peer = await account(PEER);
  const connectedUser = await account(CONNECTED_USER);
  const owner = await account(APP_OWNER);
  const connectedApps = authorized
    ? [
        {
          client_app_id: CLIENT_APP_ID,
          owner_id: APP_OWNER,
          public_key: owner.record.public_key,
          public_key_version: owner.record.public_key_version,
          signing_public_key: owner.record.signing_public_key,
          identity_public_key_signature: owner.record.identity_public_key_signature,
        },
      ]
    : [];
  const records = {
    [PEER]: [peer.record],
    [CONNECTED_USER]: [{ ...connectedUser.record, connected_apps: connectedApps }],
  };
  const sent = [];
  const api = {
    getPublicKeys: async (userId) => records[userId] ?? [],
    getConversationKeys: async () => [],
    sendMessage: async (restConversationId, requestBody) => {
      sent.push({ restConversationId, requestBody });
      return {};
    },
  };
  const app = await ConnectedApp.create({
    ownerId: APP_OWNER,
    clientAppId: CLIENT_APP_ID,
    privateKeysB64: owner.privateKeysB64,
    keyVersion: "1",
    connectedUserId: CONNECTED_USER,
    api,
  });
  const peerChat = await directChat(peer, records);
  return { app, peerChat, records, sent };
}

/** The peer starts the 1:1 and sends `text`: the chat.received X delivers to the app. */
async function peerSends(peerChat, text) {
  const prep = await peerChat.prepareConversationKeyChangeAsync({ conversationId: CONVERSATION });
  const message = peerChat.encryptMessage({
    conversationId: CONVERSATION,
    text,
    conversationKey: prep.conversationKey,
    conversationKeyVersion: prep.conversationKeyVersion,
  });
  const data = {
    event_uuid: "8511582263942905822",
    event_type: "chat.received",
    filter: { user_id: CONNECTED_USER },
    payload: {
      id: message.messageId,
      sender_id: PEER,
      conversation_id: CONVERSATION,
      conversation_key_version: prep.conversationKeyVersion,
      encoded_event: delivered(message.eventB64, "2100000000000000002"),
      conversation_key_change_event: deliveredAction(
        prep.actionSignatures[0],
        PEER,
        CONVERSATION,
        "2100000000000000001",
      ),
    },
  };
  return { prep, data };
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${server.address().port}/webhook`;
}

test("generateAppKeys returns a registration body and a private blob that match", async () => {
  const { registrationBody, privateKeysB64 } = await generateAppKeys();
  const key = registrationBody.public_key;
  for (const field of ["public_key", "signing_public_key", "identity_public_key_signature", "registration_method"]) {
    assert.ok(key[field], `registration body has ${field}`);
  }
  // A conversation key wrapped to the registered public key unwraps with the blob.
  const chat = await createChat();
  chat.importKeys({ keys: base64ToBytes(privateKeysB64), signingKeyVersion: "1" });
  chat.setIdentity({ userId: APP_OWNER, signingKeyVersion: "1" });
  const prep = await chat.prepareConversationKeyChangeAsync({
    publicKeys: [{ userId: APP_OWNER, identityPublicKey: key.public_key, publicKeyVersion: "1" }],
    conversationId: "conv-1",
  });
  const unwrapped = chat.decryptConversationKey(prep.conversationParticipantKeys[0].encryptedConversationKey);
  assert.deepEqual(unwrapped, prep.conversationKey);
  chat.free();
});

test("the app decrypts a chat.received with its key copy and replies as the connected user", async () => {
  const { app, peerChat, sent } = await world();
  const { prep, data } = await peerSends(peerChat, "Where is my order?");

  // The peer's client wrapped a copy of the key to the app owner's public key.
  const appCopies = prep.requestBody.connected_app_conversation_keys;
  assert.equal(appCopies.length, 1);
  assert.equal(appCopies[0].user_id, APP_OWNER);

  const replies = await app.handleActivity(data);
  assert.equal(replies.length, 1);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].restConversationId, "100-200");
  assert.equal(sent[0].requestBody, replies[0].requestBody);
  assert.equal(sent[0].requestBody.message_id, replies[0].messageId);
  assert.ok(sent[0].requestBody.encoded_message_create_event);

  // The peer decrypts the reply and verifies it as the connected user's,
  // though the app never held that user's keys: the app signed it.
  const received = peerChat.decryptEvent({
    eventB64: delivered(replies[0].eventB64, "2100000000000000003"),
    conversationKeys: { [prep.conversationKeyVersion]: prep.conversationKey },
  });
  assert.equal(received.type, "message");
  assert.equal(received.verified, true);
  assert.equal(received.senderId, CONNECTED_USER);
  assert.equal(received.content?.text, replyText("Where is my order?"));

  // A redelivery of the same event is not answered twice.
  assert.deepEqual(await app.handleActivity(data), []);
  assert.equal(sent.length, 1);
  app.close();
});

test("without the app's key copy the message does not decrypt and nothing is sent", async () => {
  const { app, peerChat, sent } = await world({ authorized: false });
  const { prep, data } = await peerSends(peerChat, "hello?");
  assert.equal(prep.requestBody.connected_app_conversation_keys, undefined);
  assert.deepEqual(await app.handleActivity(data), []);
  assert.equal(sent.length, 0);
  app.close();
});

test("other event types and other users' deliveries get no reply", async () => {
  const { app, peerChat, sent } = await world();
  const { data } = await peerSends(peerChat, "hi");
  assert.deepEqual(await app.handleActivity({ ...data, event_type: "chat.sent" }), []);
  assert.deepEqual(
    await app.handleActivity({ ...data, event_uuid: "2", filter: { user_id: "999" } }),
    [],
  );
  assert.equal(sent.length, 0);
  app.close();
});

test("the webhook server verifies signatures before handling a delivery", async () => {
  const { app, peerChat, sent } = await world();
  const { data } = await peerSends(peerChat, "ping");
  const server = createWebhookServer(app, CLIENT_SECRET);
  const url = await listen(server);
  try {
    const body = JSON.stringify({ data });
    const post = (headers) => fetch(url, { method: "POST", body, headers });

    assert.equal((await post({})).status, 401);
    assert.equal(
      (await post({ "x-twitter-webhooks-signature-oauth2": sign("wrong-secret", body) })).status,
      401,
    );
    assert.equal(sent.length, 0);

    const ok = await post({ "x-twitter-webhooks-signature-oauth2": sign(CLIENT_SECRET, body) });
    assert.equal(ok.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].restConversationId, "100-200");
  } finally {
    server.close();
    app.close();
  }
});

test("CRC: answers only a well-formed token on a signed request", async () => {
  const token = "A".repeat(24) + "b-_9".repeat(6);
  const nonce = "n0nce";
  const signed = sign(CLIENT_SECRET, `crc_token=${token}&nonce=${nonce}`);

  assert.deepEqual(crcResponse(CLIENT_SECRET, token, nonce, signed), {
    status: 200,
    body: { response_token: sign(CLIENT_SECRET, token) },
  });
  assert.equal(crcResponse(CLIENT_SECRET, token, nonce, undefined).status, 401);
  assert.equal(crcResponse(CLIENT_SECRET, `${token}x`, nonce, signed).status, 400);
  assert.equal(crcResponse(CLIENT_SECRET, '{"data":{}}', nonce, signed).status, 400);

  const server = createWebhookServer({ handleActivity: async () => [] }, CLIENT_SECRET);
  const url = await listen(server);
  try {
    const resp = await fetch(`${url}?crc_token=${token}&nonce=${nonce}`, {
      headers: { "x-twitter-webhooks-signature-oauth2": signed },
    });
    assert.equal(resp.status, 200);
    assert.deepEqual(await resp.json(), { response_token: sign(CLIENT_SECRET, token) });
  } finally {
    server.close();
  }
});
