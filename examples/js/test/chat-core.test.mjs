/**
 * Offline tests for the JS example's crypto core.
 *
 * These drive the REAL chat-xdk WASM binding through the same ChatCore the bot
 * and browser app use — no mocking. They prove an actual encrypt -> decrypt
 * round-trip and that the binding reproduces the committed key vectors.
 *
 *   node --test
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import http from "node:http";
import { test } from "node:test";

import { delivered, deliveredAction } from "../../../crates/wasm/js/tests/frame.mjs";
import { ChatCore, messageText } from "../src/chat-core.mjs";

const vectors = JSON.parse(
  await readFile(new URL("../../../tests/fixtures/sdk_vectors.json", import.meta.url), "utf8"),
);

const convKey = () => new Uint8Array(Buffer.from(vectors.conversation_key_b64, "base64"));

const fixtureSigningKeys = () => [
  {
    userId: vectors.event_sender_id,
    publicKeyVersion: vectors.event_signing_key_version,
    publicKey: vectors.signing_public_b64,
    identityPublicKey: vectors.identity_public_b64,
    identityPublicKeySignature: vectors.identity_public_key_signature_b64,
  },
];

async function loadedCore() {
  const core = await ChatCore.create();
  core.loadKeys(vectors.private_keys_concat_b64, "1");
  // The session identity signs everything; no per-call senderId.
  core.setIdentity(vectors.event_sender_id);
  return core;
}

test("loadKeys reproduces the fixture public keys", async () => {
  const core = await loadedCore();
  const keys = core.publicKeys();
  assert.equal(keys.identity, vectors.identity_public_b64);
  assert.equal(keys.signing, vectors.signing_public_b64);
});

test("setIdentity needs the registered version", async () => {
  // Freshly generated keys have no registered version yet, so the bot cannot
  // sign as itself until loadKeys provides one.
  const core = await ChatCore.create();
  core.generateAndRegister();
  assert.throws(() => core.setIdentity("12345"), /signing key version unknown/);
});

test("group title change signs the encrypted title, which decrypts back", async () => {
  const core = await loadedCore();
  const key = convKey();
  const title = "hello from the js example";
  const prepared = core.prepareGroupTitleChange({
    conversationId: "g123",
    title,
    conversationKey: key,
    conversationKeyVersion: "1",
  });
  assert.notEqual(prepared.encryptedValue, title);
  assert.equal(prepared.conversationKeyVersion, "1");
  assert.equal(core.decrypt(prepared.encryptedValue, key), title);
});

test("conversation key prepare -> decrypt round-trip", async () => {
  const core = await loadedCore();
  const prepared = await core.prepareConversationKeyChangeAsync({
    publicKeys: [
      {
        userId: vectors.event_sender_id,
        identityPublicKey: vectors.identity_public_b64,
        publicKeyVersion: "1",
      },
    ],
    conversationId: "conv-1",
  });
  assert.equal(prepared.conversationParticipantKeys.length, 1);
  assert.equal(prepared.actionSignatures.length, 1);
  const decrypted = core.decryptConversationKey(prepared.conversationParticipantKeys[0].encryptedConversationKey);
  assert.deepEqual(Array.from(decrypted), Array.from(prepared.conversationKey));
});

test("encryptReply produces a sendable payload", async () => {
  const core = await loadedCore();
  core.setIdentity("12345");
  const { requestBody, restConversationId, eventB64 } = core.encryptReply({
    conversationId: "6789:12345",
    text: "pong",
    conversationKey: convKey(),
    conversationKeyVersion: "1710000000000",
  });
  assert.equal(restConversationId, "6789-12345");
  assert.ok(eventB64);
  assert.deepEqual(Object.keys(requestBody).sort(), [
    "encoded_message_create_event",
    "encoded_message_event_signature",
    "message_id",
    "xdk_version",
  ]);
  assert.ok(requestBody.encoded_message_create_event);
  assert.ok(requestBody.encoded_message_event_signature);
  assert.ok(requestBody.message_id);
  assert.ok(requestBody.xdk_version);
});

test("session cache: decryptBatch feeds the key cache, encryptReply omits the key", async () => {
  const core = await loadedCore();
  core.setCacheKeys(true);
  core.setSigningKeys(fixtureSigningKeys());
  // Signing keys resolve from the store; the verified key change lands in
  // the cache.
  const batch = core.decryptBatch([vectors.event_key_change_b64]);
  assert.deepEqual(batch.errors, {});
  const { requestBody } = core.encryptReply({
    conversationId: vectors.event_conversation_id,
    text: "pong from the cache",
  });
  assert.ok(requestBody.encoded_message_create_event);
  assert.ok(requestBody.message_id);
  assert.ok(requestBody.xdk_version);
});

/**
 * A core with fresh keys as user `userId`, the entry a prepare call takes for
 * it, and its record as GET /2/users/{id}/public_keys returns it.
 */
async function party(userId) {
  const core = await ChatCore.create();
  const { registration, privateKeysB64 } = core.generateAndRegister();
  core.loadKeys(privateKeysB64, "1");
  core.setIdentity(userId);
  const key = registration.publicKey;
  return {
    core,
    userId,
    publicKey: { userId, identityPublicKey: key.publicKey, publicKeyVersion: "1" },
    record: {
      public_key_version: "1",
      public_key: key.publicKey,
      signing_public_key: key.signingPublicKey,
      identity_public_key_signature: key.identityPublicKeySignature,
    },
  };
}

/**
 * Resolves to the page a bot receives after `admin` rotates the key of the
 * group of the three and `member` sends a message under it: the key change,
 * then the message. The admin sent none of the page's messages.
 */
async function groupPage(admin, member, bot) {
  const prepared = await admin.core.prepareConversationKeyChangeAsync({
    publicKeys: [admin, member, bot].map((each) => each.publicKey),
    conversationId: "g900",
  });
  const keyChange = deliveredAction(prepared.actionSignatures[0], admin.userId, "g900", "2100000000000000000");
  const body = member.core.encryptReply({
    conversationId: "g900",
    text: "hello group",
    conversationKey: prepared.conversationKey,
    conversationKeyVersion: prepared.conversationKeyVersion,
  });
  return [keyChange, delivered(body.eventB64, "2100000000000000001")];
}

test("decryptBatchAsync fetches the keys of the member who made a key change", async () => {
  const [admin, member, bot] = await Promise.all(["5001", "5002", "5003"].map(party));
  const events = await groupPage(admin, member, bot);

  // Without the admin's keys the key change does not verify: its key is
  // dropped and the message does not decrypt.
  assert.deepEqual(bot.core.decryptBatch(events).events, []);

  const directory = { [admin.userId]: [admin.record], [member.userId]: [member.record] };
  const asked = [];
  bot.core.fetchPublicKeysWith(async (userId) => {
    asked.push(userId);
    return directory[userId];
  });
  const page = await bot.core.decryptBatchAsync(events);
  assert.deepEqual(asked, ["5001", "5002"]);
  assert.deepEqual(page.errors, {});
  assert.deepEqual(page.missingSigningKeys, {});
  assert.deepEqual(page.unverifiedKeyChanges, {});
  assert.deepEqual(
    page.events.map(({ event }) => messageText(event)),
    [null, "hello group"],
  );
  // The raw event a reply to the message quotes.
  assert.equal(page.events[1].originalB64, events[1]);

  // The fetched keys are stored: the same page fetches nothing more.
  asked.length = 0;
  const again = await bot.core.decryptBatchAsync(events);
  assert.deepEqual(asked, []);
  assert.deepEqual(again.errors, {});
});

test("decryptBatchAsync keeps going when one user's keys cannot be fetched", async () => {
  const [admin, member, bot] = await Promise.all(["5001", "5002", "5003"].map(party));
  const events = await groupPage(admin, member, bot);

  bot.core.fetchPublicKeysWith(async (userId) => {
    if (userId === member.userId) throw new Error("HTTP 503");
    return [admin.record];
  });
  const page = await bot.core.decryptBatchAsync(events);
  // The admin's key change verified. Only the member's message, whose
  // signing key is still missing, is left out.
  assert.deepEqual(
    page.events.map(({ event }) => event.type),
    ["keyChange"],
  );
  assert.deepEqual(page.unverifiedKeyChanges, {});
  assert.deepEqual(page.missingSigningKeys, { 1: { userId: "5002", publicKeyVersion: "1" } });
  assert.deepEqual(Object.keys(page.errors), ["1"]);
});

test("prepareConversationKeyChangeAsync fetches the keys of both users of a one-to-one", async () => {
  const [sender, partner] = await Promise.all(["5001", "5002"].map(party));
  const directory = { [sender.userId]: [sender.record], [partner.userId]: [partner.record] };
  const asked = [];
  sender.core.fetchPublicKeysWith(async (userId) => {
    asked.push(userId);
    return directory[userId];
  });

  // The one-to-one is named by the partner's id, and no public keys are
  // passed.
  const prepared = await sender.core.prepareConversationKeyChangeAsync({ conversationId: partner.userId });
  assert.deepEqual(asked.sort(), ["5001", "5002"]);
  assert.deepEqual(prepared.conversationParticipantKeys.map((key) => key.userId).sort(), ["5001", "5002"]);
  // Each user decrypts the key the change holds for that user.
  for (const user of [sender, partner]) {
    const own = prepared.conversationParticipantKeys.find((key) => key.userId === user.userId);
    assert.deepEqual(
      Array.from(user.core.decryptConversationKey(own.encryptedConversationKey)),
      Array.from(prepared.conversationKey),
    );
  }
});

test("decryptBatch on an empty list is safe", async () => {
  const core = await loadedCore();
  const result = core.decryptBatch([], []);
  assert.equal(result.events.length, 0);
});

test("decryptOne rejects garbage input", async () => {
  const core = await loadedCore();
  assert.throws(() => core.decryptOne("not-valid-base64!!!", {}, []));
});

test("decryptOne falls back to the session stores", async () => {
  const core = await loadedCore();
  core.setCacheKeys(true);
  core.setSigningKeys(fixtureSigningKeys());
  core.decryptBatch([vectors.event_key_change_b64]);
  // Both key arguments omitted: the cached conversation key and the stored
  // signing keys decrypt + verify the fixture message.
  const event = core.decryptOne(vectors.event_message_b64);
  assert.equal(event.type, "message");
  assert.equal(event.content?.text, vectors.event_message_text);
  assert.equal(event.verified, true);
});

test("prepareConversationArchive signs an archive and an unarchive", async () => {
  // Each signed action is sendable as it is, and a recipient verifies it as
  // the setting it signs.
  const core = await loadedCore();
  for (const [archived, setting] of [[true, "archived"], [false, "unarchived"]]) {
    const prepared = core.prepareConversationArchive({ conversationId: "g123", archived });
    assert.equal(prepared.actionSignatures.length, 1);
    const [sig] = prepared.actionSignatures;
    assert.ok(sig.messageId);
    assert.ok(sig.encodedMessageEventDetail);
    assert.ok(sig.messageEventSignature.signature);

    const event = core.decryptOne(
      deliveredAction(sig, vectors.event_sender_id, "g123", "2100000000000000000"),
      {},
      fixtureSigningKeys(),
    );
    assert.equal(event.type, "settingsChange");
    assert.equal(event.verified, true);
    assert.equal(event.change.setting, setting);
  }
});

test("prepToRequest returns the SDK requestBody", async () => {
  const { prepToRequest } = await import("../src/chat-core.mjs");
  const core = await loadedCore();
  const prep = await core.prepareConversationKeyChangeAsync({
    publicKeys: [
      {
        userId: vectors.event_sender_id,
        identityPublicKey: vectors.identity_public_b64,
        publicKeyVersion: "1",
      },
    ],
    conversationId: "1000:2000",
  });
  const body = prepToRequest(prep);

  assert.equal(body.conversation_key_version, prep.conversationKeyVersion);
  assert.equal(body.conversation_participant_keys.length, 1);
  assert.deepEqual(Object.keys(body.conversation_participant_keys[0]).sort(), [
    "encrypted_conversation_key",
    "public_key_version",
    "user_id",
  ]);
  assert.equal(body.action_signatures.length, 1);
  const sig = body.action_signatures[0];
  assert.equal(sig.message_id, prep.actionSignatures[0].messageId);
  assert.ok(sig.encoded_message_event_detail);
  assert.equal(sig.message_event_signature.signing_public_key, core.publicKeys().signing);
  assert.ok(sig.message_event_signature.signature);
});

test("removalToRequest returns the SDK requestBody for member removal", async () => {
  const { removalToRequest } = await import("../src/chat-core.mjs");
  const core = await loadedCore();
  const prep = await core.prepareGroupMembersRemoveAsync({
    publicKeys: [
      {
        userId: vectors.event_sender_id,
        identityPublicKey: vectors.identity_public_b64,
        publicKeyVersion: "1",
      },
    ],
    conversationId: "g123",
    userIds: ["2000"],
  });
  const body = removalToRequest(prep);

  assert.deepEqual(body.user_ids, ["2000"]);
  assert.equal(body.action_signatures.length, 2);
  assert.equal(
    body.group_key_rotation_data.conversation_key_version,
    prep.conversationKeyVersion,
  );
  assert.equal(body.group_key_rotation_data.conversation_participant_keys.length, 1);
  assert.equal(
    body.group_key_rotation_data.conversation_participant_keys[0].user_id,
    vectors.event_sender_id,
  );
  assert.deepEqual(
    Object.keys(body.group_key_rotation_data.conversation_participant_keys[0]).sort(),
    ["encrypted_conversation_key", "public_key_version", "user_id"],
  );
  assert.equal(body.conversation_key_version, undefined);
  assert.equal(body.conversation_participant_keys, undefined);
});

test("prepareGroupCreateAsync yields the two required signatures", async () => {
  const core = await loadedCore();
  const prep = await core.prepareGroupCreateAsync({
    publicKeys: [
      {
        userId: vectors.event_sender_id,
        identityPublicKey: vectors.identity_public_b64,
        publicKeyVersion: "1",
      },
    ],
    conversationId: "g123",
    memberIds: [vectors.event_sender_id],
    adminIds: [vectors.event_sender_id],
    title: "hello from the js example",
  });
  assert.equal(prep.actionSignatures.length, 2);
  assert.ok(prep.conversationKey?.length === 32);
  // The title goes out encrypted under the new key: the group_name the
  // create request sends.
  assert.equal(core.decrypt(prep.encryptedTitle, prep.conversationKey), "hello from the js example");
});

test("prepareConversationMute signs a mute and an unmute", async () => {
  const core = await loadedCore();
  for (const muted of [true, false]) {
    const prepared = core.prepareConversationMute({ conversationId: "g123", muted });
    assert.equal(prepared.actionSignatures.length, 1, `muted=${muted}`);
    const [sig] = prepared.actionSignatures;
    assert.ok(sig.messageId, `muted=${muted}`);
    assert.ok(sig.encodedMessageEventDetail, `muted=${muted}`);
    assert.ok(sig.messageEventSignature.signature, `muted=${muted}`);
    assert.equal(sig.messageEventSignature.signingPublicKey, core.publicKeys().signing);
  }
});

test("encryptReaction targeting a raw event produces a sendable payload", async () => {
  const core = await loadedCore();
  const { requestBody, restConversationId, eventB64 } = core.encryptReaction({
    add: true,
    targetEvent: vectors.event_message_b64,
    emoji: "\u{1f44d}",
    conversationKey: convKey(),
    conversationKeyVersion: "1",
  });
  assert.equal(restConversationId, vectors.event_conversation_id.replace(":", "-"));
  assert.ok(eventB64);
  assert.deepEqual(Object.keys(requestBody).sort(), [
    "encoded_message_create_event",
    "encoded_message_event_signature",
    "message_id",
    "xdk_version",
  ]);
});

/**
 * Run `body` while chats created or given an identity read their feature
 * switches from a local server that turns v1_send on, as the X API would.
 */
async function withV1FeatureSwitches(body) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"features":{"v1_send":true}}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  process.env.CHAT_XDK_API_BASE_URL = `http://127.0.0.1:${server.address().port}/`;
  try {
    await body();
  } finally {
    delete process.env.CHAT_XDK_API_BASE_URL;
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test("a reply and a reaction can target one attachment", async () => {
  // Attachments carry ids in v1 sends.
  await withV1FeatureSwitches(async () => {
    const core = await loadedCore();
    const keys = { [vectors.event_conversation_key_version]: convKey() };
    const key = { conversationKey: convKey(), conversationKeyVersion: vectors.event_conversation_key_version };
    const photo = (mediaHashKey) => ({
      attachment_type: "media",
      media_hash_key: mediaHashKey,
      width: 4,
      height: 3,
      filesize_bytes: 1024,
      filename: `${mediaHashKey}.jpg`,
      media_type: 1,
    });

    // The switches arrive in the background: send until the album is v1.
    let album;
    let attachmentIds;
    const deadline = Date.now() + 10_000;
    for (;;) {
      const body = core.encryptReply({
        conversationId: vectors.event_conversation_id,
        text: "two photos",
        ...key,
        attachments: [photo("photo-1"), photo("photo-2")],
      });
      album = delivered(body.eventB64, "2100000000000000001");
      attachmentIds = core
        .decryptOne(album, keys, fixtureSigningKeys())
        .attachments.map((attachment) => attachment.attachmentId);
      if (attachmentIds.every(Boolean)) break;
      assert.ok(Date.now() < deadline, "the chat never turned v1 on");
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.equal(attachmentIds.length, 2);
    const second = attachmentIds[1];

    const reply = core.encryptReply({
      conversationId: vectors.event_conversation_id,
      text: "the second one",
      ...key,
      replyToEvent: album,
      replyToAttachmentId: second,
    });
    const decryptedReply = core.decryptOne(
      delivered(reply.eventB64, "2100000000000000002"),
      keys,
      fixtureSigningKeys(),
    );
    assert.equal(decryptedReply.content.replyingToPreview.replyingToAttachmentId, second);

    for (const [add, contentType, sequenceId] of [
      [true, "reaction", "2100000000000000003"],
      [false, "reactionRemoved", "2100000000000000004"],
    ]) {
      const reaction = core.encryptReaction({
        add,
        targetEvent: album,
        targetAttachmentId: second,
        emoji: "\u{1f44d}",
        ...key,
      });
      const { content } = core.decryptOne(delivered(reaction.eventB64, sequenceId), keys, fixtureSigningKeys());
      assert.equal(content.contentType, contentType);
      assert.equal(content.targetAttachmentId, second);
    }
  });
});

test("threaded reply by raw event with entities and TTL encrypts", async () => {
  const core = await loadedCore();
  const body = core.encryptReply({
    conversationId: vectors.event_conversation_id,
    text: "@user hello",
    conversationKey: convKey(),
    conversationKeyVersion: vectors.event_conversation_key_version,
    replyToEvent: vectors.event_message_b64,
    entities: [[0, 5, "mention"]],
    ttlMsec: 60_000,
  });
  assert.ok(body.requestBody.encoded_message_create_event);
});

test("encryptForward round-trips the original and the comment", async () => {
  const core = await loadedCore();
  const body = core.encryptForward({
    conversationId: vectors.event_conversation_id,
    forwardedText: "the original message",
    text: "look at this",
    conversationKey: convKey(),
    conversationKeyVersion: vectors.event_conversation_key_version,
  });
  const event = core.decryptOne(
    delivered(body.eventB64, "2100000000000000001"),
    { [vectors.event_conversation_key_version]: convKey() },
    fixtureSigningKeys(),
  );
  assert.equal(event.content.text, "look at this");
  assert.equal(event.content.forwardedMessage.messageText, "the original message");
  assert.equal(event.content.sentFrom, "messageForwardSheet");
});

test("media encrypt -> decrypt round-trip and truncation", async () => {
  // The message-first media flow: the message names the file by the media
  // hash key its upload started with, the file is encrypted from the
  // message's eventB64 in chunks, and it decrypts through that event. A
  // truncated file is detected.
  const core = await loadedCore();
  core.setIdentity("1000");
  const key = new Uint8Array(Buffer.from(vectors.conversation_key_b64, "base64"));
  const keys = { 1: key };
  const plaintext = Uint8Array.from({ length: 300_000 }, (_, i) => (i * 31 + 7) % 256);
  const body = core.encryptReply({
    conversationId: "1000:2000",
    text: "a photo",
    conversationKey: key,
    conversationKeyVersion: "1",
    attachments: [
      {
        attachment_type: "media",
        media_hash_key: "photo",
        width: 4,
        height: 3,
        filesize_bytes: ChatCore.encryptedFileSize(plaintext.length),
        filename: "photo.bin",
        media_type: 5,
      },
    ],
  });
  assert.ok(body.eventB64);

  const ciphertext = core.encryptMedia(plaintext, body.eventB64, key, "1", "photo");
  assert.equal(ciphertext.length, ChatCore.encryptedFileSize(plaintext.length));
  const decrypted = core.decryptMedia(ciphertext, body.eventB64, keys, "photo");
  assert.equal(decrypted.length, plaintext.length);
  assert.ok(decrypted.every((b, i) => b === plaintext[i]));

  assert.throws(
    () => core.decryptMedia(ciphertext.subarray(0, ciphertext.length - 4), body.eventB64, keys, "photo"),
    /truncated/,
  );
});

test("media from the fixture message opens", async () => {
  // Media encrypted by another client opens through its message's event.
  const core = await loadedCore();
  const keys = {
    [vectors.message_key_conversation_key_version]: new Uint8Array(
      Buffer.from(vectors.message_key_conversation_key_hex, "hex"),
    ),
  };
  for (const name of ["first", "second"]) {
    const decrypted = core.decryptMedia(
      new Uint8Array(Buffer.from(vectors[`media_${name}_encrypted_b64`], "base64")),
      vectors.event_message_key_b64,
      keys,
      vectors[`media_${name}_hash_key`],
    );
    assert.deepEqual(
      Buffer.from(decrypted),
      Buffer.from(vectors[`media_${name}_plaintext_b64`], "base64"),
    );
  }
});

test("sender-only cold-cache async sends and recovery pass REST 1:1 and group ids", async () => {
  const alice = await party("100");
  const bob = await party("200");
  const makeRecord = async (signer, members, conversationId) => {
    const prepared = await signer.core.prepareConversationKeyChangeAsync({
      publicKeys: members.map((m) => m.publicKey),
      conversationId,
    });
    const encoded = deliveredAction(
      prepared.actionSignatures[0],
      signer.userId,
      conversationId,
      "2100000000000000000",
    );
    return {
      version: prepared.conversationKeyVersion,
      record: {
        key_version: prepared.conversationKeyVersion,
        conversation_id: conversationId,
        encoded_event: encoded,
      },
    };
  };

  const dm1 = await makeRecord(bob, [alice, bob], "100:200");
  await new Promise((r) => setTimeout(r, 5));
  const dm2 = await makeRecord(bob, [alice, bob], "100:200");
  const group1 = await makeRecord(bob, [alice, bob], "g900");

  let latestDm = dm1.record;
  const asked = [];
  const pks = { [alice.userId]: [alice.record], [bob.userId]: [bob.record] };
  alice.core.fetchPublicKeysWith(async (uid) => pks[uid] ?? []);
  alice.core.fetchConversationKeysWith(async (convId, versions) => {
    asked.push([convId, [...versions]]);
    if (convId === "100-200") return [latestDm];
    if (convId === "g900") return [group1.record];
    return [];
  });

  // Cold-cache 1:1 message passes REST "100-200" to the hook, while signing stays "100:200".
  const sent = await alice.core.encryptReplyAsync({
    conversationId: "100:200",
    text: "sender-only hello",
  });
  assert.deepEqual(asked, [["100-200", []]]);

  bob.core.fetchPublicKeysWith(async (uid) => pks[uid] ?? []);
  bob.core.fetchConversationKeysWith(async (convId) =>
    convId === "100-200" ? [dm1.record] : [],
  );
  const bobDec = await bob.core.decryptBatchAsync([sent.eventB64]);
  assert.deepEqual(bobDec.errors, {});
  assert.equal(bobDec.events.length, 1);
  assert.equal(bobDec.events[0].event.conversationId, "100:200");
  assert.equal(messageText(bobDec.events[0].event), "sender-only hello");

  // Cold-cache forward and group metadata async wrappers pass REST "100-200" and "g900".
  asked.length = 0;
  alice.core.setCacheKeys(false);
  alice.core.setCacheKeys(true);
  const fwd = await alice.core.encryptForwardAsync({
    conversationId: "100:200",
    forwardedText: "forwarded",
  });
  assert.ok(fwd.eventB64);
  assert.deepEqual(asked, [["100-200", []]]);

  asked.length = 0;
  const title = await alice.core.prepareGroupTitleChangeAsync({
    conversationId: "g900",
    title: "Cold Group Title",
  });
  assert.ok(title.encryptedValue);
  assert.deepEqual(asked, [["g900", []]]);

  // Recovery on conversationKeyOutOfDate fetches newer key via REST "100-200".
  asked.length = 0;
  latestDm = dm2.record;
  const recovery = await alice.core.recoverSendAsync({
    conversationId: "100:200",
    problem: "conversationKeyOutOfDate",
  });
  assert.equal(recovery.action, "reencrypt");
  assert.equal(recovery.conversationKeyVersion, dm2.version);
  assert.deepEqual(asked, [["100-200", []]]);
});

test("connected apps receive 1:1 keys only and can send on behalf of a participant", async () => {
  const { prepToRequest } = await import("../src/chat-core.mjs");
  const customer = await party("100");
  const business = await party("200");
  const appOwner = await party("900");

  const businessRecord = {
    ...business.record,
    connected_apps: [
      {
        client_app_id: "app-1",
        owner_id: appOwner.userId,
        public_key: appOwner.record.public_key,
        public_key_version: appOwner.record.public_key_version,
        signing_public_key: appOwner.record.signing_public_key,
        identity_public_key_signature: appOwner.record.identity_public_key_signature,
      },
    ],
  };
  const pks = {
    [customer.userId]: [customer.record],
    [business.userId]: [businessRecord],
  };
  customer.core.fetchPublicKeysWith(async (uid) => pks[uid] ?? []);

  // Non-self 1:1 key change includes the connected-app copy in requestBody (and never conversation_key).
  const dmPrep = await customer.core.prepareConversationKeyChangeAsync({
    conversationId: `${customer.userId}:${business.userId}`,
  });
  assert.equal(dmPrep.restConversationId, "100-200");
  assert.equal(dmPrep.requestBody.conversation_key, undefined);
  assert.equal(dmPrep.requestBody.connected_app_conversation_keys.length, 1);
  assert.equal(dmPrep.requestBody.connected_app_conversation_keys[0].user_id, appOwner.userId);
  const dmBody = prepToRequest(dmPrep);
  assert.equal(dmBody.connected_app_conversation_keys.length, 1);
  assert.equal(dmBody.connected_app_conversation_keys[0].user_id, appOwner.userId);
  const ckey = appOwner.core.decryptConversationKey(
    dmBody.connected_app_conversation_keys[0].encrypted_conversation_key,
  );
  assert.deepEqual(ckey, dmPrep.conversationKey);

  // Group create omits connected_app_conversation_keys (1:1 only).
  const groupPrep = await customer.core.prepareGroupCreateAsync({
    conversationId: "g123",
    memberIds: [customer.userId, business.userId],
    adminIds: [customer.userId],
  });
  assert.equal(prepToRequest(groupPrep).connected_app_conversation_keys, undefined);
  assert.equal(groupPrep.requestBody.connected_app_conversation_keys, undefined);

  // Connected app enables connected-app mode once via setIdentity({ clientAppId })
  // and infers the business account automatically via the public-keys hook.
  appOwner.core.setIdentity(appOwner.userId, { clientAppId: "app-1" });
  appOwner.core.fetchPublicKeysWith(async (uid) => pks[uid] ?? []);
  const sent = await appOwner.core.encryptReplyAsync({
    conversationId: dmPrep.conversationId,
    text: "Hello from connected app",
    conversationKey: ckey,
    conversationKeyVersion: dmPrep.conversationKeyVersion,
  });
  assert.equal(sent.restConversationId, "100-200");
  assert.equal(sent.requestBody.rest_conversation_id, undefined);
  assert.equal(sent.requestBody.event_b64, undefined);
  const received = customer.core.decryptOne(
    sent.eventB64,
    { [dmPrep.conversationKeyVersion]: ckey },
  );
  assert.equal(received.verified, true);
  assert.equal(received.senderId, business.userId);
  assert.equal(messageText(received), "Hello from connected app");

  const readAction = await appOwner.core.prepareMarkConversationReadAsync({
    conversationId: dmPrep.conversationId,
    seenUntilSequenceId: "2100000000000000000",
  });
  assert.equal(readAction.restConversationId, "100-200");
  assert.equal(readAction.requestBody.action_signatures.length, 1);
  const sig = readAction.actionSignatures[0].messageEventSignature;
  assert.deepEqual(Object.keys(sig), ["thirdPartyAppSignature"]);
  assert.equal(sig.thirdPartyAppSignature.clientApplicationId, "app-1");
  assert.equal(sig.thirdPartyAppSignature.ownerUserId, appOwner.userId);
  assert.ok(sig.thirdPartyAppSignature.signature);
  assert.ok(sig.thirdPartyAppSignature.signatureVersion);
  assert.ok(sig.thirdPartyAppSignature.publicKeyVersion);
  assert.equal(sig.thirdPartyAppSignature.signingPublicKey, undefined);
  const bodySig = readAction.requestBody.action_signatures[0].message_event_signature;
  assert.deepEqual(Object.keys(bodySig), ["third_party_app_signature"]);

  // Connected app can also start or rotate a non-self 1:1 conversation.
  const appPrep = await appOwner.core.prepareConversationKeyChangeAsync({
    conversationId: dmPrep.conversationId,
  });
  assert.equal(appPrep.conversationId, "100:200");
  assert.equal(appPrep.restConversationId, "100-200");
  assert.equal(appPrep.conversationParticipantKeys.length, 2);
  assert.equal(appPrep.connectedAppConversationKeys.length, 1);
  assert.deepEqual(
    Object.keys(appPrep.requestBody.action_signatures[0].message_event_signature),
    ["third_party_app_signature"],
  );
});

