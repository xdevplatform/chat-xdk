#!/usr/bin/env node
// Produce and verify cross-edition interop bundles using @xdevplatform/chat-xdk-server (WASM).
//
// Used in CI to verify bidirectional key-blob and ciphertext compatibility
// between Linux ARM64 Go builds and the Node.js WASM edition.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

import { createChat, encryptedFileSize } from "../../crates/wasm/js-server/index.js";

if (typeof globalThis.crypto === "undefined") {
  globalThis.crypto = crypto.webcrypto;
}

const ENFORCED_SEQUENCE = "2100000000000000000";

function thriftStringField(id, value) {
  const bytes = Buffer.from(value, "utf-8");
  const header = Buffer.alloc(7);
  header[0] = 11;
  header.writeUInt16BE(id, 1);
  header.writeUInt32BE(bytes.length, 3);
  return Buffer.concat([header, bytes]);
}

function thriftStructField(id, body) {
  const header = Buffer.alloc(3);
  header[0] = 12;
  header.writeUInt16BE(id, 1);
  return Buffer.concat([header, body]);
}

function deliverEvent(eventB64, sequenceId) {
  return Buffer.concat([
    thriftStringField(1, sequenceId),
    Buffer.from(eventB64, "base64"),
  ]).toString("base64");
}

function deliverAction(action, senderId, conversationId, sequenceId) {
  const signed = action.messageEventSignature;
  const signature = Buffer.concat([
    thriftStringField(1, signed.signature),
    thriftStringField(2, signed.publicKeyVersion),
    thriftStringField(3, signed.signatureVersion),
    Buffer.from([0]),
  ]);
  const delivered = Buffer.concat([
    thriftStringField(1, sequenceId),
    thriftStringField(2, action.messageId),
    thriftStringField(3, senderId),
    thriftStringField(4, conversationId),
    thriftStructField(7, Buffer.from(action.encodedMessageEventDetail, "base64")),
    thriftStructField(9, signature),
    Buffer.from([0]),
  ]);
  return delivered.toString("base64");
}

function b64ToBytes(b64) {
  return Uint8Array.from(Buffer.from(b64, "base64"));
}

async function produceBundle(producer) {
  const aliceId = "7301";
  const bobId = "7302";
  const keyVersion = "1";
  const mediaHashKey = "cross-edition-node-media-1";
  const messageText = "Hello from Node WASM to Go ARM64 — café 🔐";
  const replyText = "Threaded reply from Node WASM";

  const alice = await createChat();
  const aliceReg = alice.generateKeypairs().publicKey;
  alice.setIdentity({ userId: aliceId, signingKeyVersion: keyVersion });
  alice.setCacheKeys(true);

  const bob = await createChat();
  const bobReg = bob.generateKeypairs().publicKey;
  const bobExported = bob.exportKeys();
  assert.equal(bobExported.length, 64);

  const prepared = alice.prepareConversationKeyChange({
    publicKeys: [
      { userId: aliceId, identityPublicKey: aliceReg.publicKey, publicKeyVersion: keyVersion },
      { userId: bobId, identityPublicKey: bobReg.publicKey, publicKeyVersion: keyVersion },
    ],
  });
  const bobEntry = prepared.conversationParticipantKeys.find((k) => k.userId === bobId);
  assert.ok(bobEntry, "missing participant key for bob");
  const keyChangeEvent = deliverAction(
    prepared.actionSignatures[0],
    aliceId,
    prepared.conversationId,
    ENFORCED_SEQUENCE,
  );

  const mediaPlaintext = new Uint8Array(4096);
  for (let i = 0; i < mediaPlaintext.length; i++) {
    mediaPlaintext[i] = (i * 37 + 13) & 0xff;
  }
  const encSize = encryptedFileSize(mediaPlaintext.length);
  const mediaSha = crypto.createHash("sha256").update(mediaPlaintext).digest("base64");

  const msgPayload = alice.encryptMessage({
    conversationId: prepared.conversationId,
    text: messageText,
    attachments: [
      {
        attachment_type: "media",
        media_hash_key: mediaHashKey,
        width: 640,
        height: 480,
        filesize_bytes: encSize,
        filename: "sample.bin",
        media_type: 5,
        plaintext_sha256: mediaSha,
      },
    ],
  });
  const msgEvent = deliverEvent(msgPayload.eventB64, "2100000000000000002");

  const mediaEncrypted = alice.encryptFile({
    file: mediaPlaintext,
    eventB64: msgPayload.eventB64,
    mediaHashKey,
  });

  const standaloneKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) standaloneKey[i] = 0xa0 + i;
  const standaloneEncrypted = alice.encryptFileWithKey({
    file: mediaPlaintext,
    key: standaloneKey,
  });

  const replyPayload = alice.encryptReply({
    conversationId: prepared.conversationId,
    text: replyText,
    replyToEvent: msgEvent,
  });
  const replyEvent = deliverEvent(replyPayload.eventB64, "2100000000000000003");

  const signedData = Uint8Array.from(Buffer.from("cross-edition-node-signature-v1", "utf-8"));
  const signature = alice.sign(signedData);

  return {
    producer,
    alice_user_id: aliceId,
    bob_user_id: bobId,
    key_version: keyVersion,
    conversation_id: prepared.conversationId,
    bob_private_keys_b64: Buffer.from(bobExported).toString("base64"),
    alice_public_key_record: {
      public_key_version: keyVersion,
      public_key: aliceReg.publicKey,
      signing_public_key: aliceReg.signingPublicKey,
      identity_public_key_signature: aliceReg.identityPublicKeySignature,
    },
    key_change_event_b64: keyChangeEvent,
    encrypted_conversation_key_for_bob: bobEntry.encryptedConversationKey,
    conversation_key_version: prepared.conversationKeyVersion,
    message_event_b64: msgEvent,
    message_text: messageText,
    reply_event_b64: replyEvent,
    reply_text: replyText,
    media_hash_key: mediaHashKey,
    media_plaintext_b64: Buffer.from(mediaPlaintext).toString("base64"),
    media_encrypted_whole_b64: Buffer.from(mediaEncrypted).toString("base64"),
    media_encrypted_chunked_b64: "",
    standalone_file_key_b64: Buffer.from(standaloneKey).toString("base64"),
    standalone_file_encrypted_b64: Buffer.from(standaloneEncrypted).toString("base64"),
    signed_data_b64: Buffer.from(signedData).toString("base64"),
    signature_b64: Buffer.from(signature).toString("base64"),
  };
}

async function verifyBundle(bundle) {
  const producer = bundle.producer;
  const bob = await createChat();
  const bobKeys = b64ToBytes(bundle.bob_private_keys_b64);
  bob.importKeys({ keys: bobKeys, signingKeyVersion: bundle.key_version });
  assert.deepEqual(
    Buffer.from(bob.exportKeys()),
    Buffer.from(bobKeys),
    `[${producer}] exportKeys round-trip mismatch`,
  );
  bob.setIdentity({ userId: bundle.bob_user_id, signingKeyVersion: bundle.key_version });
  bob.setCacheKeys(true);

  const rec = bundle.alice_public_key_record;
  assert.equal(
    bob.verifyKeyBinding(rec.public_key, rec.signing_public_key, rec.identity_public_key_signature),
    true,
    `[${producer}] verifyKeyBinding failed`,
  );
  assert.equal(
    bob.verify(rec.signing_public_key, b64ToBytes(bundle.signature_b64), b64ToBytes(bundle.signed_data_b64)),
    true,
    `[${producer}] verify failed`,
  );

  const unwrapped = bob.decryptConversationKey(bundle.encrypted_conversation_key_for_bob);
  assert.equal(unwrapped.length, 32);

  bob.addPublicKeys({ [bundle.alice_user_id]: [rec] });
  const batch = bob.decryptEvents({
    events: [
      bundle.key_change_event_b64,
      bundle.message_event_b64,
      bundle.reply_event_b64,
    ],
  });
  assert.deepEqual(batch.errors, {}, `[${producer}] batch errors`);
  assert.equal(batch.conversationKeys.latestVersion, bundle.conversation_key_version);
  assert.deepEqual(
    Buffer.from(batch.conversationKeys.keys[bundle.conversation_key_version]),
    Buffer.from(unwrapped),
  );

  const msgs = batch.events.map((row) => row.event).filter((ev) => ev.type === "message");
  assert.equal(msgs.length, 2);
  assert.ok(msgs.every((m) => m.verified));
  assert.equal(msgs[0].content.text, bundle.message_text);
  assert.equal(msgs[1].content.text, bundle.reply_text);

  const single = bob.decryptEvent({ eventB64: bundle.message_event_b64 });
  assert.equal(single.verified, true);
  assert.equal(single.content.text, bundle.message_text);

  const expectedMedia = Buffer.from(bundle.media_plaintext_b64, "base64");
  const decryptedWhole = bob.decryptFile({
    encrypted: b64ToBytes(bundle.media_encrypted_whole_b64),
    eventB64: bundle.message_event_b64,
    mediaHashKey: bundle.media_hash_key,
  });
  assert.deepEqual(Buffer.from(decryptedWhole), expectedMedia);

  if (bundle.media_encrypted_chunked_b64) {
    const decryptedChunked = bob.decryptFile({
      encrypted: b64ToBytes(bundle.media_encrypted_chunked_b64),
      eventB64: bundle.message_event_b64,
      mediaHashKey: bundle.media_hash_key,
    });
    assert.deepEqual(Buffer.from(decryptedChunked), expectedMedia);
  }

  const decryptedStandalone = bob.decryptFileWithKey({
    encrypted: b64ToBytes(bundle.standalone_file_encrypted_b64),
    key: b64ToBytes(bundle.standalone_file_key_b64),
  });
  assert.deepEqual(Buffer.from(decryptedStandalone), expectedMedia);
}

const [cmd, ...args] = process.argv.slice(2);
if (!cmd || args.length === 0 || !["write", "verify"].includes(cmd)) {
  console.error("usage: interop_bundle.mjs {write <out.json> | verify <in.json> [...]}");
  process.exit(2);
}

if (cmd === "write") {
  const outPath = args[0];
  const bundle = await produceBundle(process.env.CHAT_XDK_INTEROP_PRODUCER || "node-wasm");
  await verifyBundle(bundle);
  await fs.mkdir(path.dirname(path.resolve(outPath)), { recursive: true });
  await fs.writeFile(outPath, JSON.stringify(bundle, null, 2), "utf-8");
  console.log(`node: wrote and self-verified ${outPath} (${bundle.producer})`);
} else {
  for (const filePath of args) {
    const bundle = JSON.parse(await fs.readFile(filePath, "utf-8"));
    await verifyBundle(bundle);
    console.log(`node: verified ${filePath} from ${bundle.producer}`);
  }
}
