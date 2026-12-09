#!/usr/bin/env node
/**
 * JS/WASM browser (@xdevplatform/chat-xdk) + Node server (@xdevplatform/chat-xdk-server)
 * parity and cross-binding interop driver.
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");

const browserMod = await import(path.join(repoRoot, "crates/wasm/js/index.js"));
const serverMod = await import(path.join(repoRoot, "crates/wasm/js-server/index.js"));

const CLIENT_APP_ID = "900001";

function b64Encode(bytes) {
  return Buffer.from(bytes).toString("base64");
}
function b64Decode(str) {
  return new Uint8Array(Buffer.from(str, "base64"));
}
function thriftString(fieldId, value) {
  const raw = Buffer.from(value, "utf8");
  const out = Buffer.alloc(7 + raw.length);
  out[0] = 0x0b;
  out.writeUInt16BE(fieldId, 1);
  out.writeUInt32BE(raw.length, 3);
  raw.copy(out, 7);
  return out;
}
function thriftStruct(fieldId, body) {
  const hdr = Buffer.alloc(3);
  hdr[0] = 0x0c;
  hdr.writeUInt16BE(fieldId, 1);
  return Buffer.concat([hdr, Buffer.from(body)]);
}
function deliverSend(eventB64, seq) {
  return Buffer.concat([thriftString(1, seq), Buffer.from(eventB64, "base64")]).toString("base64");
}
function encodeSig(sig) {
  const parts = [];
  if (sig.signature) parts.push(thriftString(1, sig.signature));
  if (sig.publicKeyVersion) parts.push(thriftString(2, sig.publicKeyVersion));
  if (sig.signatureVersion) parts.push(thriftString(3, sig.signatureVersion));
  if (sig.thirdPartyAppSignature) {
    const a = sig.thirdPartyAppSignature;
    const inner = [];
    if (a.clientApplicationId) inner.push(thriftString(1, a.clientApplicationId));
    if (a.ownerUserId) inner.push(thriftString(2, a.ownerUserId));
    inner.push(thriftString(3, a.signature));
    inner.push(thriftString(4, a.publicKeyVersion));
    inner.push(thriftString(5, a.signatureVersion));
    inner.push(Buffer.from([0x00]));
    parts.push(thriftStruct(6, Buffer.concat(inner)));
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}
function deliverAction(action, senderId, convId, seq) {
  return Buffer.concat([
    thriftString(1, seq),
    thriftString(2, action.messageId),
    thriftString(3, senderId),
    thriftString(4, convId),
    thriftString(6, "1700000000000"),
    thriftStruct(7, Buffer.from(action.encodedMessageEventDetail, "base64")),
    thriftStruct(9, encodeSig(action.messageEventSignature)),
    Buffer.from([0x00]),
  ]).toString("base64");
}

async function checkBrowserInvariant() {
  const browserChat = await browserMod.createChat();
  assert.equal(typeof browserChat.exportKeys, "undefined", "browser Chat must NOT expose exportKeys");
  assert.equal(typeof browserChat.importKeys, "undefined", "browser Chat must NOT expose importKeys");
  assert.equal(typeof browserChat.generateKeypairs, "function", "browser Chat must expose generateKeypairs");
  assert.equal(typeof browserChat.encryptMessage, "function", "browser Chat must expose encryptMessage");
  assert.equal(typeof browserChat.decryptEvents, "function", "browser Chat must expose decryptEvents");
}

async function writeBundle(outPath) {
  await checkBrowserInvariant();

  const alice = await serverMod.createChat();
  const aliceReg = alice.generateKeypairs().publicKey;
  alice.setIdentity({ userId: "1111", signingKeyVersion: "1" });
  alice.setCacheKeys(true);

  const bob = await serverMod.createChat();
  const bobReg = bob.generateKeypairs().publicKey;
  bob.setIdentity({ userId: "2222", signingKeyVersion: "1" });
  bob.setCacheKeys(true);

  const appOwner = await serverMod.createChat();
  const appReg = appOwner.generateKeypairs().publicKey;
  appOwner.setIdentity({ userId: "9999", signingKeyVersion: "1", clientAppId: CLIENT_APP_ID });
  appOwner.setCacheKeys(true);

  const appEntrySnake = {
    client_app_id: CLIENT_APP_ID,
    owner_id: "9999",
    public_key: appReg.publicKey,
    public_key_version: "1",
    signing_public_key: appReg.signingPublicKey,
    identity_public_key_signature: appReg.identityPublicKeySignature,
  };
  const aliceRecSnake = {
    public_key_version: "1",
    public_key: aliceReg.publicKey,
    signing_public_key: aliceReg.signingPublicKey,
    identity_public_key_signature: aliceReg.identityPublicKeySignature,
    connected_apps: [appEntrySnake],
  };
  const bobRecSnake = {
    public_key_version: "1",
    public_key: bobReg.publicKey,
    signing_public_key: bobReg.signingPublicKey,
    identity_public_key_signature: bobReg.identityPublicKeySignature,
  };
  const appRecSnake = {
    public_key_version: "1",
    public_key: appReg.publicKey,
    signing_public_key: appReg.signingPublicKey,
    identity_public_key_signature: appReg.identityPublicKeySignature,
  };
  const roster = { "1111": [aliceRecSnake], "2222": [bobRecSnake], "9999": [appRecSnake] };
  alice.addPublicKeys(roster);
  bob.addPublicKeys(roster);
  appOwner.addPublicKeys(roster);

  const ck = alice.prepareConversationKeyChange({
    publicKeys: [
      {
        userId: "1111",
        identityPublicKey: aliceReg.publicKey,
        publicKeyVersion: "1",
        connectedApps: [
          {
            clientAppId: CLIENT_APP_ID,
            ownerId: "9999",
            publicKey: appReg.publicKey,
            publicKeyVersion: "1",
            signingPublicKey: appReg.signingPublicKey,
            identityPublicKeySignature: appReg.identityPublicKeySignature,
          },
        ],
      },
      { userId: "2222", identityPublicKey: bobReg.publicKey, publicKeyVersion: "1" },
    ],
  });
  const ckVer = ck.conversationKeyVersion;
  const ckEv = deliverAction(ck.actionSignatures[0], "1111", "1111:2222", "90010");
  const appInit = appOwner.decryptEvents({ events: [ckEv] });
  assert.equal(Object.keys(appInit.errors).length, 0);

  const directText = "Direct hello from js-wasm café";
  const m1 = alice.encryptMessage({
    conversationId: "1111:2222",
    text: directText,
    ctas: [{ label: "Open", url: "https://x.com" }],
    quickReply: { request: { options: { id: "qr-js", options: [{ id: "1", label: "Yes" }] } } },
  });
  const m1Ev = deliverSend(m1.eventB64, "90011");
  const r1 = alice.encryptReply({ conversationId: "1111:2222", text: "JS reply", replyToEvent: m1Ev });
  const r1Ev = deliverSend(r1.eventB64, "90012");
  const rx1 = alice.encryptAddReaction({ targetEvent: m1Ev, emoji: "🔥" });
  const rx1Ev = deliverSend(rx1.eventB64, "90013");
  const ed1 = alice.encryptEdit({ targetEvent: m1Ev, updatedText: "Edited from JS" });
  const ed1Ev = deliverSend(ed1.eventB64, "90014");
  const fw1 = alice.encryptForward({ conversationId: "1111:2222", forwardedText: "Forwarded from JS" });
  const fw1Ev = deliverSend(fw1.eventB64, "90015");
  const rd1 = alice.prepareMarkConversationRead({
    conversationId: "1111:2222",
    seenUntilSequenceId: "90011",
    seenAtMsec: 1700000001000,
  });
  const rd1Ev = deliverAction(rd1.actionSignatures[0], "1111", "1111:2222", "90016");
  const ar1 = alice.prepareConversationArchive({ conversationId: "1111:2222", archived: true });
  const ar1Ev = deliverAction(ar1.actionSignatures[0], "1111", "1111:2222", "90017");
  const mu1 = alice.prepareConversationMute({ conversationId: "1111:2222", muted: true });
  const mu1Ev = deliverAction(mu1.actionSignatures[0], "1111", "1111:1111", "90018");
  const tt1 = alice.prepareMessageTtlChange({ conversationId: "1111:2222", ttlMsec: 60000 });
  const tt1Ev = deliverAction(tt1.actionSignatures[0], "1111", "1111:2222", "90019");
  const sc1 = alice.prepareScreenCapture({ conversationId: "1111:2222", change: "blockingEnabled" });
  const sc1Ev = deliverAction(sc1.actionSignatures[0], "1111", "1111:2222", "90020");
  const dl1 = alice.prepareMessageDelete({ conversationId: "1111:2222", sequenceIds: ["90011"], deleteForAll: false });
  const dl1Ev = deliverAction(dl1.actionSignatures[0], "1111", "1111:2222", "90021");

  const appText = "Connected-app hello from js-wasm";
  const am1 = appOwner.encryptMessage({ conversationId: "1111:2222", text: appText });
  const am1Ev = deliverSend(am1.eventB64, "90030");
  const arApp = appOwner.encryptReply({ conversationId: "1111:2222", text: "Connected-app JS reply", replyToEvent: am1Ev });
  const arAppEv = deliverSend(arApp.eventB64, "90031");
  const ard = appOwner.prepareMarkConversationRead({
    conversationId: "1111:2222",
    seenUntilSequenceId: "90030",
    seenAtMsec: 1700000002000,
  });
  const ardEv = deliverAction(ard.actionSignatures[0], "1111", "1111:2222", "90032");

  const mediaPt = new Uint8Array(2048);
  for (let i = 0; i < mediaPt.length; i++) mediaPt[i] = (i * 23 + 11) & 0xff;
  const mhk = "js-interop-media-1";
  const mm = alice.encryptMessage({
    conversationId: "1111:2222",
    text: "js media",
    attachments: [
      {
        attachment_type: "media",
        media_hash_key: mhk,
        width: 100,
        height: 100,
        filesize_bytes: serverMod.encryptedFileSize(mediaPt.length),
        filename: "js.bin",
        media_type: 5,
        plaintext_sha256: crypto.createHash("sha256").update(mediaPt).digest("base64"),
      },
    ],
  });
  const mmEv = deliverSend(mm.eventB64, "90040");
  const mediaEnc = alice.encryptFile({ file: mediaPt, eventB64: mm.eventB64, mediaHashKey: mhk });
  const standaloneKey = new Uint8Array(32).fill(0x6b);
  const standaloneEnc = alice.encryptFileWithKey({ file: mediaPt, key: standaloneKey });

  const gid = "g88888";
  const gc = alice.prepareGroupCreate({
    publicKeys: [
      { userId: "1111", identityPublicKey: aliceReg.publicKey, publicKeyVersion: "1" },
      { userId: "2222", identityPublicKey: bobReg.publicKey, publicKeyVersion: "1" },
    ],
    conversationId: gid,
    memberIds: ["1111", "2222"],
    adminIds: ["1111"],
    title: "JS Group",
  });
  const gEvents = gc.actionSignatures.map((a, i) => deliverAction(a, "1111", gid, String(91000 + i)));
  const gText = "Group hello from js-wasm";
  const gm = alice.encryptMessage({ conversationId: gid, text: gText });
  gEvents.push(deliverSend(gm.eventB64, "91010"));

  const bobEntry = ck.conversationParticipantKeys.find((k) => k.userId === "2222");
  const ckeyBytes = bob.decryptConversationKey(bobEntry.encryptedConversationKey);
  const signedPayload = "chat-xdk-js-parity-payload-v1";
  const sig = alice.sign(new TextEncoder().encode(signedPayload));

  const bundle = {
    producer: "js-wasm",
    v1_send: false,
    alice_id: "1111",
    bob_id: "2222",
    app_owner_id: "9999",
    client_app_id: CLIENT_APP_ID,
    key_version: "1",
    alice_private_keys_b64: b64Encode(alice.exportKeys()),
    bob_private_keys_b64: b64Encode(bob.exportKeys()),
    app_owner_private_keys_b64: b64Encode(appOwner.exportKeys()),
    alice_public_key_record: aliceRecSnake,
    bob_public_key_record: bobRecSnake,
    app_owner_public_key_record: appRecSnake,
    conversation_id: "1111:2222",
    conversation_key_version: ckVer,
    conversation_key_b64: b64Encode(ckeyBytes),
    ckce_event_b64: ckEv,
    direct_events: [m1Ev, r1Ev, rx1Ev, ed1Ev, fw1Ev, rd1Ev, ar1Ev, mu1Ev, tt1Ev, sc1Ev, dl1Ev],
    direct_expected_text: directText,
    connected_app_events: [am1Ev, arAppEv, ardEv],
    connected_app_expected_text: appText,
    media_event_b64: mmEv,
    media_hash_key: mhk,
    media_plaintext_b64: b64Encode(mediaPt),
    media_encrypted_b64: b64Encode(mediaEnc),
    standalone_key_b64: b64Encode(standaloneKey),
    standalone_encrypted_b64: b64Encode(standaloneEnc),
    group_id: gid,
    group_events: gEvents,
    group_expected_text: gText,
    ecies_plaintext_b64: b64Encode(ckeyBytes),
    ecies_ciphertext_for_bob_b64: bobEntry.encryptedConversationKey,
    secretbox_plaintext_b64: b64Encode(new TextEncoder().encode("js-placeholder")),
    secretbox_ciphertext_b64: "",
    signed_payload_utf8: signedPayload,
    alice_signature_b64: b64Encode(sig),
  };
  fs.writeFileSync(outPath, JSON.stringify(bundle, null, 2));
  console.log(`JS/WASM wrote parity bundle to ${outPath}`);
}

async function verifyBundle(inPath) {
  await checkBrowserInvariant();
  const b = JSON.parse(fs.readFileSync(inPath, "utf8"));
  const roster = {
    [b.alice_id]: [b.alice_public_key_record],
    [b.bob_id]: [b.bob_public_key_record],
    [b.app_owner_id]: [b.app_owner_public_key_record],
  };

  const bob = await serverMod.createChat();
  bob.importKeys({ keys: b64Decode(b.bob_private_keys_b64), signingKeyVersion: b.key_version });
  bob.setIdentity({ userId: b.bob_id, signingKeyVersion: b.key_version });
  bob.setCacheKeys(true);
  bob.addPublicKeys(roster);

  const events = [b.ckce_event_b64, ...b.direct_events, ...b.connected_app_events, b.media_event_b64];
  const res = bob.decryptEvents({ events });
  assert.equal(Object.keys(res.errors).length, 0, `JS Bob decrypt errors: ${JSON.stringify(res.errors)}`);

  const keysMap = res.conversationKeys.keys;
  assert.deepEqual(
    Buffer.from(keysMap[b.conversation_key_version]),
    Buffer.from(b.conversation_key_b64, "base64"),
  );

  const texts = res.events
    .filter((e) => e.event.type === "message" && e.event.verified)
    .map((e) => e.event.content?.text);
  assert.ok(texts.includes(b.direct_expected_text), `Missing direct text in ${JSON.stringify(texts)}`);
  assert.ok(texts.includes(b.connected_app_expected_text), `Missing connected-app text in ${JSON.stringify(texts)}`);

  const mediaPt = b64Decode(b.media_plaintext_b64);
  const mediaDec = bob.decryptFile({
    encrypted: b64Decode(b.media_encrypted_b64),
    eventB64: b.media_event_b64,
    conversationKeys: keysMap,
    mediaHashKey: b.media_hash_key,
  });
  assert.deepEqual(Buffer.from(mediaDec), Buffer.from(mediaPt));

  const standaloneDec = bob.decryptFileWithKey({
    encrypted: b64Decode(b.standalone_encrypted_b64),
    key: b64Decode(b.standalone_key_b64),
  });
  assert.deepEqual(Buffer.from(standaloneDec), Buffer.from(mediaPt));

  const gres = bob.decryptEvents({ events: b.group_events });
  assert.equal(Object.keys(gres.errors).length, 0, `JS group errors: ${JSON.stringify(gres.errors)}`);
  const gtexts = gres.events
    .filter((e) => e.event.type === "message" && e.event.verified)
    .map((e) => e.event.content?.text);
  assert.ok(gtexts.includes(b.group_expected_text));

  // Connected app unwraps CKCE via third_party_integration_keys
  const app = await serverMod.createChat();
  app.importKeys({ keys: b64Decode(b.app_owner_private_keys_b64), signingKeyVersion: b.key_version });
  app.setIdentity({ userId: b.app_owner_id, signingKeyVersion: b.key_version, clientAppId: b.client_app_id });
  app.setCacheKeys(true);
  app.addPublicKeys(roster);
  const appRes = app.decryptEvents({ events: [b.ckce_event_b64, b.direct_events[0]] });
  assert.equal(Object.keys(appRes.errors).length, 0);

  assert.equal(
    bob.verify(
      b.alice_public_key_record.signing_public_key,
      b64Decode(b.alice_signature_b64),
      new TextEncoder().encode(b.signed_payload_utf8),
    ),
    true,
  );
  console.log(`JS/WASM verified bundle from '${b.producer}' cleanly`);
}

async function runLiveWorker(browserMode) {
  const mod = browserMode ? browserMod : serverMod;
  if (browserMode) {
    await checkBrowserInvariant();
  }
  const chats = new Map();
  let nextId = 1;
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  try {
    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const req = JSON.parse(line);
        const op = req.op;
        let result;
        if (op === "create_chat") {
          const cid = `c${nextId++}`;
          const chat = await mod.createChat();
          chat.setRejectUnverified(req.reject_unverified !== false);
          chat.setCacheKeys(true);
          let genPk = null;
          if (req.private_keys_b64) {
            chat.importKeys({
              keys: b64Decode(req.private_keys_b64),
              signingKeyVersion: String(req.key_version),
            });
          } else {
            const reg = chat.generateKeypairs().publicKey;
            genPk = {
              public_key: reg.publicKey,
              signing_public_key: reg.signingPublicKey,
              identity_public_key_signature: reg.identityPublicKeySignature,
            };
          }
          chat.setIdentity({
            userId: String(req.user_id),
            signingKeyVersion: String(req.key_version),
            ...(req.client_app_id ? { clientAppId: String(req.client_app_id) } : {}),
          });
          if (req.public_keys && Object.keys(req.public_keys).length > 0) {
            chat.addPublicKeys(req.public_keys);
          }
          chats.set(cid, chat);
          result = { chat_id: cid, generated_public_key: genPk };
        } else if (op === "close_chat") {
          const c = chats.get(req.chat_id);
          chats.delete(req.chat_id);
          if (c && typeof c.free === "function") c.free();
          result = {};
        } else if (op === "add_public_keys") {
          chats.get(req.chat_id).addPublicKeys(req.public_keys);
          result = {};
        } else if (op === "encrypted_file_size") {
          result = { encrypted_size: Number(mod.encryptedFileSize(req.plaintext_size)) };
        } else if (op === "prepare_conversation_key_change") {
          const p = chats.get(req.chat_id).prepareConversationKeyChange({
            conversationId: req.conversation_id,
            memberIds: req.member_ids,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = {
            request_body: p.requestBody,
            conversation_key_b64: b64Encode(p.conversationKey),
            conversation_key_version: p.conversationKeyVersion,
          };
        } else if (op === "encrypt_message") {
          const atts = req.attachments
            ? req.attachments.map((a) => ({
                attachmentType: a.attachment_type,
                mediaHashKey: a.media_hash_key,
                width: a.width,
                height: a.height,
                filesizeBytes: a.filesize_bytes,
                filename: a.filename,
                mediaType: a.media_type,
                plaintextSha256: a.plaintext_sha256,
              }))
            : undefined;
          const p = chats.get(req.chat_id).encryptMessage({
            conversationId: req.conversation_id,
            text: req.text,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
            ...(atts ? { attachments: atts } : {}),
            ...(req.conversation_key_b64 ? { conversationKey: b64Decode(req.conversation_key_b64) } : {}),
            ...(req.conversation_key_version ? { conversationKeyVersion: req.conversation_key_version } : {}),
          });
          result = { request_body: p.requestBody, event_b64: p.eventB64 };
        } else if (op === "encrypt_file") {
          const enc = chats.get(req.chat_id).encryptFile({
            file: b64Decode(req.plaintext_b64),
            eventB64: req.event_b64,
            mediaHashKey: req.media_hash_key,
          });
          result = { ciphertext_b64: b64Encode(enc) };
        } else if (op === "decrypt_file") {
          const ckm = {};
          for (const [k, v] of Object.entries(req.conversation_keys || {})) ckm[k] = b64Decode(v);
          const dec = chats.get(req.chat_id).decryptFile({
            encrypted: b64Decode(req.ciphertext_b64),
            eventB64: req.event_b64,
            conversationKeys: ckm,
            mediaHashKey: req.media_hash_key,
          });
          result = { plaintext_b64: b64Encode(dec) };
        } else if (op === "encrypt_reply") {
          const p = chats.get(req.chat_id).encryptReply({
            conversationId: req.conversation_id,
            text: req.text,
            replyToEvent: req.reply_to_event,
          });
          result = { request_body: p.requestBody };
        } else if (op === "encrypt_reaction") {
          const c = chats.get(req.chat_id);
          const rp = { targetEvent: req.target_event, emoji: req.emoji };
          const p = req.add ? c.encryptAddReaction(rp) : c.encryptRemoveReaction(rp);
          result = { request_body: p.requestBody };
        } else if (op === "encrypt_edit") {
          const p = chats.get(req.chat_id).encryptEdit({
            targetEvent: req.target_event,
            updatedText: req.text,
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_message_delete") {
          const p = chats.get(req.chat_id).prepareMessageDelete({
            conversationId: req.conversation_id,
            sequenceIds: req.sequence_ids,
            deleteForAll: Boolean(req.delete_for_all),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_conversation_archive") {
          const p = chats.get(req.chat_id).prepareConversationArchive({
            conversationId: req.conversation_id,
            archived: Boolean(req.archived),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_message_ttl_change") {
          const p = chats.get(req.chat_id).prepareMessageTtlChange({
            conversationId: req.conversation_id,
            ttlMsec: Number(req.ttl_msec),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_message_ttl_remove") {
          const p = chats.get(req.chat_id).prepareMessageTtlRemove({
            conversationId: req.conversation_id,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_screen_capture") {
          const p = chats.get(req.chat_id).prepareScreenCapture({
            conversationId: req.conversation_id,
            change: req.change,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_conversation_mute") {
          const p = chats.get(req.chat_id).prepareConversationMute({
            conversationId: req.conversation_id,
            muted: Boolean(req.muted),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_mark_conversation_read") {
          const p = chats.get(req.chat_id).prepareMarkConversationRead({
            conversationId: req.conversation_id,
            seenUntilSequenceId: req.seen_until_sequence_id,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_conversation_delete") {
          const p = chats.get(req.chat_id).prepareConversationDelete({
            conversationId: req.conversation_id,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_create") {
          const p = chats.get(req.chat_id).prepareGroupCreate({
            conversationId: req.conversation_id,
            memberIds: req.member_ids,
            adminIds: req.admin_ids,
            ...(req.title ? { title: req.title } : {}),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = {
            request_body: p.requestBody,
            conversation_key_b64: b64Encode(p.conversationKey),
            conversation_key_version: p.conversationKeyVersion,
          };
        } else if (op === "prepare_group_title_change") {
          const p = chats.get(req.chat_id).prepareGroupTitleChange({
            conversationId: req.conversation_id,
            newTitle: req.new_title,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
            ...(req.conversation_key_b64 ? { conversationKey: b64Decode(req.conversation_key_b64) } : {}),
            ...(req.conversation_key_version ? { conversationKeyVersion: req.conversation_key_version } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_description_change") {
          const p = chats.get(req.chat_id).prepareGroupDescriptionChange({
            conversationId: req.conversation_id,
            newDescription: req.new_description,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
            ...(req.conversation_key_b64 ? { conversationKey: b64Decode(req.conversation_key_b64) } : {}),
            ...(req.conversation_key_version ? { conversationKeyVersion: req.conversation_key_version } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_admins_add") {
          const p = chats.get(req.chat_id).prepareGroupAdminsAdd({
            conversationId: req.conversation_id,
            userIds: req.user_ids,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_admins_remove") {
          const p = chats.get(req.chat_id).prepareGroupAdminsRemove({
            conversationId: req.conversation_id,
            userIds: req.user_ids,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_invite_enable") {
          const p = chats.get(req.chat_id).prepareGroupInviteEnable({
            conversationId: req.conversation_id,
            inviteUrl: req.invite_url,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_invite_disable") {
          const p = chats.get(req.chat_id).prepareGroupInviteDisable({
            conversationId: req.conversation_id,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "prepare_group_members_remove") {
          const p = chats.get(req.chat_id).prepareGroupMembersRemove({
            conversationId: req.conversation_id,
            userIds: req.user_ids,
            remainingMemberIds: req.remaining_member_ids,
            ...(req.title ? { title: req.title } : {}),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = {
            request_body: p.requestBody,
            conversation_key_b64: b64Encode(p.conversationKey),
            conversation_key_version: p.conversationKeyVersion,
          };
        } else if (op === "prepare_group_members_change") {
          const p = chats.get(req.chat_id).prepareGroupMembersChange({
            conversationId: req.conversation_id,
            newMemberIds: req.new_member_ids,
            currentMemberIds: req.current_member_ids,
            currentAdminIds: req.current_admin_ids,
            currentPendingMemberIds: req.current_pending_member_ids,
            ...(req.current_title ? { currentTitle: req.current_title } : {}),
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = {
            request_body: p.requestBody,
            conversation_key_b64: b64Encode(p.conversationKey),
            conversation_key_version: p.conversationKeyVersion,
          };
        } else if (op === "prepare_group_leave") {
          const p = chats.get(req.chat_id).prepareGroupLeave({
            conversationId: req.conversation_id,
            ...(req.sender_id ? { senderId: req.sender_id } : {}),
          });
          result = { request_body: p.requestBody };
        } else if (op === "decrypt_events") {
          const res = chats.get(req.chat_id).decryptEvents({ events: req.events });
          const keysB64 = {};
          for (const [k, v] of Object.entries(res.conversationKeys?.keys || {})) {
            keysB64[k] = b64Encode(v);
          }
          result = {
            events: (res.events || []).map((e) => ({
              event: e.event,
              original_b64: e.originalB64 ?? e.original_b64 ?? null,
            })),
            conversation_keys: { keys: keysB64 },
            unverified_key_changes: res.unverifiedKeyChanges || {},
            undecryptable_key_changes: res.undecryptableKeyChanges || {},
            errors: res.errors || {},
          };
        } else if (op === "decrypt_event_strict") {
          const fresh = await mod.createChat();
          try {
            fresh.setRejectUnverified(true);
            const ckm = {};
            for (const [k, v] of Object.entries(req.conversation_keys || {})) ckm[k] = b64Decode(v);
            let rejected = false;
            let errMsg = null;
            try {
              fresh.decryptEvent({
                eventB64: req.event_b64,
                ...(Object.keys(ckm).length > 0 ? { conversationKeys: ckm } : {}),
              });
            } catch (e) {
              if (e?.kind === "verification" || String(e).toLowerCase().includes("verification")) {
                rejected = true;
                errMsg = String(e.message || e);
              } else {
                throw e;
              }
            }
            result = { rejected, error: errMsg };
          } finally {
            if (typeof fresh.free === "function") fresh.free();
          }
        } else {
          throw new Error(`Unknown op: ${op}`);
        }
        process.stdout.write(`${JSON.stringify({ ok: true, result })}\n`);
      } catch (e) {
        process.stdout.write(`${JSON.stringify({ ok: false, error: `${e?.name || "Error"}: ${e?.message || e}` })}\n`);
      }
    }
  } finally {
    for (const c of chats.values()) {
      if (c && typeof c.free === "function") c.free();
    }
  }
}

const [, , cmd, targetPath] = process.argv;
if (cmd === "live-worker") {
  await runLiveWorker(targetPath === "--browser");
} else if (cmd === "write" && targetPath) {
  await writeBundle(targetPath);
} else if (cmd === "verify" && targetPath) {
  await verifyBundle(targetPath);
} else {
  console.error("Usage: node_parity.mjs <write|verify> <path> | live-worker [--browser]");
  process.exit(2);
}
