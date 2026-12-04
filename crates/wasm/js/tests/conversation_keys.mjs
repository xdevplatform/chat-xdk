// Conversation keys (GET /2/chat/conversations/:id/keys) and send-problem
// recovery (conversation-key-out-of-date, recipient-key-changed).
import assert from "node:assert/strict";

import { deliveredAction } from "./frame.mjs";
import { free } from "./key_cache.mjs";
import { KEY_VERSION, keyChange, party } from "./key_change_signers.mjs";

function pkRecord(user, version = KEY_VERSION) {
  return {
    public_key_version: version,
    public_key: user.signingKey.identityPublicKey,
    signing_public_key: user.signingKey.publicKey,
    identity_public_key_signature: user.signingKey.identityPublicKeySignature,
  };
}

function pkMap(...users) {
  return Object.fromEntries(users.map((u) => [u.userId, [pkRecord(u, u.version ?? KEY_VERSION)]]));
}

async function withIdentity(newChat, userId, options, version = KEY_VERSION) {
  const p = await party(() => newChat(options), userId);
  p.version = version;
  p.signingKey.publicKeyVersion = version;
  p.publicKey.publicKeyVersion = version;
  p.chat.setIdentity({ userId, signingKeyVersion: version });
  return p;
}

function makeKeyRecord(signer, members, conversationId) {
  const kc = keyChange(signer, members, conversationId);
  return {
    kc,
    record: {
      key_version: kc.version,
      conversation_id: conversationId.replace(":", "-"),
      encoded_event: kc.eventB64,
    },
  };
}

export async function conversationKeyTests(newChat) {
  // 1. Happy path + cold-cache encryptMessageAsync + resolvePublicKeys + resolveConversationKeys
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    bob.chat.setCacheKeys(true);
    const { kc, record } = makeKeyRecord(bob, [alice, bob], "100:200");
    const calls = [];
    alice.chat.setResolvePublicKeys(async (ids) => {
      const dir = pkMap(bob);
      return Object.fromEntries(ids.filter((id) => id in dir).map((id) => [id, dir[id]]));
    });
    alice.chat.setResolveConversationKeys(async (convId, versions) => {
      calls.push([convId, [...versions]]);
      return { data: [record], meta: { result_count: 1 } };
    });

    const sent1 = await alice.chat.encryptMessageAsync({
      conversationId: "100:200",
      text: "hello from cold cache",
    });
    assert.equal(sent1.conversationKeyVersion, kc.version);
    assert.deepEqual(calls, [["100-200", []]]);

    // Second send hits cache — no second hook call.
    const sent2 = await alice.chat.encryptMessageAsync({
      conversationId: "100-200",
      text: "second message",
    });
    assert.equal(sent2.conversationKeyVersion, kc.version);
    assert.equal(calls.length, 1);

    // Bob decrypts Alice's message.
    bob.chat.addPublicKeys(pkMap(alice));
    const dec = bob.chat.decryptEvents({ events: [sent1.eventB64] });
    assert.deepEqual(dec.errors, {});
    assert.equal(dec.events.length, 1);
    assert.equal(dec.events[0].event.content.text, "hello from cold cache");
    free(alice.chat, bob.chat);
  }

  // 2. key_versions filtering, chunking > 20, and 200-with-errors
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    alice.chat.addPublicKeys(pkMap(bob));

    const chunkCalls = [];
    alice.chat.setResolveConversationKeys(async (convId, versions) => {
      chunkCalls.push([convId, [...versions]]);
      return { errors: [{ type: "https://api.x.com/2/problems/resource-not-found" }] };
    });
    const twentyTwo = Array.from({ length: 22 }, (_, i) => String(1001 + i));
    const res = await alice.chat.refreshConversationKeysAsync("100:200", twentyTwo);
    assert.deepEqual(res.errors, {});
    assert.equal(res.conversationKeys.latestVersion, null);
    assert.equal(chunkCalls.length, 2);
    assert.equal(chunkCalls[0][0], "100-200");
    assert.equal(chunkCalls[0][1].length, 20);
    assert.equal(chunkCalls[1][1].length, 2);

    // Invalid key_versions rejected.
    await assert.rejects(
      () => alice.chat.refreshConversationKeysAsync("100-200", ["0"]),
      { kind: "invalidInput" },
    );

    // 200-with-errors envelope directly accepted by addConversationKeys.
    const emptyAdd = alice.chat.addConversationKeys({
      errors: [{ type: "https://api.x.com/2/problems/resource-not-found" }],
    });
    assert.deepEqual(emptyAdd.errors, {});
    assert.equal(emptyAdd.conversationKeys.latestVersion, null);
    free(alice.chat, bob.chat);
  }

  // 3. Tampered / invalid / mismatched encoded_event rejected and never cached
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    alice.chat.addPublicKeys(pkMap(bob));
    const { kc, record } = makeKeyRecord(bob, [alice, bob], "100:200");

    // Flip a byte in the encoded_event base64 payload (corrupt/tampered).
    const buf = Buffer.from(record.encoded_event, "base64");
    buf[buf.length - 5] ^= 0xff;
    const tampered = { ...record, encoded_event: buf.toString("base64") };
    const wrongVer = { ...record, key_version: "999999999" };
    const wrongConv = { ...record, conversation_id: "100-300" };

    const added = alice.chat.addConversationKeys([tampered, wrongVer, wrongConv]);
    assert.equal(Object.keys(added.errors).length, 3);
    assert.equal(added.conversationKeys.latestVersion, null);
    assert.throws(
      () => alice.chat.encryptMessage({ conversationId: "100-200", text: "nope" }),
      { kind: "invalidState" },
    );
    assert.ok(kc.version);
    free(alice.chat, bob.chat);
  }

  // 4. Recovery from conversation-key-out-of-date and recipient-key-changed
  {
    const alice = await withIdentity(newChat, "100");
    const bobV1 = await withIdentity(newChat, "200", undefined, "1");
    const bobV2 = await withIdentity(newChat, "200", undefined, "2");
    alice.chat.addPublicKeys(pkMap(bobV1));
    bobV1.chat.addPublicKeys(pkMap(alice));

    const { record: rec1 } = makeKeyRecord(bobV1, [alice, bobV1], "100:200");
    // Wait 2ms so the second keyChange gets a strictly newer timestamp version.
    await new Promise((r) => setTimeout(r, 5));
    const { kc: kc2, record: rec2 } = makeKeyRecord(bobV1, [alice, bobV1], "100:200");

    alice.chat.addConversationKeys([rec1]);
    alice.chat.setResolveConversationKeys(async () => ({ data: [rec2] }));

    const recov1 = await alice.chat.recoverSendAsync({
      conversationId: "100-200",
      problem: "https://api.x.com/2/problems/conversation-key-out-of-date",
    });
    assert.equal(recov1.action, "reencrypt");
    assert.equal(recov1.conversationKeyVersion, kc2.version);

    const retried = alice.chat.encryptMessage({ conversationId: "100-200", text: "retried" });
    assert.equal(retried.conversationKeyVersion, kc2.version);

    // Now Bob rotates to v2 -> recover from recipient-key-changed.
    alice.chat.setResolvePublicKeys(async () => pkMap(alice, bobV2));
    const recov2 = await alice.chat.recoverSendAsync({
      conversationId: "100-200",
      problem: "https://api.x.com/2/problems/recipient-key-changed",
      conversationKeyVersion: "9000000000001",
    });
    assert.equal(recov2.action, "rotateKey");
    assert.equal(recov2.conversationKeyVersion, "9000000000001");
    assert.ok(recov2.keyChange);
    // keepKeyOutOfJson ensures raw conversationKey is non-enumerable in JSON.
    assert.equal("conversationKey" in JSON.parse(JSON.stringify(recov2.keyChange)), false);
    const bobEntry = recov2.keyChange.conversationParticipantKeys.find((k) => k.userId === "200");
    assert.equal(bobEntry.publicKeyVersion, "2");

    const afterRotate = alice.chat.encryptMessage({
      conversationId: "100-200",
      text: "after bob key change",
    });
    assert.equal(afterRotate.conversationKeyVersion, "9000000000001");

    // Bob v2 decrypts both the rotated key change and the new message.
    bobV2.chat.addPublicKeys(pkMap(alice));
    const kcEvent = deliveredAction(
      recov2.keyChange.actionSignatures[0],
      "100",
      "100:200",
      "2100000000000000001",
    );
    const dec2 = bobV2.chat.decryptEvents({ events: [kcEvent, afterRotate.eventB64] });
    assert.deepEqual(dec2.errors, {});
    assert.equal(dec2.events.length, 2);
    assert.equal(dec2.events[1].event.content.text, "after bob key change");

    // decryptEventsAsync fetches missing conversation keys via resolveConversationKeys.
    const charlie = await withIdentity(newChat, "200", undefined, "2");
    charlie.chat.addPublicKeys(pkMap(alice));
    // Re-use bobV2 with cleared cache by testing decryptEventsAsync on a fresh batch without kcEvent.
    bobV2.chat.setCacheKeys(false);
    bobV2.chat.setResolveConversationKeys(async (convId, versions) => {
      assert.equal(convId, "100-200");
      assert.deepEqual(versions, ["9000000000001"]);
      return [{ key_version: "9000000000001", conversation_id: "100-200", encoded_event: kcEvent }];
    });
    const dec3 = await bobV2.chat.decryptEventsAsync({ events: [afterRotate.eventB64] });
    assert.deepEqual(dec3.errors, {});
    assert.equal(dec3.events.length, 1);
    assert.equal(dec3.events[0].event.content.text, "after bob key change");

    free(alice.chat, bobV1.chat, bobV2.chat, charlie.chat);
  }
}
