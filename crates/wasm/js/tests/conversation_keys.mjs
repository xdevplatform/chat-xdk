// Conversation keys and send-problem recovery.
import assert from "node:assert/strict";

import { deliveredAction } from "./frame.mjs";
import { free } from "./key_cache.mjs";
import { KEY_VERSION, keyChange, party } from "./key_change_signers.mjs";

const ENFORCED_SEQUENCE = "2100000000000000000";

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
      conversation_id: conversationId,
      encoded_event: kc.eventB64,
    },
  };
}

export async function conversationKeyTests(newChat) {
  // 1. Happy path + cold-cache encryptMessageAsync + resolvePublicKeys + resolveConversationKeys (REST id)
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    bob.chat.setCacheKeys(true);
    const { kc, record } = makeKeyRecord(bob, [alice, bob], "100:200");
    const calls = [];
    try {
      alice.chat.setResolvePublicKeys(async (ids) => {
        const map = pkMap(bob);
        return Object.fromEntries(ids.filter((id) => map[id]).map((id) => [id, map[id]]));
      });
      alice.chat.setResolveConversationKeys(async (convId, versions) => {
        calls.push([convId, [...versions]]);
        return [record];
      });

      const sent1 = await alice.chat.encryptMessageAsync({
        conversationId: "100:200",
        text: "cold cache send",
      });
      assert.equal(sent1.conversationKeyVersion, kc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      // Signing and verification stay on the canonical colon form ("100:200").
      bob.chat.addPublicKeys(pkMap(alice));
      const bobDec = bob.chat.decryptEvents({ events: [sent1.eventB64] });
      assert.deepEqual(bobDec.errors, {});
      assert.equal(bobDec.events.length, 1);
      assert.equal(bobDec.events[0].event.conversationId, "100:200");
      assert.equal(bobDec.events[0].event.content.text, "cold cache send");

      // Second send hits the cache without re-invoking the hook.
      const sent2 = await alice.chat.encryptMessageAsync({
        conversationId: "200",
        text: "warm cache send",
      });
      assert.equal(sent2.conversationKeyVersion, kc.version);
      assert.equal(calls.length, 1);

      assert.throws(() => alice.chat.setResolveConversationKeys("not-a-fn"));
    } finally {
      free(alice, bob);
    }
  }

  // 2. Empty (200-with-errors) and partial key_versions filtering via decryptEventsAsync
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    try {
      assert.equal(alice.chat.addConversationKeys([]), undefined);

      const { kc: kc1, record: rec1 } = makeKeyRecord(bob, [alice, bob], "100:200");
      await new Promise((r) => setTimeout(r, 5));
      const { kc: kc2 } = makeKeyRecord(bob, [alice, bob], "100:200");
      assert.notEqual(kc1.version, kc2.version);
      const msg1 = bob.chat.encryptMessage({
        conversationId: "100-200",
        text: "under v1",
        conversationKey: kc1.key,
        conversationKeyVersion: kc1.version,
      });
      const msg2 = bob.chat.encryptMessage({
        conversationId: "100-200",
        text: "under v2",
        conversationKey: kc2.key,
        conversationKeyVersion: kc2.version,
      });

      const calls = [];
      alice.chat.addPublicKeys(pkMap(bob));
      alice.chat.setResolveConversationKeys(async (convId, versions) => {
        calls.push([convId, [...versions]]);
        // Partial response: only rec1 returned, kc2 missing.
        return [rec1];
      });

      const dec = await alice.chat.decryptEventsAsync({
        events: [msg1.eventB64, msg2.eventB64],
      });
      assert.equal(calls.length, 1);
      assert.equal(calls[0][0], "100-200");
      assert.deepEqual(calls[0][1], [kc1.version, kc2.version]);
      assert.equal(dec.events.length, 1);
      assert.equal(dec.events[0].event.content.text, "under v1");
      assert.ok("1" in dec.errors);
    } finally {
      free(alice, bob);
    }
  }

  // 3. Invalid / tampered / mismatched encoded_event rejection (atomic)
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    try {
      alice.chat.addPublicKeys(pkMap(bob));
      const { kc, record } = makeKeyRecord(bob, [alice, bob], "100:200");
      const bytes = Buffer.from(record.encoded_event, "base64");
      bytes[Math.floor(bytes.length / 2)] ^= 0xff;
      const tampered = { ...record, encoded_event: bytes.toString("base64") };
      const wrongVer = { ...record, key_version: "999999" };
      const wrongConv = { ...record, conversation_id: "100:999" };

      assert.throws(() => alice.chat.addConversationKeys([tampered]));
      assert.throws(() => alice.chat.addConversationKeys([record, wrongVer]));
      assert.throws(() => alice.chat.addConversationKeys([wrongConv]));
      // Nothing was cached from the rejected atomic batch.
      assert.throws(() =>
        alice.chat.encryptMessage({ conversationId: "100-200", text: "should fail" }),
      );
      // Valid record alone succeeds.
      alice.chat.addConversationKeys([record]);
      const ok = alice.chat.encryptMessage({ conversationId: "100-200", text: "now ok" });
      assert.equal(ok.conversationKeyVersion, kc.version);
    } finally {
      free(alice, bob);
    }
  }

  // 4. Send recovery for both conversationKeyOutOfDate and recipientKeyChanged
  {
    const alice = await withIdentity(newChat, "100");
    const bobV1 = await withIdentity(newChat, "200", undefined, "1");
    const bobV2 = await withIdentity(newChat, "200", undefined, "2");
    try {
      alice.chat.addPublicKeys(pkMap(alice, bobV1));
      const { kc: kc1, record: rec1 } = makeKeyRecord(bobV1, [alice, bobV1], "100:200");
      // Ensure kc2 has a strictly newer timestamp version than kc1.
      await new Promise((r) => setTimeout(r, 5));
      const { kc: kc2, record: rec2 } = makeKeyRecord(bobV1, [alice, bobV1], "100:200");
      assert.ok(BigInt(kc2.version) > BigInt(kc1.version));

      alice.chat.addConversationKeys([rec1]);

      // Stale replay during conversationKeyOutOfDate is rejected.
      await assert.rejects(() =>
        alice.chat.recoverSendAsync({
          conversationId: "100-200",
          problem: "conversationKeyOutOfDate",
          conversationKeys: [rec1],
        }),
      );

      // conversationKeyOutOfDate via hook -> reencrypt (hook receives REST "100-200")
      const recoveryCalls = [];
      alice.chat.setResolveConversationKeys(async (convId, versions) => {
        recoveryCalls.push([convId, [...versions]]);
        return [rec2];
      });
      const recov1 = await alice.chat.recoverSendAsync({
        conversationId: "100:200",
        problem: "conversationKeyOutOfDate",
      });
      assert.equal(recov1.action, "reencrypt");
      assert.equal(recov1.conversationKeyVersion, kc2.version);
      assert.equal(recov1.keyChange, undefined);
      assert.deepEqual(recoveryCalls, [["100-200", []]]);
      const retried = alice.chat.encryptMessage({ conversationId: "100-200", text: "retried" });
      assert.equal(retried.conversationKeyVersion, kc2.version);

      // recipientKeyChanged -> refresh public keys + rotateKey
      alice.chat.setResolvePublicKeys(async () => pkMap(alice, bobV2));
      const recov2 = await alice.chat.recoverSendAsync({
        conversationId: "100-200",
        problem: "recipientKeyChanged",
      });
      assert.equal(recov2.action, "rotateKey");
      assert.ok(recov2.keyChange);
      assert.equal(recov2.conversationKeyVersion, recov2.keyChange.conversationKeyVersion);
      assert.equal("conversationKey" in JSON.parse(JSON.stringify(recov2.keyChange)), false);
      assert.ok(
        recov2.keyChange.conversationParticipantKeys.some(
          (k) => k.userId === "200" && k.publicKeyVersion === "2",
        ),
      );

      const afterRotate = alice.chat.encryptMessage({
        conversationId: "100-200",
        text: "after rotate",
      });
      assert.equal(afterRotate.conversationKeyVersion, recov2.conversationKeyVersion);

      const kcEventB64 = deliveredAction(
        recov2.keyChange.actionSignatures[0],
        alice.userId,
        "100:200",
        ENFORCED_SEQUENCE,
      );
      bobV2.chat.addPublicKeys(pkMap(alice));
      const dec = bobV2.chat.decryptEvents({
        events: [kcEventB64, afterRotate.eventB64],
      });
      assert.deepEqual(dec.errors, {});
      assert.equal(dec.events.length, 2);
      assert.equal(dec.events[1].event.content.text, "after rotate");

      // connectedAppKeysChanged -> refresh same public_key_version with new connected app
      const appOwner = await withIdentity(newChat, "9200");
      try {
        const appRecord = {
          client_app_id: "app-recover",
          owner_id: appOwner.userId,
          public_key_version: appOwner.version,
          public_key: appOwner.signingKey.identityPublicKey,
          signing_public_key: appOwner.signingKey.publicKey,
          identity_public_key_signature: appOwner.signingKey.identityPublicKeySignature,
        };
        const bobV2WithApp = {
          ...pkMap(bobV2),
          [bobV2.userId]: [{ ...pkMap(bobV2)[bobV2.userId][0], connected_apps: [appRecord] }],
        };
        alice.chat.setResolvePublicKeys(async () => ({ ...pkMap(alice), ...bobV2WithApp }));
        const recov3 = await alice.chat.recoverSendAsync({
          conversationId: "100-200",
          problem: "connectedAppKeysChanged",
        });
        assert.equal(recov3.action, "rotateKey");
        assert.ok(recov3.keyChange);
        assert.equal(recov3.keyChange.connectedAppConversationKeys.length, 1);
        assert.equal(recov3.keyChange.connectedAppConversationKeys[0].userId, appOwner.userId);
        const unwrapped = appOwner.chat.decryptConversationKey(
          recov3.keyChange.connectedAppConversationKeys[0].encryptedConversationKey,
        );
        assert.deepEqual(unwrapped, recov3.keyChange.conversationKey);
      } finally {
        free(appOwner);
      }
    } finally {
      free(alice, bobV1, bobV2);
    }
  }

  // 5. Cold-cache async send/file/group wrappers pass REST 1:1 and group ids
  {
    const alice = await withIdentity(newChat, "100");
    const bob = await withIdentity(newChat, "200");
    try {
      const { kc: dmKc, record: dmRec } = makeKeyRecord(bob, [alice, bob], "100:200");
      const { kc: groupKc, record: groupRec } = makeKeyRecord(bob, [alice, bob], "g900");
      alice.chat.addPublicKeys(pkMap(bob));

      const calls = [];
      alice.chat.setResolveConversationKeys(async (convId, versions) => {
        calls.push([convId, [...versions]]);
        if (convId === "100-200") return [dmRec];
        if (convId === "g900") return [groupRec];
        return [];
      });

      const resetCold = () => {
        calls.length = 0;
        alice.chat.setCacheKeys(false);
        alice.chat.setCacheKeys(true);
      };

      // Seed an outgoing message with a media attachment for file/reaction/edit async tests.
      const mediaMsg = await alice.chat.encryptMessageAsync({
        conversationId: "100:200",
        text: "photo",
        attachments: [
          {
            attachment_type: "media",
            media_hash_key: "photo",
            width: 4,
            height: 3,
            filesize_bytes: 16,
            filename: "photo.jpg",
            media_type: 1,
          },
        ],
      });
      assert.equal(mediaMsg.conversationKeyVersion, dmKc.version);

      resetCold();
      const fwd = await alice.chat.encryptForwardAsync({
        conversationId: "100:200",
        forwardedText: "forwarded body",
      });
      assert.equal(fwd.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const reply = await alice.chat.encryptReplyAsync({
        conversationId: "100:200",
        text: "reply body",
        replyToSequenceId: "seq-1",
      });
      assert.equal(reply.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const addReact = await alice.chat.encryptAddReactionAsync({
        targetEvent: mediaMsg.eventB64,
        targetMessageSequenceId: "seq-1",
        emoji: "\u{1F44D}",
      });
      assert.equal(addReact.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const rmReact = await alice.chat.encryptRemoveReactionAsync({
        conversationId: "100:200",
        targetMessageSequenceId: "seq-1",
        emoji: "\u{1F44D}",
      });
      assert.equal(rmReact.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const edit = await alice.chat.encryptEditAsync({
        targetEvent: mediaMsg.eventB64,
        targetMessageSequenceId: "seq-1",
        updatedText: "edited",
      });
      assert.equal(edit.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const fileCt = await alice.chat.encryptFileAsync({
        file: new Uint8Array([1, 2, 3, 4]),
        eventB64: mediaMsg.eventB64,
        mediaHashKey: "photo",
      });
      assert.ok(fileCt.length > 0);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const enc = await alice.chat.fileEncryptorAsync({
        eventB64: mediaMsg.eventB64,
        mediaHashKey: "photo",
      });
      const chunk = enc.push(new Uint8Array([1, 2, 3, 4]));
      const done = enc.finish();
      assert.ok(chunk.length + done.length > 0);
      assert.deepEqual(calls, [["100-200", []]]);

      resetCold();
      const title = await alice.chat.prepareGroupTitleChangeAsync({
        conversationId: "g900",
        newTitle: "New Title",
      });
      assert.ok(title.encryptedValue.length > 0);
      assert.deepEqual(calls, [["g900", []]]);

      resetCold();
      const desc = await alice.chat.prepareGroupDescriptionChangeAsync({
        conversationId: "g900",
        newDescription: "New Desc",
      });
      assert.ok(desc.encryptedValue.length > 0);
      assert.deepEqual(calls, [["g900", []]]);

      resetCold();
      const avatar = await alice.chat.prepareGroupAvatarChangeAsync({
        conversationId: "g900",
        newAvatarUrl: "https://ton.x.com/xchat_media/g900/avatar",
      });
      assert.equal(avatar.actionSignatures.length, 1);
      assert.equal(groupKc.version.length > 0, true);
      assert.deepEqual(calls, [["g900", []]]);

      // Warm cache does not re-invoke the hook.
      const groupMsg = await alice.chat.encryptMessageAsync({
        conversationId: "g900",
        text: "group warm send",
      });
      assert.equal(groupMsg.conversationKeyVersion, groupKc.version);
      assert.equal(calls.length, 1);

      // Explicit conversationKey + conversationKeyVersion bypasses the hook even on a cold cache.
      resetCold();
      const explicitReply = await alice.chat.encryptReplyAsync({
        conversationId: "100:200",
        text: "explicit key",
        replyToSequenceId: "seq-1",
        conversationKey: dmKc.key,
        conversationKeyVersion: dmKc.version,
      });
      assert.equal(explicitReply.conversationKeyVersion, dmKc.version);
      assert.deepEqual(calls, []);

      // Bob's cold decrypt of the group message passes "g900" unchanged to the hook,
      // and Bob decrypting the 1:1 reply verifies canonical "100:200".
      const bobCalls = [];
      bob.chat.addPublicKeys(pkMap(alice, bob));
      bob.chat.setResolveConversationKeys(async (convId, versions) => {
        bobCalls.push([convId, [...versions]]);
        if (convId === "g900") return [groupRec];
        if (convId === "100-200") return [dmRec];
        return [];
      });
      const bobDec = await bob.chat.decryptEventsAsync({
        events: [reply.eventB64, groupMsg.eventB64],
      });
      assert.deepEqual(bobDec.errors, {});
      assert.equal(bobDec.events.length, 2);
      assert.equal(bobDec.events[0].event.conversationId, "100:200");
      assert.equal(bobDec.events[1].event.conversationId, "g900");
      assert.deepEqual(bobCalls, [
        ["100-200", [dmKc.version]],
        ["g900", [groupKc.version]],
      ]);

      // One bad fetched key record for g900 must not poison 100-200 in the same batch.
      bob.chat.setCacheKeys(false);
      bob.chat.setCacheKeys(true);
      bob.chat.setResolveConversationKeys(async (convId) => {
        if (convId === "100-200") return [dmRec];
        if (convId === "g900") return [{ ...groupRec, encoded_event: "AAAA" }];
        return [];
      });
      const isolated = await bob.chat.decryptEventsAsync({
        events: [reply.eventB64, groupMsg.eventB64],
      });
      assert.equal(isolated.events.length, 1);
      assert.equal(isolated.events[0].event.conversationId, "100:200");
      assert.ok(isolated.errors["1"]);
    } finally {
      free(alice, bob);
    }
  }
}
