// Other users' public keys: the signing keys a batch reports missing, the
// records addPublicKeys stores, the keys the prepare calls read from the
// store, and the hook that fetches what is missing. Each package's suite
// runs this against the chats its createChat makes.
import assert from "node:assert/strict";

import { free, sendVersion } from "./key_cache.mjs";
import { GROUP, KEY_VERSION, keyChange, message, party, texts } from "./key_change_signers.mjs";

/** The record `GET /2/users/{id}/public_keys` returns for the keys of `user`, a party. */
function record(user) {
  return {
    public_key_version: KEY_VERSION,
    public_key: user.signingKey.identityPublicKey,
    signing_public_key: user.signingKey.publicKey,
    identity_public_key_signature: user.signingKey.identityPublicKeySignature,
  };
}

/** The records of `users`, by user id: what a public-key hook returns. */
function records(...users) {
  return Object.fromEntries(users.map((user) => [user.userId, [record(user)]]));
}

/** What a result's `missingSigningKeys` holds for an event `user` signed. */
function signingKeyOf(user) {
  return { userId: user.userId, publicKeyVersion: KEY_VERSION };
}

/**
 * A hook that answers from `directory`, records by user id, and the user ids
 * of each call it gets. It returns the records themselves when `sync` is
 * set, and a promise of them otherwise.
 */
function hookOver(directory, { sync = false } = {}) {
  const calls = [];
  const answer = (userIds) => {
    calls.push([...userIds]);
    return Object.fromEntries(userIds.filter((id) => id in directory).map((id) => [id, directory[id]]));
  };
  return { calls, resolvePublicKeys: sync ? answer : async (userIds) => answer(userIds) };
}

/** A party whose chat, created with `options`, has the party as its session identity. */
async function withIdentity(newChat, userId, options) {
  const identified = await party(() => newChat(options), userId);
  identified.chat.setIdentity({ userId, signingKeyVersion: KEY_VERSION });
  return identified;
}

/** The users a prepared change encrypted its key to, sorted. */
function recipients(prepared) {
  return prepared.conversationParticipantKeys.map((key) => key.userId).sort();
}

/**
 * The page a bot receives: the key change `admin` makes for the group of the
 * three, and the message `member` sends under it.
 */
function pageFor(admin, member, bot) {
  const change = keyChange(admin, [admin, member, bot], GROUP);
  return { change, events: [change.eventB64, message(member, GROUP, change, "hello group")] };
}

/** What a call throws for a hook that is neither a function nor null. */
const NOT_A_HOOK = {
  name: "ChatXdkError",
  kind: "invalidInput",
  message: /resolvePublicKeys must be a function, or null to remove it/,
};

/** What a prepare call that passes no public keys throws when the store has none for `userIds`. */
function noStoredKeysFor(...userIds) {
  return {
    kind: "invalidInput",
    message: new RegExp(`no public keys are stored for user\\(s\\) ${userIds.join(", ")}:`),
  };
}

/** A batch names each signing key it was not given, and missingPublicKeys the users to fetch. */
async function missingSigningKeysNameTheSenders(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const bot = await party(newChat, "5003");
  const { events } = pageFor(admin, member, bot);

  const result = bot.chat.decryptEvents({ events });
  assert.deepEqual(result.events, []);
  assert.deepEqual(result.missingSigningKeys, { 0: signingKeyOf(admin), 1: signingKeyOf(member) });
  assert.deepEqual(bot.chat.missingPublicKeys(result), [admin.userId, member.userId]);
  // Neither lookup brought a key: neither is asked for again at once.
  assert.deepEqual(bot.chat.missingPublicKeys(result), []);

  // With the member's keys given, only the admin's is missing.
  const withMember = bot.chat.decryptEvents({ events, signingKeys: [member.signingKey] });
  assert.deepEqual(withMember.missingSigningKeys, { 0: signingKeyOf(admin) });

  // A batch that was given every key names no one.
  const complete = bot.chat.decryptEvents({ events, signingKeys: [admin.signingKey, member.signingKey] });
  assert.deepEqual(complete.missingSigningKeys, {});
  assert.deepEqual(bot.chat.missingPublicKeys(complete), []);

  free(admin, member, bot);
}

/** addPublicKeys stores the records the X API returns, under either naming of their fields. */
async function addPublicKeysStoresApiRecords(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const bot = await party(newChat, "5003");
  const { events } = pageFor(admin, member, bot);

  // No records, and a record without its signing key, store nothing.
  for (const none of [undefined, null, {}]) bot.chat.addPublicKeys(none);
  const { signing_public_key: _signingKey, ...partial } = record(admin);
  bot.chat.addPublicKeys({ [admin.userId]: [partial] });
  assert.deepEqual(bot.chat.decryptEvents({ events }).events, []);
  assert.throws(() => bot.chat.addPublicKeys("records"), {
    kind: "invalidInput",
    message: /Invalid public key records/,
  });

  bot.chat.addPublicKeys({
    // The X API's field names, with a field the SDK does not read.
    [admin.userId]: [{ ...record(admin), juicebox_config: { key_store_token_map_json: "{}", max_guess_count: 20 } }],
    // The names the X API client libraries give the fields, with the key
    // version as a number.
    [member.userId]: [
      {
        publicKeyVersion: Number(KEY_VERSION),
        publicKey: member.signingKey.identityPublicKey,
        signingPublicKey: member.signingKey.publicKey,
        identityPublicKeySignature: member.signingKey.identityPublicKeySignature,
        juiceboxConfig: { maxGuessCount: 20 },
      },
    ],
  });
  const result = bot.chat.decryptEvents({ events });
  assert.deepEqual(result.errors, {});
  assert.deepEqual(result.missingSigningKeys, {});
  assert.deepEqual(texts(result), ["hello group"]);

  free(admin, member, bot);
}

/** decryptEventsAsync fetches the keys a batch is missing through the hook and decrypts once more. */
async function decryptEventsAsyncFetchesThroughTheHook(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const hook = hookOver(records(admin, member));
  // The create option sets the hook.
  const bot = await withIdentity(newChat, "5003", { resolvePublicKeys: hook.resolvePublicKeys });
  const { change, events } = pageFor(admin, member, bot);

  // decryptEvents never calls the hook.
  assert.deepEqual(bot.chat.decryptEvents({ events }).events, []);
  assert.deepEqual(hook.calls, []);

  const result = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(result.errors, {});
  assert.deepEqual(result.missingSigningKeys, {});
  assert.deepEqual(texts(result), ["hello group"]);
  assert.deepEqual(hook.calls, [[admin.userId, member.userId]]);

  // Setting the hook turned the key cache on: a send finds the verified key.
  assert.equal(sendVersion(bot, GROUP), change.version);

  // The keys are stored: the next batch needs no lookup.
  const again = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(texts(again), ["hello group"]);
  assert.equal(hook.calls.length, 1);

  free(admin, member, bot);
}

/** The hook is not called for keys that were passed, or again for keys it could not find. */
async function hookIsNotCalledForKeysPassedOrNotFound(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const bot = await withIdentity(newChat, "5003");
  const { events } = pageFor(admin, member, bot);
  // The hook knows the admin alone, and answers without a promise.
  const hook = hookOver(records(admin), { sync: true });
  bot.chat.setResolvePublicKeys(hook.resolvePublicKeys);

  // Signing keys that are passed are what the call verifies with.
  const passed = await bot.chat.decryptEventsAsync({ events, signingKeys: [member.signingKey] });
  assert.deepEqual(passed.missingSigningKeys, { 0: signingKeyOf(admin) });
  assert.deepEqual(hook.calls, []);

  // The member's keys are not found: the result says so, and the next call
  // does not ask again.
  const result = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(result.missingSigningKeys, { 1: signingKeyOf(member) });
  assert.deepEqual(hook.calls, [[admin.userId, member.userId]]);
  const again = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(again.missingSigningKeys, { 1: signingKeyOf(member) });
  assert.equal(hook.calls.length, 1);

  free(admin, member, bot);
}

/** What the hook throws reaches the caller of the Async method. */
async function hookFailuresReachTheCaller(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const bot = await withIdentity(newChat, "5003");
  const { events } = pageFor(admin, member, bot);
  const failure = new Error("public keys lookup failed");
  let lookups = 0;
  bot.chat.setResolvePublicKeys(() => {
    lookups += 1;
    throw failure;
  });

  await assert.rejects(bot.chat.decryptEventsAsync({ events }), (err) => err === failure);
  // The lookup is remembered: the next call does not repeat it.
  const after = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(after.missingSigningKeys, { 0: signingKeyOf(admin), 1: signingKeyOf(member) });
  assert.equal(lookups, 1);

  // A hook that returns nothing adds nothing.
  const reader = await withIdentity(newChat, "5006");
  let unanswered = 0;
  reader.chat.setResolvePublicKeys(() => {
    unanswered += 1;
  });
  const still = await reader.chat.decryptEventsAsync({ events });
  assert.deepEqual(still.missingSigningKeys, { 0: signingKeyOf(admin), 1: signingKeyOf(member) });
  assert.equal(unanswered, 1);

  free(admin, member, bot, reader);
}

/** The hook is a function or null; removing it leaves the key cache on. */
async function hookIsSetAndRemoved(newChat) {
  const admin = await party(newChat, "5001");
  const member = await party(newChat, "5002");
  const bot = await withIdentity(newChat, "5003");
  const { events } = pageFor(admin, member, bot);

  for (const notAHook of ["hook", 7, {}]) {
    assert.throws(() => bot.chat.setResolvePublicKeys(notAHook), NOT_A_HOOK);
    await assert.rejects(async () => newChat({ resolvePublicKeys: notAHook }), NOT_A_HOOK);
  }
  // A null option sets no hook, and leaves the key cache off.
  const plain = await withIdentity(newChat, "5005", { resolvePublicKeys: null });
  plain.chat.prepareConversationKeyChange({ publicKeys: [plain.publicKey], conversationId: GROUP });
  assert.throws(() => sendVersion(plain, GROUP), { kind: "invalidState" });

  // Without a hook the Async methods do what the methods they are named
  // after do.
  const unresolved = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(unresolved.missingSigningKeys, { 0: signingKeyOf(admin), 1: signingKeyOf(member) });
  const own = await bot.chat.prepareConversationKeyChangeAsync({ publicKeys: [bot.publicKey], conversationId: GROUP });
  assert.deepEqual(recipients(own), [bot.userId]);
  assert.throws(() => sendVersion(bot, GROUP), { kind: "invalidState" });

  // A hook that is removed is not called, and the key cache it turned on
  // stays on.
  const hook = hookOver(records(admin, member));
  bot.chat.setResolvePublicKeys(hook.resolvePublicKeys);
  bot.chat.setResolvePublicKeys(null);
  const removed = await bot.chat.decryptEventsAsync({ events });
  assert.deepEqual(removed.events, []);
  assert.deepEqual(hook.calls, []);
  const cached = bot.chat.prepareConversationKeyChange({ publicKeys: [bot.publicKey], conversationId: GROUP });
  assert.equal(sendVersion(bot, GROUP), cached.conversationKeyVersion);

  free(admin, member, bot, plain);
}

/**
 * The prepare calls that make a conversation key, each with params that
 * pass no public keys and the users it encrypts the key to, in the order
 * the params name them. The sender is user 5001.
 */
const PREPARE_CALLS = [
  {
    method: "prepareGroupCreate",
    params: { conversationId: GROUP, memberIds: ["5001", "5002"], adminIds: ["5001"] },
    users: ["5001", "5002"],
  },
  {
    method: "prepareGroupMembersChange",
    params: {
      conversationId: GROUP,
      newMemberIds: ["5004"],
      currentMemberIds: ["5001", "5002"],
      currentAdminIds: ["5001"],
      currentPendingMemberIds: [],
    },
    users: ["5001", "5002", "5004"],
  },
  {
    method: "prepareGroupMembersRemove",
    params: { conversationId: GROUP, userIds: ["5004"], remainingMemberIds: ["5001", "5002"] },
    users: ["5001", "5002"],
  },
  {
    method: "prepareConversationKeyChange",
    params: { conversationId: GROUP, memberIds: ["5001", "5002"] },
    users: ["5001", "5002"],
  },
  {
    // A one-to-one names its two users by its id: here the other user's id.
    method: "prepareConversationKeyChange",
    params: { conversationId: "5002" },
    users: ["5001", "5002"],
    conversationId: "5001:5002",
  },
];

/** Each prepare call that is passed no public keys encrypts to the stored keys of its members. */
async function prepareCallsReadStoredPublicKeys(newChat) {
  const admin = await withIdentity(newChat, "5001");
  const member = await party(newChat, "5002");
  const joiner = await party(newChat, "5004");
  const everyone = { 5001: admin, 5002: member, 5004: joiner };

  // With nothing stored, each call says whose keys it lacks.
  for (const { method, params, users } of PREPARE_CALLS) {
    assert.throws(() => admin.chat[method](params), noStoredKeysFor(...users));
  }

  admin.chat.addPublicKeys(records(admin, joiner));
  assert.throws(
    () => admin.chat.prepareGroupCreate(PREPARE_CALLS[0].params),
    noStoredKeysFor(member.userId),
  );
  admin.chat.addPublicKeys(records(member));

  for (const { method, params, users, conversationId = GROUP } of PREPARE_CALLS) {
    // Public keys that are absent, null or empty all read the store.
    for (const publicKeys of [undefined, null, []]) {
      const prepared = admin.chat[method](publicKeys === undefined ? params : { ...params, publicKeys });
      assert.equal(prepared.conversationId, conversationId);
      assert.deepEqual(recipients(prepared), users);
      // Each user decrypts the key the change holds for that user.
      for (const { userId, encryptedConversationKey } of prepared.conversationParticipantKeys) {
        assert.deepEqual(
          everyone[userId].chat.decryptConversationKey(encryptedConversationKey),
          prepared.conversationKey,
        );
      }
    }
  }

  // Public keys that are passed are used as they are: the store has none
  // for this user.
  const stranger = await party(newChat, "5006");
  const passed = admin.chat.prepareGroupCreate({
    publicKeys: [admin.publicKey, stranger.publicKey],
    conversationId: GROUP,
    memberIds: [admin.userId, stranger.userId],
    adminIds: [admin.userId],
  });
  assert.deepEqual(recipients(passed), [admin.userId, stranger.userId]);

  // Without members to read keys for, a call reports its empty public keys.
  assert.throws(() => admin.chat.prepareConversationKeyChange({ conversationId: GROUP }), {
    kind: "invalidInput",
    message: /public_keys must not be empty/,
  });
  assert.throws(() => admin.chat.prepareGroupMembersRemove({ conversationId: GROUP, userIds: ["5004"] }), {
    kind: "invalidInput",
    message: /public_keys is empty: pass the public keys of the remaining members/,
  });

  free(admin, member, joiner, stranger);
}

/** The Async prepare calls fetch the keys they are missing through the hook; the others never do. */
async function asyncPrepareCallsFetchThroughTheHook(newChat) {
  const member = await party(newChat, "5002");
  const joiner = await party(newChat, "5004");

  for (const { method, params, users, conversationId = GROUP } of PREPARE_CALLS) {
    const admin = await withIdentity(newChat, "5001");
    const everyone = { 5001: admin, 5002: member, 5004: joiner };
    const hook = hookOver(records(admin, member, joiner), { sync: true });
    admin.chat.setResolvePublicKeys(hook.resolvePublicKeys);
    const prepareAsync = (callParams) => admin.chat[`${method}Async`](callParams);

    // Public keys that are passed are used as they are.
    const publicKeys = users.map((userId) => everyone[userId].publicKey);
    assert.deepEqual(recipients(await prepareAsync({ ...params, publicKeys })), users);
    assert.deepEqual(hook.calls, []);

    // The call the Async one is named after never calls the hook.
    assert.throws(() => admin.chat[method](params), noStoredKeysFor(...users));
    assert.deepEqual(hook.calls, []);

    const prepared = await prepareAsync(params);
    assert.equal(prepared.conversationId, conversationId);
    assert.deepEqual(recipients(prepared), users);
    assert.deepEqual(hook.calls, [users]);

    // The keys are stored: neither call needs a lookup.
    assert.deepEqual(recipients(await prepareAsync(params)), users);
    assert.deepEqual(recipients(admin.chat[method](params)), users);
    assert.equal(hook.calls.length, 1);

    free(admin);
  }

  // A member the hook has no keys for: the call says so, and the next call
  // does not ask again.
  const create = PREPARE_CALLS[0].params;
  const creator = await withIdentity(newChat, "5001");
  const ownKeysOnly = hookOver(records(creator));
  creator.chat.setResolvePublicKeys(ownKeysOnly.resolvePublicKeys);
  await assert.rejects(creator.chat.prepareGroupCreateAsync(create), noStoredKeysFor(member.userId));
  assert.deepEqual(ownKeysOnly.calls, [[creator.userId, member.userId]]);
  await assert.rejects(creator.chat.prepareGroupCreateAsync(create), noStoredKeysFor(member.userId));
  assert.equal(ownKeysOnly.calls.length, 1);

  // What the hook throws reaches the caller.
  const failing = await withIdentity(newChat, "5001");
  const failure = new Error("public keys lookup failed");
  failing.chat.setResolvePublicKeys(async () => {
    throw failure;
  });
  await assert.rejects(failing.chat.prepareGroupCreateAsync(create), (err) => err === failure);

  free(member, joiner, creator, failing);
}

/** Connected apps are kept across addPublicKeys, resolvePublicKeys, and PublicKeyInput. */
async function connectedAppsAreEncryptedOnConversationKeyChange(newChat) {
  const admin = await withIdentity(newChat, "5001");
  const member = await party(newChat, "5002");
  const appOwner = await party(newChat, "9001");

  const app = {
    client_app_id: "app-1",
    owner_id: appOwner.userId,
    public_key: appOwner.signingKey.identityPublicKey,
    public_key_version: KEY_VERSION,
    signing_public_key: appOwner.signingKey.publicKey,
    identity_public_key_signature: appOwner.signingKey.identityPublicKeySignature,
  };
  const memberRecord = {
    ...record(member),
    connected_apps: [app],
    connected_apps_version: "3",
    connected_apps_binding_signature: "apps-sig",
  };

  admin.chat.addPublicKeys({
    [admin.userId]: [record(admin)],
    [member.userId]: [memberRecord],
  });

  // Group create omits connectedAppConversationKeys (1:1 only).
  const created = admin.chat.prepareGroupCreate({
    conversationId: GROUP,
    memberIds: ["5001", "5002"],
    adminIds: ["5001"],
  });
  assert.equal(created.connectedAppConversationKeys, undefined);

  // Slim PublicKeyInput (without connected_apps) in a 1:1 enriches from stored connected_apps.
  const rotated = admin.chat.prepareConversationKeyChange({
    publicKeys: [admin.publicKey, member.publicKey],
  });
  assert.deepEqual(
    rotated.connectedAppConversationKeys.map((k) => k.userId),
    ["9001"],
  );
  const ckey = appOwner.chat.decryptConversationKey(
    rotated.connectedAppConversationKeys[0].encryptedConversationKey,
  );
  assert.deepEqual(ckey, rotated.conversationKey);

  // Verify requestBody and restConversationId on key change (includes connected_app_conversation_keys, never conversation_key).
  assert.equal(rotated.restConversationId, "5001-5002");
  assert.equal(rotated.requestBody.conversation_key, undefined);
  assert.equal(rotated.requestBody.connected_app_conversation_keys.length, 1);
  assert.equal(rotated.requestBody.connected_app_conversation_keys[0].user_id, "9001");

  // Explicit empty connectedApps overrides stored connected_apps.
  const optedOut = admin.chat.prepareConversationKeyChange({
    publicKeys: [admin.publicKey, { ...member.publicKey, connectedApps: [] }],
  });
  assert.equal(optedOut.connectedAppConversationKeys, undefined);
  assert.equal(optedOut.requestBody.connected_app_conversation_keys, undefined);

  // Explicit PublicKeyInput accepts API snake_case `connected_apps` without a store.
  const fresh = await withIdentity(newChat, "5001");
  const direct = fresh.chat.prepareConversationKeyChange({
    publicKeys: [admin.publicKey, { ...member.publicKey, connected_apps: [app] }],
  });
  assert.deepEqual(
    direct.connectedAppConversationKeys.map((k) => k.userId),
    ["9001"],
  );

  // Broken connected-app entry is skipped and reported in skippedConnectedApps (never aborts).
  const badApp = { ...app, identity_public_key_signature: `${"A".repeat(86)}==` };
  const skipped = fresh.chat.prepareConversationKeyChange({
    publicKeys: [admin.publicKey, { ...member.publicKey, connected_apps: [badApp] }],
  });
  assert.equal(skipped.connectedAppConversationKeys, undefined);
  assert.equal(skipped.skippedConnectedApps.length, 1);
  assert.equal(skipped.skippedConnectedApps[0].clientAppId, "app-1");
  assert.ok(skipped.skippedConnectedApps[0].reason.length > 0);

  // Connected-app mode via setIdentity({ clientAppId }): sync needs stored keys, async uses hook.
  appOwner.chat.setIdentity({
    userId: appOwner.userId,
    signingKeyVersion: KEY_VERSION,
    clientAppId: "app-1",
  });
  assert.throws(
    () =>
      appOwner.chat.encryptMessage({
        conversationId: rotated.conversationId,
        text: "missing keys",
        conversationKey: ckey,
        conversationKeyVersion: rotated.conversationKeyVersion,
      }),
    { name: "ChatXdkError", kind: "invalidInput" },
  );

  // Async send & mark-read fetch missing participant public keys via resolvePublicKeys hook.
  const directory = {
    [admin.userId]: [record(admin)],
    [member.userId]: [memberRecord],
  };
  appOwner.chat.setResolvePublicKeys(async (ids) => {
    const out = {};
    for (const id of ids) if (directory[id]) out[id] = directory[id];
    return out;
  });
  const sent = await appOwner.chat.encryptMessageAsync({
    conversationId: rotated.conversationId,
    text: "hello from connected app",
    conversationKey: ckey,
    conversationKeyVersion: rotated.conversationKeyVersion,
  });
  assert.equal(sent.restConversationId, "5001-5002");
  assert.equal(sent.requestBody.message_id, sent.messageId);
  assert.equal(sent.requestBody.encoded_message_create_event, sent.encodedMessageCreateEvent);
  const decrypted = admin.chat.decryptEvent({
    eventB64: sent.eventB64,
    conversationKeys: { [rotated.conversationKeyVersion]: ckey },
  });
  assert.equal(decrypted.verified, true);
  assert.equal(decrypted.senderId, member.userId);
  assert.equal(decrypted.content.text, "hello from connected app");

  const readAction = await appOwner.chat.prepareMarkConversationReadAsync({
    conversationId: rotated.conversationId,
    seenUntilSequenceId: "2011626338877079553",
  });
  assert.equal(readAction.restConversationId, "5001-5002");
  assert.equal(readAction.requestBody.action_signatures.length, 1);
  const sig = readAction.actionSignatures[0].messageEventSignature;
  assert.deepEqual(Object.keys(sig), ["thirdPartyAppSignature"]);
  assert.equal(sig.thirdPartyAppSignature.clientApplicationId, "app-1");
  assert.equal(sig.thirdPartyAppSignature.ownerUserId, appOwner.userId);
  assert.ok(sig.thirdPartyAppSignature.signature.length > 0);
  assert.ok(sig.thirdPartyAppSignature.publicKeyVersion.length > 0);
  assert.ok(sig.thirdPartyAppSignature.signatureVersion.length > 0);
  assert.equal(sig.thirdPartyAppSignature.signingPublicKey, undefined);
  const bodySig = readAction.requestBody.action_signatures[0].message_event_signature;
  assert.deepEqual(Object.keys(bodySig), ["third_party_app_signature"]);
  assert.deepEqual(Object.keys(bodySig.third_party_app_signature).sort(), [
    "client_application_id",
    "owner_user_id",
    "public_key_version",
    "signature",
    "signature_version",
  ]);

  // Misuse cases in connected-app mode: non-participant, participant who doesn't
  // list the app, owner as senderId, group without senderId, self-DM.
  for (const badParams of [
    { conversationId: rotated.conversationId, text: "bad", senderId: "8888" },
    { conversationId: rotated.conversationId, text: "bad", senderId: admin.userId },
    { conversationId: rotated.conversationId, text: "bad", senderId: appOwner.userId },
    { conversationId: GROUP, text: "bad" },
    { conversationId: "5002:5002", text: "bad" },
  ]) {
    assert.throws(
      () =>
        appOwner.chat.encryptMessage({
          ...badParams,
          conversationKey: ckey,
          conversationKeyVersion: rotated.conversationKeyVersion,
        }),
      { name: "ChatXdkError", kind: "invalidInput" },
    );
  }
  // Connected app can start/rotate a non-self 1:1 conversation key change.
  const appKc = appOwner.chat.prepareConversationKeyChange({
    publicKeys: [admin.publicKey, member.publicKey],
  });
  assert.equal(appKc.conversationId, "5001:5002");
  assert.equal(appKc.conversationParticipantKeys.length, 2);
  assert.equal(appKc.connectedAppConversationKeys.length, 1);
  assert.deepEqual(
    Object.keys(appKc.requestBody.action_signatures[0].message_event_signature),
    ["third_party_app_signature"],
  );
  // All 7 1:1 action prepares (and their *Async variants) work in connected-app mode.
  for (const action of [
    await appOwner.chat.prepareMessageDeleteAsync({
      conversationId: rotated.conversationId,
      sequenceIds: ["10"],
      deleteForAll: true,
    }),
    await appOwner.chat.prepareMessageTtlChangeAsync({
      conversationId: rotated.conversationId,
      ttlMsec: 86_400_000,
    }),
    await appOwner.chat.prepareMessageTtlRemoveAsync({
      conversationId: rotated.conversationId,
    }),
    await appOwner.chat.prepareConversationMuteAsync({
      conversationId: rotated.conversationId,
      muted: true,
    }),
    await appOwner.chat.prepareScreenCaptureAsync({
      conversationId: rotated.conversationId,
      change: "blockingEnabled",
    }),
    await appOwner.chat.prepareConversationArchiveAsync({
      conversationId: rotated.conversationId,
      archived: true,
    }),
    await appOwner.chat.prepareConversationDeleteAsync({
      conversationId: rotated.conversationId,
    }),
  ]) {
    assert.equal(action.restConversationId, "5001-5002");
    assert.ok(action.actionSignatures[0].messageEventSignature.thirdPartyAppSignature);
  }
  const directConvDel = admin.chat.prepareConversationDelete({
    conversationId: rotated.conversationId,
  });
  assert.equal(directConvDel.restConversationId, "5001-5002");
  assert.equal(directConvDel.actionSignatures[0].messageEventSignature.thirdPartyAppSignature, undefined);

  const groupCreated = await appOwner.chat.prepareGroupCreateAsync({
    conversationId: GROUP,
    memberIds: ["5001", "5002"],
    adminIds: ["5001"],
  });
  assert.equal(groupCreated.conversationId, GROUP);
  assert.deepEqual(groupCreated.connectedAppConversationKeys ?? [], []);
  assert.equal(groupCreated.requestBody.connected_app_conversation_keys, undefined);
  assert.ok(groupCreated.actionSignatures[0].messageEventSignature.thirdPartyAppSignature);

  const groupLeave = await appOwner.chat.prepareGroupLeaveAsync({
    conversationId: GROUP,
    senderId: member.userId,
  });
  assert.equal(groupLeave.restConversationId, GROUP);
  assert.ok(groupLeave.actionSignatures[0].messageEventSignature.thirdPartyAppSignature);

  // Cold-cache prepareGroup*Async fetches missing sender public keys via resolvePublicKeys.
  const coldGroupApp = await party(newChat, "9001");
  coldGroupApp.chat.setIdentity({
    userId: coldGroupApp.userId,
    signingKeyVersion: KEY_VERSION,
    clientAppId: "app-1",
  });
  const coldAppEntry = {
    client_app_id: "app-1",
    owner_id: coldGroupApp.userId,
    public_key: coldGroupApp.signingKey.identityPublicKey,
    public_key_version: KEY_VERSION,
    signing_public_key: coldGroupApp.signingKey.publicKey,
    identity_public_key_signature: coldGroupApp.signingKey.identityPublicKeySignature,
  };
  const coldHookCalls = [];
  coldGroupApp.chat.setResolvePublicKeys(async (ids) => {
    coldHookCalls.push([...ids]);
    return { [member.userId]: [{ ...record(member), connected_apps: [coldAppEntry] }] };
  });
  const coldGroupLeave = await coldGroupApp.chat.prepareGroupLeaveAsync({
    conversationId: GROUP,
    senderId: member.userId,
  });
  assert.deepEqual(coldHookCalls, [[member.userId]]);
  assert.ok(coldGroupLeave.actionSignatures[0].messageEventSignature.thirdPartyAppSignature);
  coldGroupApp.chat.free();

  for (const fn of [
    () =>
      appOwner.chat.prepareMessageDelete({
        conversationId: GROUP,
        sequenceIds: ["10"],
        deleteForAll: true,
      }),
    () =>
      appOwner.chat.prepareConversationKeyChange({
        conversationId: `${member.userId}:${member.userId}`,
        publicKeys: [member.publicKey],
      }),
    () =>
      appOwner.chat.prepareConversationArchive({
        conversationId: GROUP,
        archived: true,
      }),
    () =>
      appOwner.chat.prepareConversationDelete({
        conversationId: GROUP,
      }),
  ]) {
    assert.throws(fn, { name: "ChatXdkError", kind: "invalidInput" });
  }

  // Slim publicKeys (without connectedApps) in connected-app mode fetch
  // missing connectedApps via resolvePublicKeys in prepareConversationKeyChangeAsync.
  const slimApp = await party(newChat, "9001");
  const slimHookCalls = [];
  slimApp.chat.setIdentity({
    userId: slimApp.userId,
    signingKeyVersion: KEY_VERSION,
    clientAppId: "app-1",
  });
  const slimAppEntry = {
    client_app_id: "app-1",
    owner_id: slimApp.userId,
    public_key: slimApp.signingKey.identityPublicKey,
    public_key_version: KEY_VERSION,
    signing_public_key: slimApp.signingKey.publicKey,
    identity_public_key_signature: slimApp.signingKey.identityPublicKeySignature,
  };
  const slimMemberRecord = { ...record(member), connected_apps: [slimAppEntry] };
  slimApp.chat.setResolvePublicKeys(async (ids) => {
    slimHookCalls.push(ids);
    return { [admin.userId]: [record(admin)], [member.userId]: [slimMemberRecord] };
  });
  const slimKc = await slimApp.chat.prepareConversationKeyChangeAsync({
    publicKeys: [admin.publicKey, member.publicKey],
  });
  assert.equal(slimKc.conversationId, "5001:5002");
  assert.deepEqual(slimHookCalls, [["5001", "5002"]]);
  assert.ok(slimKc.actionSignatures[0].messageEventSignature.thirdPartyAppSignature);

  // recoverSend(recipientKeyChanged) works for non-self 1:1 in connected-app mode
  // and rejects groups without participantIds and self-DMs up front without calling hooks or flipping cache.
  const pkHookCalls = [];
  const ckHookCalls = [];
  const isolatedApp = await party(newChat, "9009");
  isolatedApp.chat.setIdentity({
    userId: isolatedApp.userId,
    signingKeyVersion: KEY_VERSION,
    clientAppId: "app-1",
  });
  isolatedApp.chat.setResolvePublicKeys(async (ids) => {
    pkHookCalls.push(ids);
    return { [admin.userId]: [record(admin)], [member.userId]: [memberRecord] };
  });
  isolatedApp.chat.setResolveConversationKeys(async (convId, versions) => {
    ckHookCalls.push([convId, versions]);
    return [];
  });
  isolatedApp.chat.setCacheKeys(false);

  for (const badConv of [GROUP, `${member.userId}:${member.userId}`, member.userId]) {
    assert.throws(
      () =>
        isolatedApp.chat.recoverSend({
          conversationId: badConv,
          problem: "recipientKeyChanged",
        }),
      { name: "ChatXdkError", kind: "invalidInput" },
    );
    await assert.rejects(
      () =>
        isolatedApp.chat.recoverSendAsync({
          conversationId: badConv,
          problem: "recipientKeyChanged",
        }),
      { name: "ChatXdkError", kind: "invalidInput" },
    );
  }
  assert.deepEqual(pkHookCalls, []);
  assert.deepEqual(ckHookCalls, []);
  // Neither explicit publicKeys nor cache state were mutated on rejected calls.
  assert.throws(
    () =>
      isolatedApp.chat.encryptMessage({
        conversationId: rotated.conversationId,
        text: "no stored keys",
        conversationKey: ckey,
        conversationKeyVersion: rotated.conversationKeyVersion,
      }),
    { name: "ChatXdkError", kind: "invalidInput" },
  );

  // Connected-app 1:1 recoverSendAsync fetches keys and returns an app-signed RotateKey.
  const appRecov = await appOwner.chat.recoverSendAsync({
    conversationId: rotated.conversationId,
    problem: "recipientKeyChanged",
  });
  assert.equal(appRecov.action, "rotateKey");
  assert.deepEqual(
    Object.keys(appRecov.keyChange.requestBody.action_signatures[0].message_event_signature),
    ["third_party_app_signature"],
  );
  free(isolatedApp);

  // Direct-mode Gap 3(a) & (b): slim PublicKeyInputs fetch connected_apps via hook,
  // and recoverSendAsync with partial publicKeys (omitting sender) fetches sender via hook.
  const directAlice = await party(newChat, "5401");
  const directBob = await party(newChat, "5402");
  try {
    directAlice.chat.setIdentity({ userId: directAlice.userId, signingKeyVersion: KEY_VERSION });
    const directAliceRec = { ...record(directAlice), connected_apps: [app] };
    const directBobRec = record(directBob);
    const directSlimCalls = [];
    directAlice.chat.setResolvePublicKeys(async (ids) => {
      directSlimCalls.push([...ids]);
      const out = {};
      if (ids.includes(directAlice.userId)) out[directAlice.userId] = [directAliceRec];
      if (ids.includes(directBob.userId)) out[directBob.userId] = [directBobRec];
      return out;
    });
    const directSlimKc = await directAlice.chat.prepareConversationKeyChangeAsync({
      publicKeys: [
        { userId: directAlice.userId, identityPublicKey: directAlice.signingKey.identityPublicKey, publicKeyVersion: KEY_VERSION },
        { userId: directBob.userId, identityPublicKey: directBob.signingKey.identityPublicKey, publicKeyVersion: KEY_VERSION },
      ],
    });
    assert.deepEqual(directSlimCalls, [[directAlice.userId, directBob.userId]]);
    assert.equal(directSlimKc.connectedAppConversationKeys.length, 1);
    assert.equal(directSlimKc.connectedAppConversationKeys[0].userId, appOwner.userId);

    const directPartialAlice = await party(newChat, "5401");
    try {
      directPartialAlice.chat.setIdentity({ userId: directPartialAlice.userId, signingKeyVersion: KEY_VERSION });
      const partialCalls = [];
      directPartialAlice.chat.setResolvePublicKeys(async (ids) => {
        partialCalls.push([...ids]);
        return ids.includes(directPartialAlice.userId) ? { [directPartialAlice.userId]: [directAliceRec] } : {};
      });
      const partialRecov = await directPartialAlice.chat.recoverSendAsync({
        conversationId: `${directPartialAlice.userId}:${directBob.userId}`,
        problem: "recipientKeyChanged",
        publicKeys: { [directBob.userId]: [directBobRec] },
      });
      assert.deepEqual(partialCalls, [[directPartialAlice.userId]]);
      assert.equal(partialRecov.keyChange.connectedAppConversationKeys.length, 1);
      assert.equal(partialRecov.keyChange.connectedAppConversationKeys[0].userId, appOwner.userId);
    } finally {
      free(directPartialAlice);
    }
  } finally {
    free(directAlice, directBob);
  }

  // Group join request with optional invite token puts token in requestBody.
  const joinReq = admin.chat.prepareGroupJoinRequest({
    conversationId: GROUP,
    token: "AbCdEf1234",
  });
  assert.equal(joinReq.requestBody.token, "AbCdEf1234");
  assert.equal(joinReq.requestBody.action_signatures.length, 1);

  // Both participants list the app -> requires senderId; explicit senderId succeeds.
  appOwner.chat.addPublicKeys({
    [admin.userId]: [{ ...record(admin), connected_apps: [app] }],
  });
  assert.throws(
    () =>
      appOwner.chat.encryptMessage({
        conversationId: rotated.conversationId,
        text: "ambiguous",
        conversationKey: ckey,
        conversationKeyVersion: rotated.conversationKeyVersion,
      }),
    { name: "ChatXdkError", kind: "invalidInput" },
  );
  const disambiguated = appOwner.chat.encryptMessage({
    conversationId: rotated.conversationId,
    text: "disambiguated",
    senderId: member.userId,
    conversationKey: ckey,
    conversationKeyVersion: rotated.conversationKeyVersion,
  });
  assert.equal(
    admin.chat.decryptEvent({
      eventB64: disambiguated.eventB64,
      conversationKeys: { [rotated.conversationKeyVersion]: ckey },
    }).senderId,
    member.userId,
  );

  // Business-key path rejects non-participant sender on 1:1 send and mark-read.
  assert.throws(
    () =>
      admin.chat.encryptMessage({
        conversationId: "5002:5003",
        text: "not my chat",
        conversationKey: ckey,
        conversationKeyVersion: rotated.conversationKeyVersion,
      }),
    { name: "ChatXdkError", kind: "invalidInput" },
  );
  assert.throws(
    () =>
      admin.chat.prepareMarkConversationRead({
        conversationId: "5002-5003",
        seenUntilSequenceId: "2011626338877079553",
      }),
    { name: "ChatXdkError", kind: "invalidInput" },
  );

  free(admin, member, appOwner, fresh);
}

/**
 * Run the checks with chats from `newChat`, which takes the options of the
 * package's createChat and returns a chat without keys (or a promise of
 * one).
 */
export async function publicKeyTests(newChat) {
  await missingSigningKeysNameTheSenders(newChat);
  await addPublicKeysStoresApiRecords(newChat);
  await decryptEventsAsyncFetchesThroughTheHook(newChat);
  await hookIsNotCalledForKeysPassedOrNotFound(newChat);
  await hookFailuresReachTheCaller(newChat);
  await hookIsSetAndRemoved(newChat);
  await prepareCallsReadStoredPublicKeys(newChat);
  await asyncPrepareCallsFetchThroughTheHook(newChat);
  await connectedAppsAreEncryptedOnConversationKeyChange(newChat);
}
