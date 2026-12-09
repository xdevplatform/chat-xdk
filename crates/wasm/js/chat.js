/**
 * X Chat SDK - JavaScript Wrapper
 *
 * The implementation behind both npm packages' entry points: `index.js` here
 * (@xdevplatform/chat-xdk) re-exports its API, and the server package's
 * `index.js` (@xdevplatform/chat-xdk-server) builds its own chats with
 * `newChat`. Neither package exports `newChat`.
 *
 * Juicebox key-storage lifecycle is handled entirely in this JS layer.
 * The Rust WASM `Chat` is a pure crypto engine that never touches
 * globalThis or module-level singletons.
 *
 * Each `ChatWithJuicebox` instance holds its own Juicebox client, but the
 * juicebox-sdk WASM resolves its auth-token callback through a single
 * process-global (`JuiceboxGetAuthToken`). Every Juicebox operation re-arms
 * that global with its own instance's token getter just before running, so
 * *sequential* use of multiple instances in one runtime is correct.
 * *Concurrent* Juicebox operations across instances in one process are not
 * supported: the last-armed instance's token getter services all in-flight
 * calls.
 */

import {
  __featureComplete,
  __featureSetApiBaseUrl,
  __juiceboxClientConfig,
  __juiceboxError,
  __noJuiceboxConfig,
  __setErrorClass,
  __validateNewPin,
} from './pkg/chat_xdk_wasm.js';

function isNodeRuntime() {
  return (
    typeof process !== "undefined" &&
    Boolean(process.versions && process.versions.node)
  );
}

/**
 * The error every SDK call throws. `kind` names the failure the same way in
 * every binding: `invalidInput`, `invalidState`, `parse`, `decryption`,
 * `verification`, `invalidPin`, `juicebox` or `internal`.
 * `guessesRemaining` holds the PIN attempts left after an `invalidPin`
 * failure when Juicebox reports them (0: the stored keys are locked), and
 * is null otherwise.
 */
export class ChatXdkError extends Error {
  constructor(kind, message, guessesRemaining = null) {
    super(message);
    this.name = "ChatXdkError";
    this.kind = kind;
    this.guessesRemaining = guessesRemaining;
  }
}

// The names of the failure reasons juicebox-sdk rejects with, by value.
const REGISTER_REASON_BY_VALUE = {
  0: "InvalidAuth",
  1: "UpgradeRequired",
  2: "RateLimitExceeded",
  3: "Assertion",
  4: "Transient",
};

const RECOVER_REASON_BY_VALUE = {
  0: "InvalidPin",
  1: "NotRegistered",
  2: "InvalidAuth",
  3: "UpgradeRequired",
  4: "RateLimitExceeded",
  5: "Assertion",
  6: "Transient",
};

const DELETE_REASON_BY_VALUE = REGISTER_REASON_BY_VALUE;

function toPinBytes(pin) {
  return typeof pin === 'string' ? new TextEncoder().encode(pin) : pin;
}

/**
 * The ChatXdkError for a failed Juicebox `operation` (`register`, `recover`
 * or `delete`): juicebox-sdk rejects with a reason value, or with an object
 * carrying one and, for a wrong PIN, the attempts left.
 */
function juiceboxError(operation, failure, reasonByValue) {
  const value = typeof failure === "object" && failure !== null ? failure.reason : failure;
  const reason = typeof value === "number" ? reasonByValue[value] : value;
  const guessesRemaining = failure?.guesses_remaining;
  return __juiceboxError(
    operation,
    typeof reason === "string" ? reason : String(failure?.message ?? failure),
    Number.isInteger(guessesRemaining) ? guessesRemaining : undefined,
  );
}

/**
 * The Juicebox client config and PIN guess budget of an X API Juicebox
 * config, as the core reads them: `{ sdkConfig, maxGuessCount }`.
 */
function juiceboxClientConfig(juiceboxConfig) {
  if (typeof juiceboxConfig !== "string") {
    throw new ChatXdkError(
      "invalidInput",
      "juiceboxConfig must be the Juicebox config JSON string from the X API",
    );
  }
  return __juiceboxClientConfig(juiceboxConfig);
}

// The wasm glue module is a process-wide singleton bound to one wasm
// instance, and every chat is a pointer into that instance's memory. A second
// instantiation rebinds the glue, so the chats of the first instance then
// read and write whatever the second holds at their address: another chat's
// keys and identity. The glue only skips an instantiation once one has
// finished, so concurrent first calls must share the same in-flight load.
// Load once and share the promise across every createChat call. A failed
// load is not cached so a later call can retry.
let wasmModulePromise = null;

function initWasmModule() {
  if (!wasmModulePromise) {
    wasmModulePromise = initWasmModuleOnce().catch((err) => {
      wasmModulePromise = null;
      throw err;
    });
  }
  return wasmModulePromise;
}

async function initWasmModuleOnce() {
  let wasmModule;
  let init;
  if (isNodeRuntime()) {
    // Node 18 ships WebCrypto but does not expose it on the global scope,
    // and the wasm module's random-byte source requires globalThis.crypto.
    if (typeof globalThis.crypto === "undefined") {
      const { webcrypto } = await import("crypto");
      globalThis.crypto = webcrypto;
    }
    // Dynamic import, not require(): the wasm glue is ESM, and require(esm)
    // only exists on Node >= 20.19 while this package supports Node 18+.
    wasmModule = await import("./pkg/chat_xdk_wasm.js");
    init =
      wasmModule?.default ||
      wasmModule?.init ||
      wasmModule?.__wbindgen_init;
    if (typeof init !== "function") {
      throw new ChatXdkError("internal", "WASM init function not found in chat_xdk_wasm module.");
    }
    const fs = await import("fs");
    const wasmUrl = new URL("./pkg/chat_xdk_wasm_bg.wasm", import.meta.url);
    let wasmBytes;
    try {
      wasmBytes = fs.readFileSync(wasmUrl);
    } catch (err) {
      const { fileURLToPath } = await import("url");
      wasmBytes = fs.readFileSync(fileURLToPath(wasmUrl));
    }
    await init({ module_or_path: wasmBytes });
  } else {
    wasmModule = await import("./pkg/chat_xdk_wasm.js");
    init =
      wasmModule?.default ||
      wasmModule?.init ||
      wasmModule?.__wbindgen_init;
    if (typeof init !== "function") {
      throw new ChatXdkError("internal", "WASM init function not found in chat_xdk_wasm module.");
    }
    await init();
  }
  __setErrorClass(ChatXdkError);
  return wasmModule;
}

// The juicebox-sdk glue module is a process-wide singleton: its JS side keeps
// cached typed-array views of one wasm instance's memory, so binding a second
// instance via __wbg_set_wasm leaves those views pointing at the previous
// memory and later calls (as early as `new Configuration`) read garbage or
// trap. Load once and share the promise across every createChat call;
// concurrent first calls must share the same in-flight load for the same
// reason. A failed load is not cached so a later call can retry (and callers
// get the install guidance each time).
let juiceboxSdkPromise = null;

function loadJuiceboxSdk() {
  if (!juiceboxSdkPromise) {
    juiceboxSdkPromise = loadJuiceboxSdkOnce().catch((err) => {
      juiceboxSdkPromise = null;
      throw err;
    });
  }
  return juiceboxSdkPromise;
}

async function loadJuiceboxSdkOnce() {
  if (isNodeRuntime()) {
    const juiceboxBg = await import("juicebox-sdk/juicebox-sdk_bg.js");
    const { createRequire } = await import("module");
    const require = createRequire(import.meta.url);
    const fs = await import("fs");
    const wasmPath = require.resolve("juicebox-sdk/juicebox-sdk_bg.wasm");
    const wasmBytes = fs.readFileSync(wasmPath);
    const { instance } = await WebAssembly.instantiate(wasmBytes, {
      "./juicebox-sdk_bg.js": juiceboxBg,
    });
    juiceboxBg.__wbg_set_wasm(instance.exports);
    return juiceboxBg;
  }
  return await import("juicebox-sdk");
}

// The conversation key is secret: JSON.stringify leaves it out of a prepared
// change. toJSON is non-enumerable, so keys, spreads and copies are unaffected.
function preparedChangeToJson() {
  const { conversationKey: _secret, ...json } = this;
  return json;
}

function keepKeyOutOfJson(prepared) {
  if (prepared !== null && typeof prepared === "object") {
    Object.defineProperty(prepared, "toJSON", {
      value: preparedChangeToJson,
      enumerable: false,
      configurable: true,
      writable: true,
    });
  }
  return prepared;
}

/** Whether `list`, an optional array of a params object, passes nothing. */
function passesNone(list) {
  return list == null || (Array.isArray(list) && list.length === 0);
}

/**
 * `resolvePublicKeys` as a hook, or null for none: a function, or `null` or
 * `undefined`. Anything else throws.
 */
function publicKeysHook(resolvePublicKeys) {
  if (resolvePublicKeys == null) return null;
  if (typeof resolvePublicKeys !== "function") {
    throw new ChatXdkError("invalidInput", "resolvePublicKeys must be a function, or null to remove it");
  }
  return resolvePublicKeys;
}

function conversationKeysHook(resolveConversationKeys) {
  if (resolveConversationKeys == null) return null;
  if (typeof resolveConversationKeys !== "function") {
    throw new ChatXdkError("invalidInput", "resolveConversationKeys must be a function, or null to remove it");
  }
  return resolveConversationKeys;
}

// ChatWithJuicebox — JS wrapper that owns both a WasmChat and a Juicebox client

/**
 * JS wrapper that combines the Rust WASM crypto engine with per-instance
 * Juicebox key storage.  Every crypto method is forwarded transparently;
 * setup/unlock/delete/changePin/updateConfig are handled in pure JS.
 *
 * No method returns the private keys: setup and changePin hand them from the
 * engine to Juicebox, and unlock hands them back, through `#inner` alone.
 */
export class ChatWithJuicebox {
  /** @type {import('./pkg/chat_xdk_wasm.js').Chat} */
  #inner;
  // Null until a Juicebox config is supplied (createChat or updateConfig):
  // a first-boot instance has no config yet because the account's
  // juicebox_config is only created by the public-key POST. Crypto methods
  // never touch it; the Juicebox lifecycle methods refuse while it is null.
  #juiceboxClient;
  #numGuesses;
  #JuiceboxConfiguration;
  #JuiceboxClient;
  // Points the process-global `JuiceboxGetAuthToken` at this instance's token
  // getter. Called before every Juicebox network operation so sequential use
  // of multiple instances presents the right tokens (last-armed wins).
  #armAuthTokenHook;
  // The hook that fetches users' public keys, or null. Only the Async
  // methods call it; the engine never does, and remembers on its own which
  // lookups not to repeat.
  #resolvePublicKeys = null;
  #resolveConversationKeys = null;

  constructor(
    wasmChat,
    juiceboxClient,
    numGuesses,
    JuiceboxConfiguration,
    JuiceboxClientCtor,
    armAuthTokenHook,
  ) {
    __setErrorClass(ChatXdkError);
    this.#inner = wasmChat;
    this.#juiceboxClient = juiceboxClient;
    this.#numGuesses = numGuesses;
    this.#JuiceboxConfiguration = JuiceboxConfiguration;
    this.#JuiceboxClient = JuiceboxClientCtor;
    this.#armAuthTokenHook = armAuthTokenHook ?? (() => {});
    startFeatureFetch(wasmChat);
  }

  // Juicebox lifecycle (handled in this JS layer)

  /** A chat created without `getAuthToken` keeps its keys without Juicebox. */
  #requireJuicebox() {
    if (!this.#JuiceboxConfiguration) {
      throw new ChatXdkError(
        "invalidState",
        "No Juicebox for this chat: pass getAuthToken to createChat() to use " +
          "updateConfig/setup/unlock/changePin/delete.",
      );
    }
  }

  /**
   * Every Juicebox operation needs a client, which exists only once a config
   * has been supplied (to createChat or updateConfig). A first-boot instance
   * created without one gets a deliberate error here instead of a TypeError
   * from calling register/recover/delete on null.
   */
  #requireJuiceboxClient() {
    this.#requireJuicebox();
    if (!this.#juiceboxClient) {
      throw __noJuiceboxConfig();
    }
    return this.#juiceboxClient;
  }

  /**
   * Register existing keys with Juicebox. Call generateKeypairs() first.
   * The PIN must meet minimum strength requirements (4+ characters, not a
   * single repeated character or a sequential digit run). Accepts a string
   * or a Uint8Array; pass a Uint8Array if you want to zero it afterwards.
   * Requires a Juicebox config (from createChat or updateConfig).
   */
  async setup(pin) {
    const pinBytes = toPinBytes(pin);
    try {
      __validateNewPin(pinBytes);
      await this.#register(this.#requireJuiceboxClient(), pinBytes);
    } finally {
      if (typeof pin === 'string') pinBytes.fill(0);
    }
    return this.#inner.getPublicKeys();
  }

  /**
   * Unlock: Recover keys from Juicebox using PIN (string or Uint8Array).
   * No strength validation — existing registrations must stay recoverable.
   * Requires a Juicebox config (from createChat or updateConfig).
   */
  async unlock(pin) {
    const client = this.#requireJuiceboxClient();
    const pinBytes = toPinBytes(pin);
    const ownsPin = typeof pin === 'string';
    let secretBytes;
    try {
      this.#armAuthTokenHook();
      secretBytes = await client.recover(pinBytes, new Uint8Array(0));
    } catch (err) {
      throw juiceboxError("recover", err, RECOVER_REASON_BY_VALUE);
    } finally {
      if (ownsPin) pinBytes.fill(0);
    }
    try {
      this.#inner.importKeys({ keys: secretBytes });
    } finally {
      secretBytes.fill(0);
    }
  }

  /**
   * Delete keys from Juicebox. Warning: Irreversible.
   * Requires a Juicebox config (from createChat or updateConfig).
   */
  async delete() {
    const client = this.#requireJuiceboxClient();
    try {
      this.#armAuthTokenHook();
      await client.delete();
    } catch (err) {
      throw juiceboxError("delete", err, DELETE_REASON_BY_VALUE);
    }
    this.#inner.lock();
  }

  /**
   * Re-register keys with a new PIN. The new PIN must meet strength
   * requirements. Requires a Juicebox config (from createChat or updateConfig).
   */
  async changePin(oldPin, newPin) {
    const newPinBytes = toPinBytes(newPin);
    try {
      __validateNewPin(newPinBytes);
      const client = this.#requireJuiceboxClient();
      await this.unlock(oldPin);
      await this.#register(client, newPinBytes);
    } finally {
      if (typeof newPin === 'string') newPinBytes.fill(0);
    }
  }

  /** Register the loaded keys under `pinBytes`, wiping the exported copy. */
  async #register(client, pinBytes) {
    const secretBytes = this.#inner.exportKeys();
    try {
      this.#armAuthTokenHook();
      await client.register(pinBytes, secretBytes, new Uint8Array(0), this.#numGuesses);
    } catch (err) {
      throw juiceboxError("register", err, REGISTER_REASON_BY_VALUE);
    } finally {
      secretBytes.fill(0);
    }
  }

  /**
   * Update Juicebox config (e.g. to refresh auth tokens): (re-)creates the
   * client, with the PIN guess budget the config sets. On an instance
   * created without a config, this is what enables
   * setup/unlock/changePin/delete — first boot calls it with the
   * `juicebox_config` created by the public-key POST, then `setup(pin)`.
   */
  updateConfig(juiceboxConfig) {
    this.#requireJuicebox();
    const { sdkConfig, maxGuessCount } = juiceboxClientConfig(juiceboxConfig);
    const config = new this.#JuiceboxConfiguration(sdkConfig);
    this.#juiceboxClient = new this.#JuiceboxClient(config, []);
    this.#numGuesses = maxGuessCount;
  }

  // Forwarded crypto methods — delegate to inner WasmChat

  setRejectUnverified(reject) { return this.#inner.setRejectUnverified(reject); }
  generateKeypairs() { return this.#inner.generateKeypairs(); }
  setIdentity(params) {
    this.#inner.setIdentity(params);
    startFeatureFetch(this.#inner);
  }
  setCacheKeys(enabled) { return this.#inner.setCacheKeys(enabled); }
  setSigningKeys(signingKeys) { return this.#inner.setSigningKeys(signingKeys); }
  addSigningKeys(signingKeys) { return this.#inner.addSigningKeys(signingKeys); }
  addPublicKeys(records) { return this.#inner.addPublicKeys(records); }
  missingPublicKeys(result) { return this.#inner.missingPublicKeys(result); }
  addConversationKeys(records) { return this.#inner.addConversationKeys(records); }
  recoverSend(params) {
    const res = this.#inner.recoverSend(params);
    if (res?.keyChange) keepKeyOutOfJson(res.keyChange);
    return res;
  }
  getPublicKeys() { return this.#inner.getPublicKeys(); }
  getPublicKeyFingerprint() { return this.#inner.getPublicKeyFingerprint(); }
  isUnlocked() { return this.#inner.isUnlocked(); }
  hasIdentityKey() { return this.#inner.hasIdentityKey(); }
  lock() { return this.#inner.lock(); }
  decryptConversationKey(b64) { return this.#inner.decryptConversationKey(b64); }
  extractConversationKeys(events) { return this.#inner.extractConversationKeys(events); }
  decryptEvent(params) { return this.#inner.decryptEvent(params); }
  decryptEvents(params) { return this.#inner.decryptEvents(params); }
  sign(data) { return this.#inner.sign(data); }
  verify(publicKeyB64, signature, data) { return this.#inner.verify(publicKeyB64, signature, data); }
  verifyKeyBinding(identityPublicKeyB64, signingPublicKeyB64, identityPublicKeySignatureB64) {
    return this.#inner.verifyKeyBinding(identityPublicKeyB64, signingPublicKeyB64, identityPublicKeySignatureB64);
  }
  matchesRegisteredKey(publicKeyB64) { return this.#inner.matchesRegisteredKey(publicKeyB64); }
  encryptMessage(params) { return this.#inner.encryptMessage(params); }
  encryptForward(params) { return this.#inner.encryptForward(params); }
  encryptReply(params) { return this.#inner.encryptReply(params); }
  encryptAddReaction(params) { return this.#inner.encryptAddReaction(params); }
  encryptRemoveReaction(params) { return this.#inner.encryptRemoveReaction(params); }
  encryptEdit(params) { return this.#inner.encryptEdit(params); }
  prepareMessageDelete(params) { return this.#inner.prepareMessageDelete(params); }
  prepareMarkConversationRead(params) { return this.#inner.prepareMarkConversationRead(params); }
  encryptFile(params) { return this.#inner.encryptFile(params); }
  fileEncryptor(params) { return this.#inner.fileEncryptor(params); }
  decryptFile(params) { return this.#inner.decryptFile(params); }
  fileDecryptor(params) { return this.#inner.fileDecryptor(params); }
  encryptFileWithKey(params) { return this.#inner.encryptFileWithKey(params); }
  decryptFileWithKey(params) { return this.#inner.decryptFileWithKey(params); }
  decrypt(ciphertext, key) { return this.#inner.decrypt(ciphertext, key); }
  prepareConversationKeyChange(params) { return keepKeyOutOfJson(this.#inner.prepareConversationKeyChange(params)); }
  prepareGroupMembersChange(params) { return keepKeyOutOfJson(this.#inner.prepareGroupMembersChange(params)); }
  prepareGroupCreate(params) { return keepKeyOutOfJson(this.#inner.prepareGroupCreate(params)); }
  prepareGroupMembersRemove(params) { return keepKeyOutOfJson(this.#inner.prepareGroupMembersRemove(params)); }
  prepareGroupLeave(params) { return this.#inner.prepareGroupLeave(params); }
  prepareGroupTitleChange(params) { return this.#inner.prepareGroupTitleChange(params); }
  prepareGroupAvatarChange(params) { return this.#inner.prepareGroupAvatarChange(params); }
  prepareGroupDescriptionChange(params) { return this.#inner.prepareGroupDescriptionChange(params); }
  prepareGroupAdminsAdd(params) { return this.#inner.prepareGroupAdminsAdd(params); }
  prepareGroupAdminsRemove(params) { return this.#inner.prepareGroupAdminsRemove(params); }
  prepareGroupInviteEnable(params) { return this.#inner.prepareGroupInviteEnable(params); }
  prepareGroupInviteDisable(params) { return this.#inner.prepareGroupInviteDisable(params); }
  prepareGroupJoinRequest(params) { return this.#inner.prepareGroupJoinRequest(params); }
  prepareGroupJoinReject(params) { return this.#inner.prepareGroupJoinReject(params); }
  prepareMessageTtlChange(params) { return this.#inner.prepareMessageTtlChange(params); }
  prepareMessageTtlRemove(params) { return this.#inner.prepareMessageTtlRemove(params); }
  prepareConversationMute(params) { return this.#inner.prepareConversationMute(params); }
  prepareScreenCapture(params) { return this.#inner.prepareScreenCapture(params); }
  prepareConversationArchive(params) { return this.#inner.prepareConversationArchive(params); }
  prepareConversationDelete(params) { return this.#inner.prepareConversationDelete(params); }

  // The public-key hook (handled in this JS layer)

  /**
   * Set the hook that fetches users' public keys, or remove it with `null`:
   * a function that takes user ids and returns, or resolves to, each user's
   * records from `GET /2/users/{id}/public_keys`, by user id. A user it has
   * nothing for is left out.
   *
   * `decryptEventsAsync` and the prepare methods ending in `Async` call it
   * for the keys they are missing; no other method does. Setting a hook
   * turns the key cache on (`setCacheKeys`); removing it leaves the cache as
   * it is.
   */
  setResolvePublicKeys(resolvePublicKeys) {
    this.#resolvePublicKeys = publicKeysHook(resolvePublicKeys);
    if (this.#resolvePublicKeys) this.#inner.setCacheKeys(true);
  }

  /**
   * Set the hook that fetches conversation keys, or remove it with `null`:
   * `(conversationId, keyVersions) => records`.
   *
   * Setting a hook turns the key cache on (`setCacheKeys`). `conversationId`
   * is the REST conversation id (`A-B` for one-to-one, `g…` for groups),
   * ready to interpolate straight into `GET /2/chat/conversations/:id/keys`.
   * Signing and the key cache stay on the canonical colon form (`A:B`).
   */
  setResolveConversationKeys(resolveConversationKeys) {
    this.#resolveConversationKeys = conversationKeysHook(resolveConversationKeys);
    if (this.#resolveConversationKeys) this.#inner.setCacheKeys(true);
  }

  async #resolveSignerPublicKeysForRecords(records) {
    const resolvePublicKeys = this.#resolvePublicKeys;
    if (!resolvePublicKeys || records == null) return;
    const missing = this.#inner.missingPublicKeysForConversationKeyRecords(records);
    if (missing.length > 0) {
      this.#inner.addPublicKeys(await resolvePublicKeys(missing));
    }
  }

  /**
   * Recover from a send problem (`conversationKeyOutOfDate` or
   * `recipientKeyChanged`), invoking `resolveConversationKeys` /
   * `resolvePublicKeys` when explicit keys are not supplied in `params`.
   */
  async recoverSendAsync(params) {
    const plan = this.#inner.sendRecoveryFetchPlan(params);
    const nextParams = { ...params };
    if (plan.fetchConversationKeys) {
      const resolveConversationKeys = this.#resolveConversationKeys;
      if (!resolveConversationKeys) {
        throw new ChatXdkError(
          "invalidState",
          "no conversationKeys provided and no resolveConversationKeys hook is set",
        );
      }
      nextParams.conversationKeys = await resolveConversationKeys(plan.conversationId, []);
    }
    if (plan.problem === "conversationKeyOutOfDate" && nextParams.conversationKeys != null) {
      await this.#resolveSignerPublicKeysForRecords(nextParams.conversationKeys);
    }
    if (plan.fetchPublicKeys.length > 0) {
      const resolvePublicKeys = this.#resolvePublicKeys;
      if (!resolvePublicKeys) {
        throw new ChatXdkError(
          "invalidState",
          "no publicKeys provided and no resolvePublicKeys hook is set",
        );
      }
      nextParams.publicKeys = await resolvePublicKeys(plan.fetchPublicKeys);
    }
    return this.recoverSend(nextParams);
  }

  async #ensureConversationKey(conversationId, senderId) {
    const resolveConversationKeys = this.#resolveConversationKeys;
    if (!resolveConversationKeys) return;
    const restId = this.#inner.needsConversationKey(
      conversationId ?? "",
      senderId ?? undefined,
    );
    if (!restId) return;
    const records = await resolveConversationKeys(restId, []);
    await this.#resolveSignerPublicKeysForRecords(records);
    this.#inner.addConversationKeys(records);
  }

  async #ensureConversationKeyForEvent(eventB64) {
    const resolveConversationKeys = this.#resolveConversationKeys;
    if (!resolveConversationKeys || !eventB64) return;
    const restId = this.#inner.needsConversationKeyForEvent(eventB64);
    if (!restId) return;
    const records = await resolveConversationKeys(restId, []);
    await this.#resolveSignerPublicKeysForRecords(records);
    this.#inner.addConversationKeys(records);
  }

  async #resolvePublicKeysForSend(params) {
    const resolvePublicKeys = this.#resolvePublicKeys;
    if (!resolvePublicKeys) return;
    const missing = this.#inner.missingPublicKeysFor("send", {
      conversationId: params?.conversationId ?? undefined,
      targetEvent: params?.targetEvent ?? undefined,
      senderId: params?.senderId ?? undefined,
    });
    if (missing.length > 0) this.#inner.addPublicKeys(await resolvePublicKeys(missing));
  }

  /** `encryptMessage`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptMessageAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      await this.#ensureConversationKey(
        params?.conversationId ?? "",
        params?.senderId,
      );
    }
    return this.encryptMessage(params);
  }

  /** `encryptForward`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptForwardAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      await this.#ensureConversationKey(
        params?.conversationId ?? "",
        params?.senderId,
      );
    }
    return this.encryptForward(params);
  }

  /** `encryptReply`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptReplyAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      await this.#ensureConversationKey(
        params?.conversationId ?? "",
        params?.senderId,
      );
    }
    return this.encryptReply(params);
  }

  /** `encryptAddReaction`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptAddReactionAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      if (params?.conversationId) {
        await this.#ensureConversationKey(
          params.conversationId,
          params?.senderId,
        );
      } else if (params?.targetEvent) {
        await this.#ensureConversationKeyForEvent(params.targetEvent);
      }
    }
    return this.encryptAddReaction(params);
  }

  /** `encryptRemoveReaction`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptRemoveReactionAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      if (params?.conversationId) {
        await this.#ensureConversationKey(
          params.conversationId,
          params?.senderId,
        );
      } else if (params?.targetEvent) {
        await this.#ensureConversationKeyForEvent(params.targetEvent);
      }
    }
    return this.encryptRemoveReaction(params);
  }

  /** `encryptEdit`, fetching missing participant public keys (in connected-app mode) and conversation keys through the hooks. */
  async encryptEditAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      if (params?.conversationId) {
        await this.#ensureConversationKey(
          params.conversationId,
          params?.senderId,
        );
      } else if (params?.targetEvent) {
        await this.#ensureConversationKeyForEvent(params.targetEvent);
      }
    }
    return this.encryptEdit(params);
  }

  /** `prepareMessageDelete`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareMessageDeleteAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareMessageDelete(params);
  }

  /** `prepareMarkConversationRead`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareMarkConversationReadAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareMarkConversationRead(params);
  }

  /** `prepareMessageTtlChange`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareMessageTtlChangeAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareMessageTtlChange(params);
  }

  /** `prepareMessageTtlRemove`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareMessageTtlRemoveAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareMessageTtlRemove(params);
  }

  /** `prepareConversationMute`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareConversationMuteAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareConversationMute(params);
  }

  /** `prepareScreenCapture`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareScreenCaptureAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareScreenCapture(params);
  }

  /** `prepareConversationArchive`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareConversationArchiveAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareConversationArchive(params);
  }

  /** `prepareConversationDelete`, fetching missing participant public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareConversationDeleteAsync(params) {
    await this.#resolvePublicKeysForSend(params);
    return this.prepareConversationDelete(params);
  }

  /** `encryptFile`, fetching the message's conversation key through the hook on a cold cache. */
  async encryptFileAsync(params) {
    if (!params?.conversationKey && !params?.conversationKeyVersion && params?.eventB64) {
      await this.#ensureConversationKeyForEvent(params.eventB64);
    }
    return this.encryptFile(params);
  }

  /** `fileEncryptor`, fetching the message's conversation key through the hook on a cold cache. */
  async fileEncryptorAsync(params) {
    if (!params?.conversationKey && !params?.conversationKeyVersion && params?.eventB64) {
      await this.#ensureConversationKeyForEvent(params.eventB64);
    }
    return this.fileEncryptor(params);
  }

  /** `prepareGroupLeave`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupLeaveAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupLeave(params);
  }

  /** `prepareGroupTitleChange`, fetching the group's latest key and missing sender public keys through the hooks. */
  async prepareGroupTitleChangeAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      await this.#ensureConversationKey(params?.conversationId ?? "", params?.senderId);
    }
    return this.prepareGroupTitleChange(params);
  }

  /** `prepareGroupDescriptionChange`, fetching the group's latest key and missing sender public keys through the hooks. */
  async prepareGroupDescriptionChangeAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    if (!params?.conversationKey && !params?.conversationKeyVersion) {
      await this.#ensureConversationKey(params?.conversationId ?? "", params?.senderId);
    }
    return this.prepareGroupDescriptionChange(params);
  }

  /** `prepareGroupAvatarChange`, fetching the group's latest key and missing sender public keys through the hooks. */
  async prepareGroupAvatarChangeAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    if (!params?.conversationKeyVersion) {
      await this.#ensureConversationKey(params?.conversationId ?? "", params?.senderId);
    }
    return this.prepareGroupAvatarChange(params);
  }

  /** `prepareGroupAdminsAdd`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupAdminsAddAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupAdminsAdd(params);
  }

  /** `prepareGroupAdminsRemove`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupAdminsRemoveAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupAdminsRemove(params);
  }

  /** `prepareGroupInviteEnable`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupInviteEnableAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupInviteEnable(params);
  }

  /** `prepareGroupInviteDisable`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupInviteDisableAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupInviteDisable(params);
  }

  /** `prepareGroupJoinRequest`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupJoinRequestAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupJoinRequest(params);
  }

  /** `prepareGroupJoinReject`, fetching missing sender public keys through `resolvePublicKeys` in connected-app mode. */
  async prepareGroupJoinRejectAsync(params) {
    await this.#resolvePublicKeysForSend(params?.conversationId, null, params?.senderId);
    return this.prepareGroupJoinReject(params);
  }

  /**
   * `decryptEvents`, fetching missing public keys (`resolvePublicKeys`) and
   * missing conversation keys (`resolveConversationKeys`) through the hooks
   * and retrying decryption (up to two passes). What a hook throws rejects
   * the promise.
   */
  async decryptEventsAsync(params) {
    let result = this.#inner.decryptEvents(params);

    const resolvePublicKeys = this.#resolvePublicKeys;
    const resolveConversationKeys = this.#resolveConversationKeys;

    for (let pass = 0; pass < 2; pass++) {
      let fetchedAny = false;

      if (resolvePublicKeys && passesNone(params.signingKeys)) {
        const missing = this.#inner.missingPublicKeys(result);
        if (missing.length > 0) {
          this.#inner.addPublicKeys(await resolvePublicKeys(missing));
          fetchedAny = true;
        }
      }

      if (resolveConversationKeys && Array.isArray(params?.events) && params.events.length > 0) {
        const missingCkeys = this.#inner.missingConversationKeysInEvents(params.events);
        for (const [convId, versions] of Object.entries(missingCkeys)) {
          const response = await resolveConversationKeys(convId, versions);
          const records = Array.isArray(response)
            ? response
            : response && Array.isArray(response.data)
              ? response.data
              : [];
          if (records.length > 0) {
            await this.#resolveSignerPublicKeysForRecords(records);
            try {
              this.#inner.addConversationKeys(records);
              fetchedAny = true;
            } catch {
              // Invalid/unverified fetched records for one conversation stay uncached
              // without poisoning other conversations in the batch.
            }
          }
        }
      }

      if (!fetchedAny) break;
      result = this.#inner.decryptEvents(params);
    }

    return result;
  }

  /**
   * Before the prepare call `call` runs with `params`: when a hook is set,
   * fetch through the hook any public keys the call is missing and add them.
   */
  async #resolvePublicKeysFor(call, params) {
    const resolvePublicKeys = this.#resolvePublicKeys;
    if (!resolvePublicKeys) return;
    const missing = this.#inner.missingPublicKeysFor(call, params);
    if (missing.length > 0) this.#inner.addPublicKeys(await resolvePublicKeys(missing));
  }

  /** `prepareConversationKeyChange`, fetching the public keys it is missing through the hook. */
  async prepareConversationKeyChangeAsync(params) {
    await this.#resolvePublicKeysFor("conversationKeyChange", params);
    return this.prepareConversationKeyChange(params);
  }

  /** `prepareGroupCreate`, fetching the public keys it is missing through the hook. */
  async prepareGroupCreateAsync(params) {
    await this.#resolvePublicKeysFor("groupCreate", params);
    return this.prepareGroupCreate(params);
  }

  /** `prepareGroupMembersChange`, fetching the public keys it is missing through the hook. */
  async prepareGroupMembersChangeAsync(params) {
    await this.#resolvePublicKeysFor("groupMembersChange", params);
    return this.prepareGroupMembersChange(params);
  }

  /** `prepareGroupMembersRemove`, fetching the public keys it is missing through the hook. */
  async prepareGroupMembersRemoveAsync(params) {
    await this.#resolvePublicKeysFor("groupMembersRemove", params);
    return this.prepareGroupMembersRemove(params);
  }

  /**
   * Release the WASM-side crypto engine: clears key material (`lock()`) and
   * frees the underlying WASM object. The instance must not be used
   * afterwards. When reusing the instance, `lock()` alone suffices for key
   * hygiene.
   */
  free() {
    this.#inner.lock();
    this.#inner.free();
  }
}

// Feature switches (GET /2/chat/features). A chat reads them when it is
// created and when its identity is set, and again while it lives: the wasm
// core decides what to fetch, when to fetch it again and what an answer
// means, and this module performs each GET. Nothing here is API.

/** Start the reads of `wasmChat`'s feature switches for its identity. */
function startFeatureFetch(wasmChat) {
  __featureSetApiBaseUrl(environmentApiBaseUrl());
  performFeatureFetch(wasmChat.__featureStart());
}

/**
 * The CHAT_XDK_API_BASE_URL environment variable, where the runtime has a
 * process environment and lets this module read it. The wasm core has no
 * environment, so it takes the variable from here.
 */
function environmentApiBaseUrl() {
  try {
    const base = globalThis.process?.env?.CHAT_XDK_API_BASE_URL;
    return typeof base === "string" ? base : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Perform `request`, a GET the core hands out, after its delay, then the
 * refresh or retry its result returns, until none does.
 */
function performFeatureFetch(request) {
  if (request === undefined) return;
  delay(request.delayMs)
    .then(() => getFeatures(request.url, request.timeoutMs, request.maxBytes))
    .then(({ status, body }) => performFeatureFetch(__featureComplete(request.id, status, body)));
}

/** In Node, keep a timer from holding the process open. */
function unrefTimer(timer) {
  timer?.unref?.();
  return timer;
}

/** Resolve after `ms`, on a timer that never keeps Node running. */
function delay(ms) {
  return ms > 0 ? new Promise((resolve) => unrefTimer(setTimeout(resolve, ms))) : Promise.resolve();
}

const NO_RESPONSE = { status: 0, body: new Uint8Array(0) };

/**
 * GET `url` within `timeoutMs`: its status and body, read to its end or to
 * one byte past `maxBytes`. Status 0 when no complete response arrived.
 */
function getFeatures(url, timeoutMs, maxBytes) {
  const http = nodeHttpModule(url);
  return http ? getWithNode(http, url, timeoutMs, maxBytes) : getWithFetch(url, timeoutMs, maxBytes);
}

/**
 * Node's own http or https module for `url`, when the runtime hands out
 * builtins without an import (Node 20.16 and later), so bundlers for browsers
 * never see one; undefined anywhere else.
 */
function nodeHttpModule(url) {
  const getBuiltin = globalThis.process?.getBuiltinModule;
  if (typeof getBuiltin !== "function") return undefined;
  try {
    return getBuiltin(new URL(url).protocol === "http:" ? "node:http" : "node:https");
  } catch {
    return undefined;
  }
}

/**
 * GET `url` with Node's http module. Its socket and timer are unref'd, so a
 * request in flight never keeps the process alive.
 */
function getWithNode(http, url, timeoutMs, maxBytes) {
  return new Promise((resolve) => {
    let settled = false;
    let req = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req?.destroy();
      resolve(result);
    };
    const timer = unrefTimer(setTimeout(() => finish(NO_RESPONSE), timeoutMs));
    try {
      req = http.get(url, { headers: { Accept: "application/json" } }, (response) => {
        const chunks = [];
        let size = 0;
        const done = () =>
          finish({ status: response.statusCode, body: new Uint8Array(globalThis.Buffer.concat(chunks)) });
        response.on("data", (chunk) => {
          if (settled) return;
          chunks.push(chunk.subarray(0, maxBytes + 1 - size));
          size += chunk.length;
          if (size > maxBytes) done();
        });
        response.on("end", done);
        response.on("error", () => finish(NO_RESPONSE));
      });
      req.on("socket", (socket) => socket.unref());
      req.on("error", () => finish(NO_RESPONSE));
    } catch {
      finish(NO_RESPONSE);
    }
  });
}

/**
 * GET `url` with `fetch`: the browser's, or Node's where its http module is
 * out of reach. The timeout covers reading the body too.
 */
async function getWithFetch(url, timeoutMs, maxBytes) {
  const request = new AbortController();
  const timer = unrefTimer(setTimeout(() => request.abort(), timeoutMs));
  try {
    // The read is anonymous: it sends no cookies, and it follows no redirect,
    // so a 3xx answer fails the read rather than reaching another URL.
    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      credentials: "omit",
      redirect: "error",
      signal: request.signal,
    });
    const body = await readCappedBody(response, maxBytes);
    return body ? { status: response.status, body } : NO_RESPONSE;
  } catch {
    return NO_RESPONSE;
  } finally {
    clearTimeout(timer);
    request.abort();
  }
}

/**
 * The body, read to its end or to one byte past `maxBytes`, or null when
 * the runtime cannot stream it: reading it whole could take any size.
 */
async function readCappedBody(response, maxBytes) {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body?.getReader?.();
  if (!reader) return null;
  const chunks = [];
  let size = 0;
  while (size <= maxBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
  }
  if (size > maxBytes) reader.cancel().catch(() => {});
  const body = new Uint8Array(Math.min(size, maxBytes + 1));
  let offset = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, body.length - offset);
    body.set(part, offset);
    offset += part.length;
  }
  return body;
}

/**
 * Create a Chat instance, with Juicebox key storage when `getAuthToken` is
 * given.
 *
 * @param {Object} [options] - Configuration options
 * @param {string} [options.juiceboxConfig] - Juicebox configuration JSON from
 *                                            the X API. Omit on first boot —
 *                                            before the first public-key POST
 *                                            the account has no
 *                                            juicebox_config; supply it later
 *                                            via updateConfig()
 * @param {Function} [options.getAuthToken] - Async function to get auth token for a realm,
 *                                            required to use Juicebox
 *                                            Signature: (realmId: string) => Promise<string>
 * @param {Function} [options.resolvePublicKeys] - Hook that fetches users' public keys, as
 *                                                 passed to setResolvePublicKeys()
 *                                                 Signature: (userIds: string[]) => records by
 *                                                 user id, or a Promise of them
 * @returns {Promise<ChatWithJuicebox>} Initialized chat instance
 *
 * @example
 * // First boot — the account has no juicebox_config yet
 * const chat = await createChat({ getAuthToken });
 * const payload = chat.generateKeypairs();
 * // POST payload to /2/users/:id/public_keys (this creates juicebox_config),
 * // then GET it back and store the keys under a PIN:
 * chat.updateConfig(configFromXApi);
 * await chat.setup("2580");
 *
 * // Subsequent sessions — the account is provisioned
 * const chat = await createChat({
 *   juiceboxConfig: configFromXApi,
 *   getAuthToken: async (realmId) => {
 *     const response = await fetch('/api/juicebox/token?realm=' + realmId);
 *     return response.text();
 *   },
 * });
 * await chat.unlock("2580");
 *
 * // No Juicebox, so no juicebox-sdk either: the chat runs the calls that
 * // need no private key, and keeps the keys generateKeypairs() makes for
 * // as long as it lives
 * const chat = await createChat();
 */
export async function createChat(options = {}) {
  return newChat(ChatWithJuicebox, options);
}

/**
 * Create a chat of `ChatClass`, `ChatWithJuicebox` or a subclass that takes
 * the same constructor arguments, from `createChat`'s options.
 */
export async function newChat(ChatClass, options = {}) {
  const { juiceboxConfig, getAuthToken } = options;

  if (
    (getAuthToken !== undefined || juiceboxConfig != null) &&
    typeof getAuthToken !== 'function'
  ) {
    throw new ChatXdkError('invalidInput', 'getAuthToken must be an async function');
  }
  const resolvePublicKeys = publicKeysHook(options.resolvePublicKeys);
  const resolveConversationKeys = conversationKeysHook(options.resolveConversationKeys);

  const wasmModule = await initWasmModule();
  const juicebox = getAuthToken ? await juiceboxRuntime(options, getAuthToken) : null;

  // First boot has no config yet (the account's juicebox_config is created
  // by the public-key POST), so no Juicebox Configuration/Client is built;
  // updateConfig() constructs them once the real config exists. Crypto
  // methods and generateKeypairs need neither. Only an absent config means
  // first boot: the core fails an empty one here with the missing-config
  // error, as every binding's constructor does.
  let juiceboxClient = null;
  let numGuesses;
  if (juiceboxConfig != null) {
    const { sdkConfig, maxGuessCount } = juiceboxClientConfig(juiceboxConfig);
    juiceboxClient = new juicebox.Client(new juicebox.Configuration(sdkConfig), []);
    numGuesses = maxGuessCount;
  }

  const chat = new ChatClass(
    new wasmModule.Chat(),
    juiceboxClient,
    numGuesses,
    juicebox?.Configuration ?? null,
    juicebox?.Client ?? null,
    juicebox?.armAuthTokenHook ?? null,
  );
  if (resolvePublicKeys) chat.setResolvePublicKeys(resolvePublicKeys);
  if (resolveConversationKeys) chat.setResolveConversationKeys(resolveConversationKeys);
  return chat;
}

/**
 * The juicebox-sdk constructors, and the hook that points juicebox-sdk at
 * `getAuthToken`.
 */
async function juiceboxRuntime(options, getAuthToken) {
  // Tests inject stub constructors through the internal `juiceboxModule`
  // option so this flow runs without the juicebox-sdk WASM or network
  // realms; it is not part of the public API.
  let juiceboxModule = options.juiceboxModule;
  if (!juiceboxModule) {
    try {
      juiceboxModule = await loadJuiceboxSdk();
    } catch (e) {
      throw new ChatXdkError(
        "juicebox",
        "Failed to load juicebox-sdk (an optional peer dependency). " +
        "Install it with `npm install juicebox-sdk`, or build it from " +
        "https://github.com/juicebox-systems/juicebox-sdk:\n" +
        "  cd juicebox-sdk/rust/sdk/bridge/wasm && wasm-pack build --target nodejs --out-dir pkg --out-name juicebox-sdk\n" +
        "  npm install /path/to/juicebox-sdk/rust/sdk/bridge/wasm/pkg\n" +
        "Original error: " + e.message
      );
    }
  }
  if (!juiceboxModule.Configuration) {
    throw new ChatXdkError('juicebox', 'juicebox-sdk Configuration export is missing');
  }

  // The juicebox-sdk WASM resolves `JuiceboxGetAuthToken` as a bare-name
  // global on every register/recover/delete call (not just construction).
  // The global is process-wide, so each instance re-arms it with its own
  // token getter immediately before every Juicebox operation; concurrent
  // Juicebox operations across instances are not supported (last-armed wins).
  const authTokenHook = async (realmId) => {
    const realmIdHex =
      typeof realmId === "string"
        ? realmId
        : Array.from(realmId)
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
    return await getAuthToken(realmIdHex);
  };
  const armAuthTokenHook = () => {
    globalThis.JuiceboxGetAuthToken = authTokenHook;
  };
  armAuthTokenHook();
  return {
    Client: juiceboxModule.Client,
    Configuration: juiceboxModule.Configuration,
    armAuthTokenHook,
  };
}

// Re-export utility functions.
export {
  encryptedFileSize,
  bytesToBase64,
  base64ToBytes,
  bytesToHex,
  hexToBytes,
  detectMimeType,
  detectImageDimensions,
} from './pkg/chat_xdk_wasm.js';
