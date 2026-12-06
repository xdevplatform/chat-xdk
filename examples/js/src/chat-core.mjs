/**
 * Crypto core for the JavaScript/WASM chat-xdk example.
 *
 * A thin wrapper around the chat-xdk WASM binding's server package, whose
 * chat imports and exports the bot's raw key blob. Everything that touches the
 * SDK lives here so it can be unit-tested directly (see
 * test/chat-core.test.mjs). The four core feature touchpoints are all here:
 *
 *   - key management     -> loadKeys / generateAndRegister / setIdentity
 *   - conversation keys  -> prepareConversationKeyChangeAsync / setCacheKeys
 *   - message encryption -> encryptReply / encryptReaction, then encryptMedia for files
 *   - event decryption   -> decryptBatchAsync (decryptEventsAsync), decryptBatch
 *                           (decryptEvents) and decryptOne (decryptEvent)
 *
 * The session model: identity (setIdentity), the fetch of other users'
 * public keys (fetchPublicKeysWith), and the conversation-key cache
 * (setCacheKeys) are set once, so the per-message calls need only the
 * conversation id and text.
 */
import {
  base64ToBytes,
  bytesToBase64,
  createChat,
  encryptedFileSize,
} from "../../../crates/wasm/js-server/index.js";

/** Concatenate Uint8Array chunks into one buffer. */
function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export class ChatCore {
  #chat;
  signingKeyVersion = null;

  constructor(chat) {
    this.#chat = chat;
  }

  /**
   * Async factory. The keys live in a local blob rather than Juicebox, so the
   * chat is created without getAuthToken. `options` are `createChat`'s: a
   * process with several signed-in users passes each chat the same
   * `resolvePublicKeys` (see multi-user.mjs).
   */
  static async create(options = {}) {
    return new ChatCore(await createChat(options));
  }

  /** The size of a file once encrypted: the size its upload declares. */
  static encryptedFileSize(plaintextSize) {
    return encryptedFileSize(plaintextSize);
  }

  // -- Key management -------------------------------------------------------

  /**
   * Import an existing base64 private-key blob (identity[+signing]) registered
   * under signingKeyVersion, the public_key_version the X API returned.
   */
  loadKeys(privateKeysB64, signingKeyVersion) {
    const bytes = base64ToBytes(privateKeysB64);
    if (!bytes) throw new Error("invalid base64 private keys");
    this.#chat.importKeys({ keys: bytes, signingKeyVersion: signingKeyVersion });
    this.signingKeyVersion = signingKeyVersion;
  }

  /** Generate a fresh identity; returns the registration payload + private blob. */
  generateAndRegister() {
    const payload = this.#chat.generateKeypairs();
    const exported = this.#chat.exportKeys();
    return { registration: payload, privateKeysB64: bytesToBase64(exported) };
  }

  publicKeys() {
    return this.#chat.getPublicKeys();
  }

  // -- Session --------------------------------------------------------------

  /**
   * Set the session identity once; every encrypt/prepare call afterwards
   * resolves its sender id and signing-key version from it.
   */
  setIdentity(userId) {
    if (!this.signingKeyVersion) {
      throw new Error(
        "signing key version unknown: pass loadKeys the public_key_version " +
          "the X API returned when the keys were registered",
      );
    }
    this.#chat.setIdentity({ userId: userId, signingKeyVersion: this.signingKeyVersion });
  }

  /**
   * Have the SDK fetch the public keys it lacks with `getPublicKeys`, which
   * resolves to one user's records as GET /2/users/{id}/public_keys returns
   * them.
   *
   * This sets the SDK's public-keys hook. `decryptBatchAsync` then fetches
   * the signing keys a page's events name and the SDK does not hold, those
   * of the members who made its key changes as well as those of the senders
   * of its messages, and decrypts the page once more. The prepare calls that
   * make a conversation key fetch their members' identity keys when they are
   * passed no public keys. The SDK stores what arrives, and waits a minute
   * before it asks again for a key a lookup did not bring. Setting the hook
   * also turns the conversation-key cache on.
   *
   * A user whose fetch fails is logged and left out, so the keys of the
   * other users still arrive.
   */
  fetchPublicKeysWith(getPublicKeys) {
    this.#chat.setResolvePublicKeys(async (userIds) => {
      const records = {};
      for (const userId of userIds) {
        try {
          records[userId] = await getPublicKeys(userId);
        } catch (err) {
          console.warn(`public_keys_fetch_failed user=${userId} err=${err?.message ?? err}`);
        }
      }
      return records;
    });
  }

  /**
   * Set the SDK's public-keys hook to `resolvePublicKeys` as it is: a
   * function that takes user ids and resolves to each user's records, by
   * user id. A process with several signed-in users gives every chat the
   * same function, so they share its lookups (see multi-user.mjs).
   */
  resolvePublicKeysWith(resolvePublicKeys) {
    this.#chat.setResolvePublicKeys(resolvePublicKeys);
  }

  /**
   * Have the SDK fetch conversation keys on a cold cache (or missing keys
   * during `decryptBatchAsync` / `recoverSendAsync`) using `getConversationKeys`,
   * which takes `(conversationId, keyVersions)` and resolves to the `data`
   * array of `GET /2/chat/conversations/{id}/keys`.
   *
   * The SDK passes `conversationId` in REST form (`A-B` for 1:1, `g…` for
   * groups) so `getConversationKeys` can interpolate it straight into the URL
   * path; signing and the key cache stay on canonical `A:B`.
   */
  fetchConversationKeysWith(getConversationKeys) {
    this.#chat.setResolveConversationKeys((conversationId, keyVersions) =>
      getConversationKeys(conversationId, keyVersions),
    );
  }

  /**
   * Recover from a send problem (`conversationKeyOutOfDate` or
   * `recipientKeyChanged`) using the registered conversation-key and
   * public-key hooks.
   */
  recoverSendAsync({ conversationId, problem, memberIds }) {
    return this.#chat.recoverSendAsync({ conversationId, problem, memberIds });
  }

  /**
   * Store the participants' signing keys by hand; decrypt calls that omit
   * their signingKeys argument verify against this store. Each call replaces
   * every stored key, the ones a public-keys hook fetched included, so a
   * chat with a hook adds keys with the SDK's addSigningKeys or
   * addPublicKeys instead.
   */
  setSigningKeys(signingKeys) {
    this.#chat.setSigningKeys(signingKeys);
  }

  /**
   * Opt in to the conversation-key cache: the decrypt calls cache each
   * conversation's verified key, and encrypt calls that omit the key pair
   * resolve it from the cache.
   */
  setCacheKeys(enabled) {
    this.#chat.setCacheKeys(enabled);
  }

  // -- Conversation keys ----------------------------------------------------

  /**
   * Generate, encrypt, and sign a conversation-key change. Resolves to the
   * prepared change.
   *
   * `publicKeys` is `[{ userId, identityPublicKey, publicKeyVersion }, ...]`.
   * With them, omit `conversationId` for a one-to-one to derive it; pass it
   * for a group.
   *
   * Without `publicKeys` the SDK encrypts the key to the public keys it
   * holds, fetching the ones it lacks: those of the two users of a
   * one-to-one, which `conversationId` names (the other user's id is
   * enough), or those of `memberIds` for a group.
   */
  prepareConversationKeyChangeAsync({ publicKeys, conversationId, memberIds }) {
    return this.#chat.prepareConversationKeyChangeAsync({ publicKeys, conversationId, memberIds });
  }

  /** ECIES-decrypt one conversation key -> raw 32-byte Uint8Array. */
  decryptConversationKey(encryptedKeyB64) {
    return this.#chat.decryptConversationKey(encryptedKeyB64);
  }

  // -- Decryption -----------------------------------------------------------

  /**
   * Batch path for a page of events from the X API, its key changes and its
   * data events together. Resolves to the batch result.
   *
   * The SDK verifies with the public keys it holds. When the page names
   * signing keys it lacks, it fetches those users' keys through
   * `fetchPublicKeysWith`, stores them, and decrypts the page once more.
   * Each verified key change feeds the key cache, and each decrypted event
   * comes with the raw event it was decrypted from (`originalB64`).
   */
  decryptBatchAsync(eventsB64) {
    return this.#chat.decryptEventsAsync({ events: eventsB64 });
  }

  /**
   * Batch path without the fetch: verifies with `signingKeys`, or with the
   * stored keys when they are omitted.
   */
  decryptBatch(eventsB64, signingKeys) {
    return this.#chat.decryptEvents({ events: eventsB64, signingKeys });
  }

  /**
   * Single-event path. With the session set up, both key arguments can be
   * omitted: an empty key map resolves from the cache and signing keys from
   * the store.
   */
  decryptOne(eventB64, conversationKeys = {}, signingKeys) {
    return this.#chat.decryptEvent({ eventB64, conversationKeys, signingKeys });
  }

  // -- Message encryption ---------------------------------------------------

  /**
   * Encrypt + sign a message; returns fields ready for the X API send.
   * With `replyToEvent` (the base64 raw event being answered) the SDK builds
   * a *threaded* reply and derives the preview from the signed original;
   * without it this sends a fresh message. The conversation key pair is
   * optional once the cache is enabled. `entities` are `[start, end, type]`
   * byte ranges; `attachments` are attachment descriptors, each file naming
   * the media hash key its upload started with; `quickReply` offers
   * selectable options or answers them; `ttlMsec` makes the message
   * disappear after the given lifetime. `replyToAttachmentId` replies to one
   * attachment of `replyToEvent`, such as one photo of an album: its
   * `attachmentId`, which the preview quotes alone.
   *
   * The result also carries `event_b64`, the outgoing message as an event:
   * it is not sent, but `encryptMedia` takes it to encrypt the message's
   * files.
   */
  encryptReply({
    conversationId,
    text,
    conversationKey,
    conversationKeyVersion,
    replyToEvent,
    replyToAttachmentId,
    entities,
    attachments,
    quickReply,
    ttlMsec,
    connectedApp,
  }) {
    const params = {
      conversationId,
      text,
      conversationKey,
      conversationKeyVersion,
      entities,
      attachments,
      quickReply,
      ttlMsec,
      connectedApp,
    };
    const payload =
      replyToEvent || replyToAttachmentId
        ? this.#chat.encryptReply({ ...params, replyToEvent, replyToAttachmentId })
        : this.#chat.encryptMessage(params);
    return {
      // The SDK generates the message id and returns it in the payload.
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
      event_b64: payload.eventB64,
    };
  }

  /**
   * Async version of `encryptReply`: awaits `resolveConversationKeys` on a
   * cold cache before encrypting when no explicit conversation key is passed.
   */
  async encryptReplyAsync({
    conversationId,
    text,
    conversationKey,
    conversationKeyVersion,
    replyToEvent,
    replyToSequenceId,
    replyToAttachmentId,
    entities,
    attachments,
    quickReply,
    ttlMsec,
    connectedApp,
  }) {
    const params = {
      conversationId,
      text,
      conversationKey,
      conversationKeyVersion,
      entities,
      attachments,
      quickReply,
      ttlMsec,
      connectedApp,
    };
    const payload =
      replyToEvent || replyToSequenceId || replyToAttachmentId
        ? await this.#chat.encryptReplyAsync({
            ...params,
            replyToEvent,
            replyToSequenceId,
            replyToAttachmentId,
          })
        : await this.#chat.encryptMessageAsync(params);
    return {
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
      event_b64: payload.eventB64,
    };
  }

  /**
   * Async version of `encryptForward`: awaits `resolveConversationKeys` on a
   * cold cache before encrypting when no explicit conversation key is passed.
   */
  async encryptForwardAsync({
    conversationId,
    forwardedText,
    forwardedEntities,
    text,
    entities,
    attachments,
    conversationKey,
    conversationKeyVersion,
    connectedApp,
  }) {
    const payload = await this.#chat.encryptForwardAsync({
      conversationId,
      forwardedText,
      forwardedEntities,
      text,
      entities,
      attachments,
      conversationKey,
      conversationKeyVersion,
      connectedApp,
    });
    return {
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
      event_b64: payload.eventB64,
    };
  }

  /**
   * Async version of `prepareGroupTitleChange`: awaits `resolveConversationKeys`
   * on a cold cache when no explicit conversation key is passed.
   */
  prepareGroupTitleChangeAsync({
    conversationId,
    title,
    conversationKey,
    conversationKeyVersion,
  }) {
    return this.#chat.prepareGroupTitleChangeAsync({
      conversationId,
      newTitle: title,
      conversationKey,
      conversationKeyVersion,
    });
  }

  /**
   * Encrypt + sign a forward of an existing message, as the X apps' forward
   * sheet sends it. `forwardedText` is the full text of the message being
   * forwarded (empty for one with only attachments) and `forwardedEntities`
   * its entities; `text` is an optional comment with its own `entities`;
   * `attachments` are the original's attachments, each file uploaded again to
   * this conversation. The original travels as the message's
   * `forwardedMessage`, the comment as its text, and the message is marked as
   * sent from the forward sheet. The conversation key pair is optional once
   * the cache is enabled.
   */
  encryptForward({
    conversationId,
    forwardedText,
    forwardedEntities,
    text,
    entities,
    attachments,
    conversationKey,
    conversationKeyVersion,
  }) {
    const payload = this.#chat.encryptForward({
      conversationId,
      forwardedText,
      forwardedEntities,
      text,
      entities,
      attachments,
      conversationKey,
      conversationKeyVersion,
    });
    return {
      // The SDK generates the message id and returns it in the payload.
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
      event_b64: payload.eventB64,
    };
  }

  /**
   * Encrypt + sign a reaction add/remove. `targetEvent` is the base64 raw
   * event being reacted to; the conversation id and target sequence id are
   * derived from it. `targetAttachmentId` reacts to one attachment of
   * `targetEvent`, such as one photo of an album: its `attachmentId`, which
   * the SDK checks against the decrypted event. Remove the reaction with the
   * same `targetAttachmentId`. The result also carries `event_b64`, the
   * reaction as an event.
   */
  encryptReaction({ add, targetEvent, targetAttachmentId, emoji, conversationKey, conversationKeyVersion }) {
    const params = { emoji, targetEvent, targetAttachmentId, conversationKey, conversationKeyVersion };
    const payload = add
      ? this.#chat.encryptAddReaction(params)
      : this.#chat.encryptRemoveReaction(params);
    return {
      // The SDK generates the message id and returns it in the payload.
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
      event_b64: payload.eventB64,
    };
  }

  /**
   * Encrypt + sign a message edit. `targetEvent` is the base64 raw event of
   * the message being edited; the conversation id and target sequence id are
   * derived from it.
   */
  encryptEdit({ targetEvent, updatedText, entities, conversationKey, conversationKeyVersion }) {
    const payload = this.#chat.encryptEdit({
      targetEvent,
      updatedText,
      entities,
      conversationKey,
      conversationKeyVersion,
    });
    return {
      // The SDK generates the message id and returns it in the payload.
      message_id: payload.messageId,
      encoded_message_create_event: payload.encodedMessageCreateEvent,
      encoded_message_event_signature: payload.encodedMessageEventSignature,
      xdk_version: payload.xdkVersion,
    };
  }

  /**
   * Sign a read receipt. Pass `connectedApp` when signing on behalf of a
   * business account with the app owner's identity key.
   */
  prepareMarkConversationRead({ conversationId, seenUntilSequenceId, seenAtMsec, connectedApp }) {
    return this.#chat.prepareMarkConversationRead({
      conversationId,
      seenUntilSequenceId,
      seenAtMsec,
      connectedApp,
    });
  }

  /**
   * Sign a message delete. Returns a `PreparedAction` whose `actionSignatures`
   * (one entry) the delete request takes as they are.
   */
  prepareMessageDelete({ conversationId, sequenceIds, deleteForAll }) {
    return this.#chat.prepareMessageDelete({ conversationId, sequenceIds, deleteForAll });
  }

  /**
   * Sign archiving (`archived: true`) or unarchiving (`false`) a
   * conversation, group or one-to-one. Returns a `PreparedAction` whose
   * `actionSignatures` (one entry) go on POST
   * /2/chat/conversations/{id}/archive to archive, or on DELETE of the same
   * path to unarchive.
   */
  prepareConversationArchive({ conversationId, archived }) {
    return this.#chat.prepareConversationArchive({ conversationId, archived });
  }

  /**
   * Sign muting (`muted` true) or unmuting (false) a conversation, group or
   * one-to-one, for this bot alone. The event is signed in the bot's own
   * `{userId}:{userId}` conversation and names `conversationId` in canonical
   * colon form; send the returned `PreparedAction`'s `actionSignatures` with
   * a mute or unmute request that names the conversation in that same form.
   */
  prepareConversationMute({ conversationId, muted }) {
    return this.#chat.prepareConversationMute({ conversationId, muted });
  }

  // -- Group management ------------------------------------------------------

  /**
   * Prepare a group creation: fresh key + the two required signatures. A
   * plaintext `title` is encrypted under the new key; send the result's
   * `encryptedTitle` as the request's group_name. Without `publicKeys` the
   * SDK encrypts the key to the public keys it holds for the members and
   * admins, fetching the ones it lacks.
   */
  prepareGroupCreateAsync({ publicKeys, conversationId, memberIds, adminIds, title }) {
    return this.#chat.prepareGroupCreateAsync({
      publicKeys,
      conversationId,
      memberIds,
      adminIds,
      title,
    });
  }

  /**
   * Prepare a member add: rotated key + the two required signatures. Without
   * `publicKeys` the SDK encrypts the key to the public keys it holds for
   * the current and the new members, fetching the ones it lacks.
   */
  prepareGroupMembersChangeAsync({
    publicKeys,
    conversationId,
    newMemberIds,
    currentMemberIds,
    currentAdminIds,
  }) {
    return this.#chat.prepareGroupMembersChangeAsync({
      publicKeys,
      conversationId,
      newMemberIds,
      currentMemberIds,
      currentAdminIds,
      currentPendingMemberIds: [],
    });
  }

  /**
   * Prepare a member removal that rotates the key for who stays.
   * `publicKeys` are the identity keys of the members who remain. Without
   * them, name those members in `remainingMemberIds`: the SDK encrypts the
   * key to the public keys it holds for them, fetching the ones it lacks.
   */
  prepareGroupMembersRemoveAsync({ publicKeys, conversationId, userIds, remainingMemberIds }) {
    return this.#chat.prepareGroupMembersRemoveAsync({
      publicKeys,
      conversationId,
      userIds,
      remainingMemberIds,
    });
  }

  // -- Media files ------------------------------------------------------------

  static MEDIA_CHUNK = 1024 * 1024;

  /**
   * Encrypt a media file of an outgoing message with the incremental API.
   *
   * `eventB64` is the `event_b64` that `encryptReply` returned for the
   * message, `conversationKey` and `conversationKeyVersion` the key the
   * message was encrypted under, and `mediaHashKey` the hash key the file's
   * upload started with, as listed in the message's attachments; the SDK
   * encrypts the file under that attachment's key. Feeding fixed-size chunks
   * through `push` keeps memory bounded no matter how large the file is (the
   * WASM heap cannot hold large files whole); `finish` emits the final frame
   * that seals the file — decryption fails without it.
   */
  encryptMedia(plaintext, eventB64, conversationKey, conversationKeyVersion, mediaHashKey) {
    const enc = this.#chat.fileEncryptor({ eventB64, conversationKey, conversationKeyVersion, mediaHashKey });
    const parts = [];
    // A throw from push would otherwise leak the encryptor's live key state
    // in WASM memory; free() reclaims it. finish() consumes the
    // encryptor even when it fails, so it needs no explicit cleanup (and
    // free() after it would hit an already-null pointer).
    try {
      for (let offset = 0; offset < plaintext.length; offset += ChatCore.MEDIA_CHUNK) {
        parts.push(enc.push(plaintext.subarray(offset, offset + ChatCore.MEDIA_CHUNK)));
      }
    } catch (e) {
      enc.free();
      throw e;
    }
    parts.push(enc.finish());
    return concatBytes(parts);
  }

  /**
   * Decrypt a downloaded media file with the incremental API.
   *
   * `eventB64` is the raw event of the message that carries the media and
   * `conversationKeys` its conversation's key map, as passed to `decryptOne`;
   * the SDK finds `mediaHashKey` in the event and derives that file's key.
   * `finish` throws if the file was truncated, so bytes from `push` must not
   * be treated as complete until it succeeds.
   */
  decryptMedia(ciphertext, eventB64, conversationKeys, mediaHashKey) {
    const dec = this.#chat.fileDecryptor({ eventB64, conversationKeys, mediaHashKey });
    const parts = [];
    // As in encryptMedia: free() the decryptor if push throws mid-file;
    // finish() consumes it even when it fails.
    try {
      for (let offset = 0; offset < ciphertext.length; offset += ChatCore.MEDIA_CHUNK) {
        parts.push(dec.push(ciphertext.subarray(offset, offset + ChatCore.MEDIA_CHUNK)));
      }
    } catch (e) {
      dec.free();
      throw e;
    }
    parts.push(dec.finish());
    return concatBytes(parts);
  }

  // -- Group metadata ---------------------------------------------------------

  /**
   * Prepare a group title change: the SDK encrypts the plaintext title under
   * the conversation key and signs it. Send `encryptedValue` as the group's
   * name and `actionSignatures` on the request.
   */
  prepareGroupTitleChange({ conversationId, title, conversationKey, conversationKeyVersion }) {
    return this.#chat.prepareGroupTitleChange({
      conversationId,
      newTitle: title,
      conversationKey,
      conversationKeyVersion,
    });
  }

  /** Decrypt a group title or description the X API returns. */
  decrypt(ciphertextB64, conversationKey) {
    return this.#chat.decrypt(ciphertextB64, conversationKey);
  }

  /**
   * Clear the keys from memory and release the chat, when its user signs
   * out. The core must not be used afterwards.
   */
  close() {
    this.#chat.free();
  }
}

/** Pull the plain text out of a decrypted Message event, or null. */
export function messageText(event) {
  if (!event || event.type !== "message") return null;
  return event.content?.text ?? null;
}

/**
 * Map a prepared conversation change into the X API request shape.
 *
 * Works for 1:1 key changes (one signature, plus `connectedAppConversationKeys`
 * when a non-self 1:1 participant has verified connected apps) and group create
 * / member add (two signatures; groups never emit connected-app key copies).
 */
export function prepToRequest(prep) {
  return {
    conversationKeyVersion: prep.conversationKeyVersion,
    conversationParticipantKeys: prep.conversationParticipantKeys,
    ...(prep.connectedAppConversationKeys?.length
      ? { connectedAppConversationKeys: prep.connectedAppConversationKeys }
      : {}),
    actionSignatures: prep.actionSignatures,
  };
}

/**
 * Map a rotating member removal into the members/remove request.
 *
 * Both signatures go in `actionSignatures`. The new key version and the
 * participant keys for the members who stay go in `groupKeyRotationData`
 * (`group_key_rotation_data` on the wire).
 */
export function removalToRequest(userIds, prep) {
  return {
    userIds,
    actionSignatures: prep.actionSignatures,
    groupKeyRotationData: {
      conversationKeyVersion: prep.conversationKeyVersion,
      conversationParticipantKeys: prep.conversationParticipantKeys,
    },
  };
}
