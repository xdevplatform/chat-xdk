// Package main — crypto core for the Go chat-xdk example bot.
//
// ChatCore is a thin, network-free wrapper around the chatxdk binding.
// Everything that touches the SDK lives here so it can be unit-tested directly
// (see chatcore_test.go). The four core feature touchpoints are all here:
//
//   - key management     -> LoadKeys / GenerateAndRegister / SetIdentity
//   - conversation keys  -> PrepareConversationKeyChange / DecryptConversationKey
//     (plus the SDK's opt-in key cache, enabled in NewChatCore)
//   - message encryption -> EncryptReply, then EncryptMedia for its files
//   - event decryption   -> DecryptBatch (DecryptEvents) and DecryptOne (DecryptEvent)
//
// Other users' public keys reach the SDK through one hook,
// FetchPublicKeysWith: the SDK calls it for the keys a decrypt or a key
// change lacks, and stores what it returns.
package main

import (
	"encoding/base64"
	"errors"
	"log"

	"github.com/xdevplatform/chat-xdk/go/chatxdk"
)

// ChatCore wraps a single unlocked chatxdk.Chat for one bot identity.
type ChatCore struct {
	chat              *chatxdk.Chat
	SigningKeyVersion string
}

// NewChatCore creates an empty (locked) core with the SDK's conversation-key
// cache enabled, so encrypt calls resolve the key from the key-change events
// it has decrypted instead of the caller threading it through.
func NewChatCore() *ChatCore {
	chat := chatxdk.New()
	chat.SetCacheKeys(true)
	return &ChatCore{chat: chat}
}

// Close releases native resources.
func (c *ChatCore) Close() { c.chat.Close() }

// -- Key management ---------------------------------------------------------

// LoadKeys imports an existing base64 private-key blob (identity[+signing])
// registered under signingKeyVersion.
func (c *ChatCore) LoadKeys(privateKeysB64, signingKeyVersion string) error {
	keys, err := base64.StdEncoding.DecodeString(privateKeysB64)
	if err != nil {
		return err
	}
	if err := c.chat.ImportKeys(chatxdk.ImportKeysParams{Keys: keys, SigningKeyVersion: signingKeyVersion}); err != nil {
		return err
	}
	c.SigningKeyVersion = signingKeyVersion
	return nil
}

// SetIdentity sets the session identity once the bot's user id is known;
// every encrypt/prepare call after this resolves its sender from the session
// instead of taking it as an argument.
func (c *ChatCore) SetIdentity(userID string) error {
	if c.SigningKeyVersion == "" {
		return errors.New("signing key version unknown: pass LoadKeys the public_key_version " +
			"the X API returned when the keys were registered")
	}
	return c.chat.SetIdentity(chatxdk.SetIdentityParams{UserID: userID, SigningKeyVersion: c.SigningKeyVersion})
}

// FetchPublicKeysWith has the SDK fetch the public keys it lacks with fetch,
// which returns one user's records from GET /2/users/{id}/public_keys.
//
// This sets the SDK's public-key hook. DecryptBatch then fetches the signing
// keys a page's events name and the SDK does not hold, those of the members
// who made its key changes as well as those of the senders of its messages,
// and decrypts the page once more. The prepare calls that make a
// conversation key fetch their members' identity keys when they are passed
// no public keys. The SDK stores what arrives, and waits a minute before it
// asks again for a key a lookup did not bring.
//
// A user whose fetch fails is logged and left out, so the keys of the other
// users still arrive.
func (c *ChatCore) FetchPublicKeysWith(fetch func(userID string) ([]chatxdk.PublicKeyRecord, error)) {
	c.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]chatxdk.PublicKeyRecord, error) {
		records := make(map[string][]chatxdk.PublicKeyRecord, len(userIDs))
		for _, userID := range userIDs {
			found, err := fetch(userID)
			if err != nil {
				log.Printf("public_keys_fetch_failed user=%s err=%v", userID, err)
				continue
			}
			records[userID] = found
		}
		return records, nil
	})
}

// ResolvePublicKeysWith sets the SDK's public-key hook to resolve as it is:
// a function that takes user ids and returns each user's records, by user
// id. A process with several signed-in users gives every chat the same
// function, so they share its lookups (see multiuser.go).
func (c *ChatCore) ResolvePublicKeysWith(resolve func(userIDs []string) (map[string][]chatxdk.PublicKeyRecord, error)) {
	c.chat.SetResolvePublicKeys(resolve)
}

// FetchConversationKeysWith sets the SDK's conversation-keys hook to fetch,
// which receives the REST conversation id (A-B for 1:1, g… for groups) ready
// to interpolate directly into GET /2/chat/conversations/{id}/keys. Signing and
// the key cache stay on canonical A:B.
func (c *ChatCore) FetchConversationKeysWith(
	fetch func(conversationID string, keyVersions []string) ([]chatxdk.ConversationKeyRecord, error),
) {
	c.chat.SetResolveConversationKeys(fetch)
}

// SetCacheKeys enables or disables the opt-in conversation-key cache.
func (c *ChatCore) SetCacheKeys(enabled bool) {
	c.chat.SetCacheKeys(enabled)
}

// RecoverSend recovers from a send problem through the registered hooks.
func (c *ChatCore) RecoverSend(conversationID string, problem chatxdk.SendProblem, memberIDs []string) (*chatxdk.SendRecovery, error) {
	return c.chat.RecoverSend(chatxdk.RecoverSendParams{
		ConversationID: conversationID,
		Problem:        problem,
		MemberIDs:      memberIDs,
	})
}

// GenerateAndRegister creates a fresh identity. Returns the registration
// payload to POST to the X API plus the exported private blob (base64 for
// persistence; the SDK returns raw bytes).
func (c *ChatCore) GenerateAndRegister() (payload *chatxdk.PublicKeyRegistrationPayload, privateKeysB64 string, err error) {
	payload, err = c.chat.GenerateKeypairs()
	if err != nil {
		return nil, "", err
	}
	privateKeys, err := c.chat.ExportKeys()
	if err != nil {
		return nil, "", err
	}
	return payload, base64.StdEncoding.EncodeToString(privateKeys), nil
}

// PublicKeys returns the loaded identity + signing public keys.
func (c *ChatCore) PublicKeys() (*chatxdk.PublicKeys, error) {
	return c.chat.GetPublicKeys()
}

// -- Conversation keys ------------------------------------------------------

// PrepareConversationKeyChange generates, encrypts, and signs a conversation-key
// change under the session identity. Leave conversationID empty for a
// one-to-one to derive it; pass it for a group.
//
// publicKeys are the participants' identity keys. Pass nil for a one-to-one
// that conversationID names, by its id or by the other user's id alone: the
// SDK reads both users' keys from the public keys it holds, fetching the
// ones it lacks through FetchPublicKeysWith.
func (c *ChatCore) PrepareConversationKeyChange(publicKeys []chatxdk.PublicKeyInput, conversationID string) (*chatxdk.PreparedConversationChange, error) {
	return c.chat.PrepareConversationKeyChange(chatxdk.ConversationKeyChangeParams{
		PublicKeys:     publicKeys,
		ConversationID: conversationID,
	})
}

// DecryptConversationKey ECIES-decrypts one conversation key (base64 in, raw bytes out).
func (c *ChatCore) DecryptConversationKey(encryptedKeyB64 string) ([]byte, error) {
	return c.chat.DecryptConversationKey(encryptedKeyB64)
}

// -- Decryption: the two paths ---------------------------------------------

// DecryptBatch is the batch path: every page of events goes through it, the
// key changes and the data events together. It extracts the conversation
// keys from the KeyChange events, caches those of the key changes that
// verify (for the encrypt calls), and decrypts every event.
//
// Signatures verify with the public keys the SDK holds. The ones the page
// lacks are fetched through FetchPublicKeysWith; the result's
// MissingSigningKeys lists those that did not arrive.
func (c *ChatCore) DecryptBatch(eventsB64 []string) (*chatxdk.DecryptEventsResult, error) {
	return c.chat.DecryptEvents(chatxdk.DecryptEventsParams{Events: eventsB64})
}

// DecryptOne is the single-event path: it decrypts one event. A nil
// conversationKeys takes the keys from the SDK's key cache, and the
// signature verifies with the public keys the SDK holds. This path fetches
// none: an event whose sender's keys the SDK may lack goes through
// DecryptBatch.
func (c *ChatCore) DecryptOne(eventB64 string, conversationKeys map[string][]byte) (*chatxdk.Event, error) {
	return c.chat.DecryptEvent(chatxdk.DecryptEventParams{
		EventB64:         eventB64,
		ConversationKeys: conversationKeys,
	})
}

// -- Message encryption -----------------------------------------------------

// SendBody holds the fields the X API expects for an encrypted message, plus
// the message's EventB64, which stays local.
type SendBody struct {
	MessageID                    string `json:"message_id"`
	EncodedMessageCreateEvent    string `json:"encoded_message_create_event"`
	EncodedMessageEventSignature string `json:"encoded_message_event_signature"`
	XdkVersion                   string `json:"xdk_version"`
	ConversationToken            string `json:"conversation_token,omitempty"`
	// EventB64 is the message as recipients receive it; encrypt the
	// message's files from it with EncryptMedia.
	EventB64 string `json:"-"`
}

// ReplyOptions are the optional send parameters for EncryptReply.
type ReplyOptions struct {
	// ReplyToEvent is the raw base64 event being replied to; when set the
	// message becomes a threaded reply and the SDK derives (and embeds) the
	// reply preview from the raw event.
	ReplyToEvent string
	// ReplyToCkces are raw base64 key-change events needed to decrypt the
	// original when it used a different key version than this reply.
	ReplyToCkces []string
	// ReplyToAttachmentID is the attachment_id of the one attachment of
	// ReplyToEvent to reply to, such as one photo of an album; the preview
	// quotes only that attachment. Empty replies to the whole message.
	ReplyToAttachmentID string
	// Entities are (start, end, type) byte ranges within the text.
	Entities []chatxdk.EntityTuple
	// Attachments are attachment descriptors. Each file names the media
	// hash key its upload started with; encrypt the files afterwards with
	// EncryptMedia and the returned body's EventB64.
	Attachments []chatxdk.AttachmentDescriptor
	// QuickReply offers selectable options or answers them; a received
	// TextContent.QuickReply can be passed back unchanged.
	QuickReply *chatxdk.QuickReply
	// TTLMsec makes the message disappear after the given lifetime (0 = none).
	TTLMsec int64
	// ConversationKey/ConversationKeyVersion override the SDK's cached key —
	// needed only when the key never arrived in a decrypted event (e.g. a
	// just-created group).
	ConversationKey        []byte
	ConversationKeyVersion string
}

// EncryptReply encrypts + signs a message under the session identity and
// returns the send body. The conversation key resolves from the SDK's key
// cache unless opts overrides it. Without opts.ReplyToEvent (opts may be
// nil) it sends a fresh message via EncryptMessage; with it, the SDK's
// EncryptReply builds a *threaded* reply.
func (c *ChatCore) EncryptReply(conversationID, text string, opts *ReplyOptions) (*SendBody, error) {
	if opts == nil {
		opts = &ReplyOptions{}
	}
	var ttl *int64
	if opts.TTLMsec > 0 {
		ttl = &opts.TTLMsec
	}
	var payload *chatxdk.SendPayload
	var err error
	if opts.ReplyToEvent == "" && opts.ReplyToAttachmentID == "" {
		payload, err = c.chat.EncryptMessage(chatxdk.EncryptMessageParams{
			ConversationID:         conversationID,
			Text:                   text,
			ConversationKey:        opts.ConversationKey,
			ConversationKeyVersion: opts.ConversationKeyVersion,
			Entities:               opts.Entities,
			Attachments:            opts.Attachments,
			QuickReply:             opts.QuickReply,
			TTLMsec:                ttl,
		})
	} else {
		payload, err = c.chat.EncryptReply(chatxdk.EncryptReplyParams{
			ConversationID:         conversationID,
			Text:                   text,
			ReplyToEvent:           opts.ReplyToEvent,
			ReplyToCkces:           opts.ReplyToCkces,
			ReplyToAttachmentID:    opts.ReplyToAttachmentID,
			ConversationKey:        opts.ConversationKey,
			ConversationKeyVersion: opts.ConversationKeyVersion,
			Entities:               opts.Entities,
			Attachments:            opts.Attachments,
			QuickReply:             opts.QuickReply,
			TTLMsec:                ttl,
		})
	}
	if err != nil {
		return nil, err
	}
	return &SendBody{
		// The SDK generates the message id and returns it in the payload.
		MessageID:                    payload.MessageID,
		EncodedMessageCreateEvent:    payload.EncodedMessageCreateEvent,
		EncodedMessageEventSignature: payload.EncodedMessageEventSignature,
		XdkVersion:                   payload.XdkVersion,
		EventB64:                     payload.EventB64,
	}, nil
}

// ForwardOptions are the optional parameters for EncryptForward.
type ForwardOptions struct {
	// ForwardedEntities are the (start, end, type) byte ranges of the
	// forwarded message's text.
	ForwardedEntities []chatxdk.EntityTuple
	// Text is a comment sent with the forward; Entities are its byte ranges.
	Text     string
	Entities []chatxdk.EntityTuple
	// Attachments are the original's attachments, each file uploaded again
	// to this conversation; encrypt the files afterwards with EncryptMedia
	// and the returned body's EventB64.
	Attachments []chatxdk.AttachmentDescriptor
	// ConversationKey/ConversationKeyVersion override the SDK's cached key.
	ConversationKey        []byte
	ConversationKeyVersion string
}

// EncryptForward encrypts + signs a forward of an existing message under the
// session identity, as the X apps' forward sheet sends it. forwardedText is
// the full text of the message being forwarded, empty for one with only
// attachments. The original travels as the message's forwarded_message, the
// comment as its text, and the message is marked as sent from the forward
// sheet. opts may be nil.
func (c *ChatCore) EncryptForward(conversationID, forwardedText string, opts *ForwardOptions) (*SendBody, error) {
	if opts == nil {
		opts = &ForwardOptions{}
	}
	payload, err := c.chat.EncryptForward(chatxdk.EncryptForwardParams{
		ConversationID:         conversationID,
		ForwardedText:          forwardedText,
		ForwardedEntities:      opts.ForwardedEntities,
		Text:                   opts.Text,
		Entities:               opts.Entities,
		Attachments:            opts.Attachments,
		ConversationKey:        opts.ConversationKey,
		ConversationKeyVersion: opts.ConversationKeyVersion,
	})
	if err != nil {
		return nil, err
	}
	return &SendBody{
		// The SDK generates the message id and returns it in the payload.
		MessageID:                    payload.MessageID,
		EncodedMessageCreateEvent:    payload.EncodedMessageCreateEvent,
		EncodedMessageEventSignature: payload.EncodedMessageEventSignature,
		XdkVersion:                   payload.XdkVersion,
		EventB64:                     payload.EventB64,
	}, nil
}

// EncryptAddReaction encrypts + signs a reaction add targeting a raw event.
// conversationKey may be nil to use the SDK's cached key.
func (c *ChatCore) EncryptAddReaction(targetEventB64, emoji string, conversationKey []byte, conversationKeyVersion string) (*SendBody, error) {
	return c.encryptReaction(true, targetEventB64, "", emoji, conversationKey, conversationKeyVersion)
}

// EncryptRemoveReaction encrypts + signs a reaction remove targeting a raw
// event. conversationKey may be nil to use the SDK's cached key.
func (c *ChatCore) EncryptRemoveReaction(targetEventB64, emoji string, conversationKey []byte, conversationKeyVersion string) (*SendBody, error) {
	return c.encryptReaction(false, targetEventB64, "", emoji, conversationKey, conversationKeyVersion)
}

// EncryptAddReactionToAttachment is EncryptAddReaction for one attachment of
// the target: targetAttachmentID is the attachment_id of an attachment the
// raw event carries, such as one photo of an album. The SDK decrypts the
// event to check the attachment is in it.
func (c *ChatCore) EncryptAddReactionToAttachment(targetEventB64, targetAttachmentID, emoji string, conversationKey []byte, conversationKeyVersion string) (*SendBody, error) {
	return c.encryptReaction(true, targetEventB64, targetAttachmentID, emoji, conversationKey, conversationKeyVersion)
}

// EncryptRemoveReactionToAttachment removes a reaction that
// EncryptAddReactionToAttachment added, with the same targetAttachmentID.
func (c *ChatCore) EncryptRemoveReactionToAttachment(targetEventB64, targetAttachmentID, emoji string, conversationKey []byte, conversationKeyVersion string) (*SendBody, error) {
	return c.encryptReaction(false, targetEventB64, targetAttachmentID, emoji, conversationKey, conversationKeyVersion)
}

func (c *ChatCore) encryptReaction(add bool, targetEventB64, targetAttachmentID, emoji string, conversationKey []byte, conversationKeyVersion string) (*SendBody, error) {
	// The conversation id and target sequence id derive from the raw event.
	params := chatxdk.EncryptReactionParams{
		TargetEvent:            targetEventB64,
		Emoji:                  emoji,
		ConversationKey:        conversationKey,
		ConversationKeyVersion: conversationKeyVersion,
		TargetAttachmentID:     targetAttachmentID,
	}
	encrypt := c.chat.EncryptAddReaction
	if !add {
		encrypt = c.chat.EncryptRemoveReaction
	}
	payload, err := encrypt(params)
	if err != nil {
		return nil, err
	}
	return &SendBody{
		// The SDK generates the message id and returns it in the payload.
		MessageID:                    payload.MessageID,
		EncodedMessageCreateEvent:    payload.EncodedMessageCreateEvent,
		EncodedMessageEventSignature: payload.EncodedMessageEventSignature,
		XdkVersion:                   payload.XdkVersion,
		EventB64:                     payload.EventB64,
	}, nil
}

// -- Group management ---------------------------------------------------------

// PrepareGroupCreate prepares a group creation under the session identity:
// fresh key + the two required signatures. A plaintext title (empty for
// none) is encrypted under the new key; send the result's EncryptedTitle as
// the request's group_name.
//
// publicKeys are the members' identity keys. Pass nil to have the SDK read
// the keys of memberIDs and adminIDs from the public keys it holds, fetching
// the ones it lacks through FetchPublicKeysWith.
func (c *ChatCore) PrepareGroupCreate(publicKeys []chatxdk.PublicKeyInput, conversationID string, memberIDs, adminIDs []string, title string) (*chatxdk.PreparedConversationChange, error) {
	return c.chat.PrepareGroupCreate(chatxdk.GroupCreateParams{
		PublicKeys:     publicKeys,
		ConversationID: conversationID,
		MemberIDs:      memberIDs,
		AdminIDs:       adminIDs,
		Title:          title,
	})
}

// PrepareGroupMembersChange prepares a member add under the session
// identity: rotated key + the two required signatures.
//
// publicKeys are the identity keys of the current and the new members. Pass
// nil to have the SDK read the keys of currentMemberIDs and newMemberIDs
// from the public keys it holds, fetching the ones it lacks through
// FetchPublicKeysWith.
func (c *ChatCore) PrepareGroupMembersChange(publicKeys []chatxdk.PublicKeyInput, conversationID string, newMemberIDs, currentMemberIDs, currentAdminIDs []string) (*chatxdk.PreparedConversationChange, error) {
	return c.chat.PrepareGroupMembersChange(chatxdk.GroupMembersChangeParams{
		PublicKeys:              publicKeys,
		ConversationID:          conversationID,
		NewMemberIDs:            newMemberIDs,
		CurrentMemberIDs:        currentMemberIDs,
		CurrentAdminIDs:         currentAdminIDs,
		CurrentPendingMemberIDs: []string{},
	})
}

// PrepareGroupMembersRemove prepares a removal of userIDs under the session
// identity and rotates the key for the members who stay.
//
// publicKeys are the identity keys of the members who stay. Pass nil and
// name those members in remainingMemberIDs to have the SDK read their keys
// from the public keys it holds, fetching the ones it lacks through
// FetchPublicKeysWith.
func (c *ChatCore) PrepareGroupMembersRemove(publicKeys []chatxdk.PublicKeyInput, conversationID string, userIDs, remainingMemberIDs []string) (*chatxdk.PreparedConversationChange, error) {
	return c.chat.PrepareGroupMembersRemove(chatxdk.GroupMembersRemoveParams{
		PublicKeys:         publicKeys,
		ConversationID:     conversationID,
		UserIDs:            userIDs,
		RemainingMemberIDs: remainingMemberIDs,
	})
}

// -- Media files ----------------------------------------------------------------

// mediaChunk is the fixed chunk size fed through the incremental file API.
const mediaChunk = 1024 * 1024

// EncryptMedia encrypts a media file of an outgoing message with the
// incremental file API.
//
// eventB64 is the EventB64 of the body EncryptReply returned for the message,
// conversationKey and conversationKeyVersion the key the message was
// encrypted under, and mediaHashKey the hash key the file's upload started
// with, as listed in the message's attachments; the SDK encrypts the file
// under that attachment's key. Feeding fixed-size chunks through Push keeps
// memory bounded no matter how large the file is; Finish emits the final
// frame that seals the file (decryption fails without it).
func (c *ChatCore) EncryptMedia(plaintext []byte, eventB64 string, conversationKey []byte, conversationKeyVersion, mediaHashKey string) ([]byte, error) {
	enc, err := c.chat.FileEncryptor(chatxdk.FileEncryptorParams{
		EventB64:               eventB64,
		MediaHashKey:           mediaHashKey,
		ConversationKey:        conversationKey,
		ConversationKeyVersion: conversationKeyVersion,
	})
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	var out []byte
	for offset := 0; offset < len(plaintext); offset += mediaChunk {
		end := min(offset+mediaChunk, len(plaintext))
		part, err := enc.Push(plaintext[offset:end])
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	final, err := enc.Finish()
	if err != nil {
		return nil, err
	}
	return append(out, final...), nil
}

// DecryptMedia decrypts a downloaded media file with the incremental file
// API.
//
// eventB64 is the raw event of the message that carries the media and
// conversationKeys its conversation's key map, as passed to DecryptOne; the
// SDK finds mediaHashKey in the event and derives that file's key. Finish
// errors if the file was truncated, so plaintext from Push must not be
// treated as complete until it succeeds.
func (c *ChatCore) DecryptMedia(ciphertext []byte, eventB64 string, conversationKeys map[string][]byte, mediaHashKey string) ([]byte, error) {
	dec, err := c.chat.FileDecryptor(chatxdk.FileDecryptorParams{
		EventB64:         eventB64,
		ConversationKeys: conversationKeys,
		MediaHashKey:     mediaHashKey,
	})
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	var out []byte
	for offset := 0; offset < len(ciphertext); offset += mediaChunk {
		end := min(offset+mediaChunk, len(ciphertext))
		part, err := dec.Push(ciphertext[offset:end])
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	final, err := dec.Finish()
	if err != nil {
		return nil, err
	}
	return append(out, final...), nil
}

// -- Group metadata ---------------------------------------------------------------

// PrepareGroupTitleChange prepares a group title change: the SDK encrypts the
// plaintext title under the conversation key and signs it. Send
// EncryptedValue as the group's name and ActionSignatures on the request.
func (c *ChatCore) PrepareGroupTitleChange(conversationID, title string, conversationKey []byte, conversationKeyVersion string) (*chatxdk.PreparedGroupMetadataChange, error) {
	return c.chat.PrepareGroupTitleChange(chatxdk.GroupTitleChangeParams{
		ConversationID:         conversationID,
		NewTitle:               title,
		ConversationKey:        conversationKey,
		ConversationKeyVersion: conversationKeyVersion,
	})
}

// Decrypt decrypts a group title or description the X API returns for a
// conversation.
func (c *ChatCore) Decrypt(ciphertextB64 string, conversationKey []byte) (string, error) {
	return c.chat.Decrypt(ciphertextB64, conversationKey)
}

// -- Conversation archive ---------------------------------------------------------

// PrepareConversationArchive signs archiving (archived true) or unarchiving
// (false) a conversation, group or one-to-one. Send ActionSignatures on
// POST /2/chat/conversations/{id}/archive to archive, or on DELETE of the
// same path to unarchive. Signed with the SetIdentity session identity.
func (c *ChatCore) PrepareConversationArchive(conversationID string, archived bool) (*chatxdk.PreparedAction, error) {
	return c.chat.PrepareConversationArchive(chatxdk.ConversationArchiveParams{
		ConversationID: conversationID,
		Archived:       archived,
	})
}

// -- Conversation mute ------------------------------------------------------------

// PrepareConversationMute signs muting (muted true) or unmuting (false) a
// conversation, group or one-to-one, for this bot alone. The event is signed
// in the bot's own "{userID}:{userID}" conversation and names conversationID
// in canonical colon form; send ActionSignatures with a mute or unmute
// request that names the conversation in that same form. Signed with the
// SetIdentity session identity.
func (c *ChatCore) PrepareConversationMute(conversationID string, muted bool) (*chatxdk.PreparedAction, error) {
	return c.chat.PrepareConversationMute(chatxdk.ConversationMuteParams{
		ConversationID: conversationID,
		Muted:          muted,
	})
}

// MessageText returns the plain text of a decrypted Message event, or "".
func MessageText(event *chatxdk.Event) string {
	msg := event.AsMessage()
	if msg == nil {
		return ""
	}
	return msg.Text()
}

// PrepToRequest maps a prepared conversation change into the X API request shape.
//
// Works for 1:1 key changes (one signature) and group create / member add
// (two signatures). The participant keys and action signatures already have
// the request's shape.
func PrepToRequest(prep *chatxdk.PreparedConversationChange) map[string]any {
	body := map[string]any{
		"conversation_key_version":      prep.ConversationKeyVersion,
		"conversation_participant_keys": prep.ConversationParticipantKeys,
		"action_signatures":             prep.ActionSignatures,
	}
	if len(prep.ConnectedAppConversationKeys) > 0 {
		body["connected_app_conversation_keys"] = prep.ConnectedAppConversationKeys
	}
	return body
}

// RemovalToRequest maps a rotating member removal into the members/remove
// request. Both signatures go in action_signatures. The new key version and
// the participant keys for the members who stay go in group_key_rotation_data.
func RemovalToRequest(userIDs []string, prep *chatxdk.PreparedConversationChange) map[string]any {
	return map[string]any{
		"user_ids":          userIDs,
		"action_signatures": prep.ActionSignatures,
		"group_key_rotation_data": map[string]any{
			"conversation_key_version":      prep.ConversationKeyVersion,
			"conversation_participant_keys": prep.ConversationParticipantKeys,
		},
	}
}
