package chatxdk

import "encoding/json"

// PublicKeys contains the user's public identity and signing keys.
type PublicKeys struct {
	Identity string `json:"identity"`
	Signing  string `json:"signing"`
}

// PublicKeyRegistration contains the fields expected by the X API
// for public key registration.
type PublicKeyRegistration struct {
	IdentityPublicKeySignature string  `json:"identity_public_key_signature"`
	PublicKey                  string  `json:"public_key"`
	PublicKeyFingerprint       *string `json:"public_key_fingerprint,omitempty"`
	RegistrationMethod         string  `json:"registration_method"`
	SigningPublicKey           string  `json:"signing_public_key"`
	SigningPublicKeySignature  *string `json:"signing_public_key_signature,omitempty"`
}

// PublicKeyRegistrationPayload is returned by GenerateKeypairs().
type PublicKeyRegistrationPayload struct {
	PublicKey PublicKeyRegistration `json:"public_key"`
}

// SendPayload contains the encrypted message ready to send to the X API.
type SendPayload struct {
	// MessageID is the message id (UUID) the SDK generated and embedded in
	// the signed event. Send it as the message's message_id, keep it to dedup
	// and to anchor replies, and reuse the same encrypted payload on retries
	// so an id is never minted twice.
	MessageID string `json:"message_id"`
	// EventB64 is the outgoing message as a base64 event: what recipients
	// receive, without the fields the server assigns. Pass it to EncryptFile
	// or FileEncryptor to encrypt the message's files, or to DecryptEvent to
	// read the message back.
	EventB64 string `json:"event_b64"`
	// EncodedMessageCreateEvent is the base64 Thrift MessageCreateEvent
	// carrying the encrypted contents: the send request's
	// encoded_message_create_event.
	EncodedMessageCreateEvent string `json:"encoded_message_create_event"`
	Signature                 string `json:"signature"`
	// EncodedMessageEventSignature is the base64 Thrift
	// MessageEventSignature: the send request's
	// encoded_message_event_signature.
	EncodedMessageEventSignature string        `json:"encoded_message_event_signature"`
	SignatureInfo                SignatureInfo `json:"signature_info"`
	ConversationKeyVersion       string        `json:"conversation_key_version"`
	ShouldNotify                 bool          `json:"should_notify"`
	// XdkVersion is the version of the Chat XDK that built the payload.
	XdkVersion string `json:"xdk_version"`
	// RestConversationID is the conversation ID in dash form (A-B for a 1:1,
	// or g... for a group) for the X API request URL.
	RestConversationID string `json:"rest_conversation_id"`
	// RequestBody is the ready-to-POST snake_case JSON request body for
	// POST /2/chat/conversations/{RestConversationID}/messages.
	RequestBody json.RawMessage `json:"request_body"`
}

// SignatureInfo contains metadata about the signing key used.
type SignatureInfo struct {
	PublicKeyVersion string `json:"public_key_version"`
	SignatureVersion string `json:"signature_version"`
}

// ConversationParticipantKey is one participant's copy of a conversation key,
// encrypted to their identity key: an entry of the X API's
// conversation_participant_keys. A prepared change carries these for its
// request, and a received key change carries them as delivered.
type ConversationParticipantKey struct {
	UserID                   string `json:"user_id"`
	EncryptedConversationKey string `json:"encrypted_conversation_key"`
	PublicKeyVersion         string `json:"public_key_version"`
}

// ConnectedApp is one connected-app entry from GET /2/users/{id}/public_keys
// (connected_apps).
type ConnectedApp struct {
	ClientAppID                string `json:"client_app_id"`
	OwnerID                    string `json:"owner_id"`
	PublicKey                  string `json:"public_key"`
	PublicKeyVersion           string `json:"public_key_version"`
	SigningPublicKey           string `json:"signing_public_key"`
	IdentityPublicKeySignature string `json:"identity_public_key_signature"`
}

// UnmarshalJSON reads a connected app as the X API sends it, accepting
// client_app_id, owner_id, and public_key_version as strings or numbers.
func (a *ConnectedApp) UnmarshalJSON(data []byte) error {
	var wire struct {
		ClientAppID                keyVersion `json:"client_app_id"`
		OwnerID                    keyVersion `json:"owner_id"`
		PublicKey                  string     `json:"public_key"`
		PublicKeyVersion           keyVersion `json:"public_key_version"`
		SigningPublicKey           string     `json:"signing_public_key"`
		IdentityPublicKeySignature string     `json:"identity_public_key_signature"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*a = ConnectedApp{
		ClientAppID:                string(wire.ClientAppID),
		OwnerID:                    string(wire.OwnerID),
		PublicKey:                  wire.PublicKey,
		PublicKeyVersion:           string(wire.PublicKeyVersion),
		SigningPublicKey:           wire.SigningPublicKey,
		IdentityPublicKeySignature: wire.IdentityPublicKeySignature,
	}
	return nil
}

// SkippedConnectedApp records a connected-app entry skipped when preparing
// conversation keys because its fields or keys were invalid.
type SkippedConnectedApp struct {
	ClientAppID string `json:"client_app_id"`
	Reason      string `json:"reason"`
}

// ThirdPartyAppSignature is the connected-app signature included on a
// MessageEventSignature prepared in connected-app mode.
type ThirdPartyAppSignature struct {
	Signature           string `json:"signature"`
	PublicKeyVersion    string `json:"public_key_version"`
	SignatureVersion    string `json:"signature_version"`
	ClientApplicationID string `json:"client_application_id,omitempty"`
	OwnerUserID         string `json:"owner_user_id,omitempty"`
}

// SigningKeyEntry is used for signature verification in DecryptEvent and DecryptEvents.
// Every field maps to one entry of the X API public keys response, so the API
// data can be passed through unchanged.
type SigningKeyEntry struct {
	// UserID is the X user ID that owns this signing key.
	UserID string `json:"user_id"`
	// PublicKeyVersion is the X API key version (a snowflake/timestamp string).
	// The SDK selects the entry matching the version embedded in the message signature.
	PublicKeyVersion string `json:"public_key_version"`
	// PublicKey is the base64-encoded signing public key.
	PublicKey string `json:"public_key"`
	// IdentityPublicKey is the base64-encoded identity public key for this user.
	IdentityPublicKey string `json:"identity_public_key"`
	// IdentityPublicKeySignature is the base64-encoded raw r||s signature proving
	// the signing key is bound to the identity key. Returned by the X API.
	IdentityPublicKeySignature string `json:"identity_public_key_signature"`
	// ConnectedApps are the third-party apps authorized for this user.
	ConnectedApps []ConnectedApp `json:"connected_apps,omitempty"`
	// ConnectedAppsVersion is the version of the connected_apps list (store-only).
	ConnectedAppsVersion *string `json:"connected_apps_version,omitempty"`
	// ConnectedAppsBindingSignature is the list-level binding signature over
	// connected_apps (store-only; each app is verified via its own
	// identity_public_key_signature).
	ConnectedAppsBindingSignature *string `json:"connected_apps_binding_signature,omitempty"`
}

// PublicKeyInput is one row from GET /2/users/{id}/public_keys, passed to the prepare methods.
type PublicKeyInput struct {
	UserID string `json:"user_id"`
	// IdentityPublicKey is the base64 identity public key (SEC1 or SPKI):
	// the X API's public_key.
	IdentityPublicKey string `json:"identity_public_key"`
	// PublicKeyVersion is the key's version, as the X API returns it.
	PublicKeyVersion string `json:"public_key_version"`
	// ConnectedApps are optional connected apps authorized for this user.
	// When nil, prepare calls enrich from connected apps stored for this user
	// via AddPublicKeys, AddSigningKeys, or SetResolvePublicKeys. Pass an
	// empty non-nil slice ([]ConnectedApp{}) to explicitly omit connected apps.
	ConnectedApps []ConnectedApp `json:"connected_apps,omitempty"`
}

// MarshalJSON preserves the distinction between nil ConnectedApps (omitted so
// prepare calls enrich from stored keys) and an explicit empty slice
// ([]ConnectedApp{}, serialized as "connected_apps":[]).
func (p PublicKeyInput) MarshalJSON() ([]byte, error) {
	if p.ConnectedApps == nil {
		return json.Marshal(struct {
			UserID            string `json:"user_id"`
			IdentityPublicKey string `json:"identity_public_key"`
			PublicKeyVersion  string `json:"public_key_version"`
		}{
			UserID:            p.UserID,
			IdentityPublicKey: p.IdentityPublicKey,
			PublicKeyVersion:  p.PublicKeyVersion,
		})
	}
	return json.Marshal(struct {
		UserID            string         `json:"user_id"`
		IdentityPublicKey string         `json:"identity_public_key"`
		PublicKeyVersion  string         `json:"public_key_version"`
		ConnectedApps     []ConnectedApp `json:"connected_apps"`
	}{
		UserID:            p.UserID,
		IdentityPublicKey: p.IdentityPublicKey,
		PublicKeyVersion:  p.PublicKeyVersion,
		ConnectedApps:     p.ConnectedApps,
	})
}

// ConversationKeyBundle holds the conversation keys a batch's key changes
// carry, and the key version to encrypt with.
//
// KeysByConversation and LatestVersions are keyed by conversation id, in the
// form events carry: a group's "g…" id, and a one-to-one's two user ids
// ordered numerically and colon-separated. Keys and LatestVersion hold the
// same without the conversation id, for a batch whose events all belong to
// one conversation.
//
// Keys maps version string -> raw 32-byte conversation key, over every
// conversation of the batch. A version that key changes of more than one
// conversation carry is left out of it, because a lookup by version alone
// cannot say which conversation's key it wants: read KeysByConversation,
// which holds each key under the conversation of the key change that carries
// it.
//
// LatestVersions maps each conversation to the version to encrypt with
// there. From DecryptEvents it holds the newest version whose key change
// verified; a conversation without one has no entry. From
// ExtractConversationKeys, which checks no signature, it holds each
// conversation's highest version in the batch.
//
// LatestVersion is that version when every event of the batch belongs to one
// conversation, and nil when that conversation has none. It is nil for a
// batch whose events belong to more than one conversation, where one version
// cannot name each conversation's key: read LatestVersions.
type ConversationKeyBundle struct {
	Keys               map[string][]byte            `json:"keys"`
	KeysByConversation map[string]map[string][]byte `json:"keys_by_conversation"`
	LatestVersion      *string                      `json:"latest_version"`
	LatestVersions     map[string]string            `json:"latest_versions"`
}

// DecryptedEvent is one event DecryptEvents decrypted, of any event type.
// Event decodes to the same typed Event that DecryptEvent returns; use
// Event.Raw() for the underlying JSON.
type DecryptedEvent struct {
	Event       Event  `json:"event"`
	OriginalB64 string `json:"original_b64,omitempty"`
}

// UnverifiedKeyChangeReason is why a key change's signature did not verify.
type UnverifiedKeyChangeReason string

const (
	// UnverifiedKeyChangeMissingSigningKey: none of the signing keys the call
	// verified with is the sender's at the key version the signature names.
	// Pass that user's public keys as signing keys and decrypt again.
	UnverifiedKeyChangeMissingSigningKey UnverifiedKeyChangeReason = "MissingSigningKey"
	// UnverifiedKeyChangeRejectedSigningKey: the sender's signing key at that
	// key version was among the signing keys, but its identity binding does
	// not verify, so the call left it out: it is in RejectedSigningKeys.
	// Fetching the same entry again changes nothing.
	UnverifiedKeyChangeRejectedSigningKey UnverifiedKeyChangeReason = "RejectedSigningKey"
	// UnverifiedKeyChangeInvalidSignature: the signature does not verify
	// against the sender's signing key.
	UnverifiedKeyChangeInvalidSignature UnverifiedKeyChangeReason = "InvalidSignature"
	// UnverifiedKeyChangeUnverifiable: the key change carries no signature,
	// or one this SDK cannot check: an unsupported signature version, or one
	// below the first whose payload a recipient can rebuild.
	UnverifiedKeyChangeUnverifiable UnverifiedKeyChangeReason = "Unverifiable"
)

// UnverifiedKeyChange is a key change in a DecryptEvents batch whose key this
// identity decrypted but whose signature did not verify.
type UnverifiedKeyChange struct {
	// Reason is why its signature did not verify.
	Reason UnverifiedKeyChangeReason `json:"reason"`
	// KeyDropped is whether its key was left out of ConversationKeys, so the
	// messages of its conversation under that key version did not decrypt. A
	// key that was kept decrypts messages but never becomes the version to
	// encrypt with.
	KeyDropped bool `json:"key_dropped"`
	// ConversationID is the conversation the key change belongs to.
	ConversationID *string `json:"conversation_id"`
	// ConversationKeyVersion is the conversation key version the key change
	// carries.
	ConversationKeyVersion string `json:"conversation_key_version"`
	// SenderID is the user who signed the key change: the member who made it.
	SenderID *string `json:"sender_id"`
	// PublicKeyVersion is the version of that user's signing key the
	// signature names.
	PublicKeyVersion *string `json:"public_key_version"`
}

// UndecryptableKeyChangeReason is why this identity could not decrypt the
// conversation key a key change carries.
type UndecryptableKeyChangeReason string

const (
	// UndecryptableKeyChangeLocked: no identity key is loaded. Load or unlock
	// the keys, then decrypt again.
	UndecryptableKeyChangeLocked UndecryptableKeyChangeReason = "Locked"
	// UndecryptableKeyChangeNotARecipient: the key change holds no key for
	// this chat's user, the user SetIdentity names; without a session
	// identity, it holds no key at all. The user was not a member when the
	// key change was made.
	UndecryptableKeyChangeNotARecipient UndecryptableKeyChangeReason = "NotARecipient"
	// UndecryptableKeyChangeOtherKeyVersion: the key change holds keys for
	// this chat's user, or for some user when no session identity names one,
	// but none at this chat's key version: it was made for another
	// registration of the user's keys. Check the key version given to
	// SetIdentity or ImportKeys.
	UndecryptableKeyChangeOtherKeyVersion UndecryptableKeyChangeReason = "OtherKeyVersion"
	// UndecryptableKeyChangeDecryptionFailed: a key the key change holds for
	// this chat's key version does not decrypt under the loaded identity key:
	// the loaded private key is not the one registered at that version.
	UndecryptableKeyChangeDecryptionFailed UndecryptableKeyChangeReason = "DecryptionFailed"
)

// UndecryptableKeyChange is a key change in a DecryptEvents batch whose
// conversation key this identity could not decrypt.
type UndecryptableKeyChange struct {
	// Reason is why its key could not be decrypted.
	Reason UndecryptableKeyChangeReason `json:"reason"`
	// ConversationID is the conversation the key change belongs to.
	ConversationID *string `json:"conversation_id"`
	// ConversationKeyVersion is the conversation key version the key change
	// carries.
	ConversationKeyVersion string `json:"conversation_key_version"`
	// SenderID is the user who made the key change.
	SenderID *string `json:"sender_id"`
}

// RejectedSigningKey is a signing key a DecryptEvents call left out of
// verification because its identity binding does not verify:
// IdentityPublicKeySignature is not the signing key's signature over
// IdentityPublicKey.
type RejectedSigningKey struct {
	// UserID is the entry's UserID.
	UserID string `json:"user_id"`
	// PublicKeyVersion is the entry's PublicKeyVersion.
	PublicKeyVersion string `json:"public_key_version"`
}

// MissingSigningKey is the signing key a signed event in a DecryptEvents
// batch needed and the call did not verify with.
type MissingSigningKey struct {
	// UserID is the user who signed the event: its sender.
	UserID string `json:"user_id"`
	// PublicKeyVersion is the version of that user's signing key the
	// event's signature names.
	PublicKeyVersion string `json:"public_key_version"`
}

// PublicKeyRecord is one of a user's public keys, as the X API returns it in
// the data of GET /2/users/{id}/public_keys. AddPublicKeys stores records,
// and a SetResolvePublicKeys hook returns them.
//
// A record unmarshals from the API's own JSON: public_key_version may be
// written as a string or as a number, and any other field, such as
// juicebox_config, is ignored.
type PublicKeyRecord struct {
	// PublicKeyVersion is the version of this key.
	PublicKeyVersion string `json:"public_key_version"`
	// PublicKey is the user's identity public key, base64.
	PublicKey string `json:"public_key"`
	// SigningPublicKey is the user's signing public key, base64.
	SigningPublicKey string `json:"signing_public_key"`
	// IdentityPublicKeySignature is the signing key's signature over the
	// identity key, base64: what binds the two.
	IdentityPublicKeySignature string `json:"identity_public_key_signature"`
	// ConnectedApps are the third-party apps authorized for this user.
	ConnectedApps []ConnectedApp `json:"connected_apps,omitempty"`
	// ConnectedAppsVersion is the version of the connected_apps list (store-only).
	ConnectedAppsVersion *string `json:"connected_apps_version,omitempty"`
	// ConnectedAppsBindingSignature is the list-level binding signature over
	// connected_apps (store-only; each app is verified via its own
	// identity_public_key_signature).
	ConnectedAppsBindingSignature *string `json:"connected_apps_binding_signature,omitempty"`
}

// UnmarshalJSON reads a record as the X API sends it.
func (r *PublicKeyRecord) UnmarshalJSON(data []byte) error {
	var wire struct {
		PublicKeyVersion              keyVersion     `json:"public_key_version"`
		PublicKey                     string         `json:"public_key"`
		SigningPublicKey              string         `json:"signing_public_key"`
		IdentityPublicKeySignature    string         `json:"identity_public_key_signature"`
		ConnectedApps                 []ConnectedApp `json:"connected_apps"`
		ConnectedAppsVersion          *keyVersion    `json:"connected_apps_version"`
		ConnectedAppsBindingSignature *string        `json:"connected_apps_binding_signature"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	var appsVersion *string
	if wire.ConnectedAppsVersion != nil && string(*wire.ConnectedAppsVersion) != "" {
		v := string(*wire.ConnectedAppsVersion)
		appsVersion = &v
	}
	var appsSig *string
	if wire.ConnectedAppsBindingSignature != nil && *wire.ConnectedAppsBindingSignature != "" {
		s := *wire.ConnectedAppsBindingSignature
		appsSig = &s
	}
	*r = PublicKeyRecord{
		PublicKeyVersion:              string(wire.PublicKeyVersion),
		PublicKey:                     wire.PublicKey,
		SigningPublicKey:              wire.SigningPublicKey,
		IdentityPublicKeySignature:    wire.IdentityPublicKeySignature,
		ConnectedApps:                 wire.ConnectedApps,
		ConnectedAppsVersion:          appsVersion,
		ConnectedAppsBindingSignature: appsSig,
	}
	return nil
}

// keyVersion is a key version read from JSON that writes it as a string or
// as a number.
type keyVersion string

func (v *keyVersion) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		*v = keyVersion(text)
		return nil
	}
	// A number keeps the digits it was written with; null leaves the
	// version empty.
	var number json.Number
	if err := json.Unmarshal(data, &number); err != nil {
		return err
	}
	*v = keyVersion(number.String())
	return nil
}

// DecryptEventsResult is the batch decrypt API.
//
// Errors, UnverifiedKeyChanges, UndecryptableKeyChanges and
// MissingSigningKeys are keyed by an event's index in the batch, as a
// string, and RejectedSigningKeys by a signing key's index, as a string.
// Each is empty when it has nothing to report.
//
// Errors holds the error of each event left out of Events: one that failed,
// or one decrypt drops, such as a member removal's title or description
// re-encrypted under the new key. UnverifiedKeyChanges holds each key change
// whose signature did not verify, with why and whether its key was dropped.
// UndecryptableKeyChanges holds each key change whose conversation key this
// identity could not decrypt, with why; such a key change gives the batch no
// key, so the messages of its conversation under its key version did not
// decrypt. RejectedSigningKeys holds each of the signing keys the call
// verified with (SigningKeys, or the stored ones when it was given none)
// that it left out because its identity binding does not verify; an event
// signed with such a key does not verify. MissingSigningKeys holds, for each
// signed event whose sender's signing key was not among the signing keys the
// call verified with, that sender and the key version the signature names:
// a key change, a message, or any other signed event. Chat.MissingPublicKeys
// lists the users to fetch public keys for.
type DecryptEventsResult struct {
	Events                  []DecryptedEvent                  `json:"events"`
	ConversationKeys        ConversationKeyBundle             `json:"conversation_keys"`
	Errors                  map[string]string                 `json:"errors"`
	UnverifiedKeyChanges    map[string]UnverifiedKeyChange    `json:"unverified_key_changes"`
	UndecryptableKeyChanges map[string]UndecryptableKeyChange `json:"undecryptable_key_changes"`
	RejectedSigningKeys     map[string]RejectedSigningKey     `json:"rejected_signing_keys"`
	MissingSigningKeys      map[string]MissingSigningKey      `json:"missing_signing_keys"`
}

// ConversationKeyRecord is one conversation key record.
type ConversationKeyRecord struct {
	KeyVersion     string `json:"key_version"`
	ConversationID string `json:"conversation_id,omitempty"`
	EncodedEvent   string `json:"encoded_event"`
}

// UnmarshalJSON accepts key_version as a JSON string or integer and ignores extra fields.
func (r *ConversationKeyRecord) UnmarshalJSON(data []byte) error {
	var wire struct {
		KeyVersion     keyVersion `json:"key_version"`
		ConversationID string     `json:"conversation_id"`
		EncodedEvent   string     `json:"encoded_event"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*r = ConversationKeyRecord{
		KeyVersion:     string(wire.KeyVersion),
		ConversationID: wire.ConversationID,
		EncodedEvent:   wire.EncodedEvent,
	}
	return nil
}

// SendProblem names the send problem passed to RecoverSend.
type SendProblem string

const (
	SendProblemConversationKeyOutOfDate SendProblem = "conversation_key_out_of_date"
	SendProblemRecipientKeyChanged      SendProblem = "recipient_key_changed"
)

// SendRecoveryAction describes what the caller should do after RecoverSend.
type SendRecoveryAction string

const (
	SendRecoveryActionReencrypt SendRecoveryAction = "reencrypt"
	SendRecoveryActionRotateKey SendRecoveryAction = "rotate_key"
)

// RecoverSendParams are the parameters for RecoverSend.
type RecoverSendParams struct {
	ConversationID    string                       `json:"conversation_id"`
	Problem           SendProblem                  `json:"problem"`
	MemberIDs         []string                     `json:"member_ids,omitempty"`
	ConversationKeys  []ConversationKeyRecord      `json:"conversation_keys,omitempty"`
	PublicKeys        map[string][]PublicKeyRecord `json:"public_keys,omitempty"`
	SenderID          string                       `json:"sender_id,omitempty"`
	SigningKeyVersion string                       `json:"signing_key_version,omitempty"`
}

// SendRecovery is returned by RecoverSend.
type SendRecovery struct {
	Action                 SendRecoveryAction          `json:"action"`
	ConversationKeyVersion string                      `json:"conversation_key_version"`
	KeyChange              *PreparedConversationChange `json:"key_change,omitempty"`
}

// PreparedConversationChange is returned by PrepareConversationKeyChange,
// PrepareGroupCreate, PrepareGroupMembersChange, and PrepareGroupMembersRemove.
// It carries everything needed to POST the change.
type PreparedConversationChange struct {
	ConversationID string `json:"conversation_id"`
	// ConversationKey is the raw 32-byte conversation key that was generated.
	// Unlike a string, the byte slice can be zeroed once no longer needed.
	// It is secret, so it never appears in the JSON of this struct.
	ConversationKey              []byte                       `json:"-"`
	ConversationKeyVersion       string                       `json:"conversation_key_version"`
	ConversationParticipantKeys  []ConversationParticipantKey `json:"conversation_participant_keys"`
	ConnectedAppConversationKeys []ConversationParticipantKey `json:"connected_app_conversation_keys,omitempty"`
	ActionSignatures             []ActionSignature            `json:"action_signatures"`
	// EncryptedTitle is set by PrepareGroupCreate and
	// PrepareGroupMembersChange when the params carry a title: the title
	// encrypted under the new conversation key, base64, the group_name a
	// create request sends and the encrypted_title an add-members request
	// sends.
	EncryptedTitle *string `json:"encrypted_title,omitempty"`
	// EncryptedDescription is set by PrepareGroupMembersChange when the
	// params carry a description: the description encrypted under the new
	// conversation key, base64, as the signed member add carries it.
	EncryptedDescription *string `json:"encrypted_description,omitempty"`
	// RestConversationID is the conversation ID in dash form (A-B for a 1:1,
	// or g... for a group) for the X API request URL.
	RestConversationID string `json:"rest_conversation_id"`
	// RequestBody is the ready-to-POST snake_case JSON request body for this
	// change's X API endpoint (never contains ConversationKey).
	RequestBody json.RawMessage `json:"request_body"`
	// SkippedConnectedApps lists any connected-app entries skipped because
	// their fields or keys were invalid.
	SkippedConnectedApps []SkippedConnectedApp `json:"skipped_connected_apps,omitempty"`
}

// ConversationKeyChangeParams are the parameters for PrepareConversationKeyChange.
// SenderID and SigningKeyVersion are optional overrides: empty resolves from
// the session identity set via SetIdentity.
//
// PublicKeys are the identity keys of every participant, the sender
// included. Leave them nil to encrypt the key to the public keys this Chat
// has stored (AddPublicKeys, or a SetResolvePublicKeys hook) for the users
// in MemberIDs, or, without MemberIDs, for the two users of the one-to-one
// conversation ConversationID names.
type ConversationKeyChangeParams struct {
	SenderID          string           `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string           `json:"signing_key_version,omitempty"` // empty = session identity
	PublicKeys        []PublicKeyInput `json:"public_keys"`
	ConversationID    string           `json:"conversation_id,omitempty"` // empty = derive the one-to-one id
	// MemberIDs are the user ids of every participant, the sender included.
	// They are read only when PublicKeys is empty, to name the users whose
	// stored public keys the key is encrypted to.
	MemberIDs []string `json:"member_ids,omitempty"`
}

// GroupMembersChangeParams are the parameters for PrepareGroupMembersChange.
// SenderID and SigningKeyVersion are optional overrides: empty resolves from
// the session identity set via SetIdentity. CurrentTitle and
// CurrentDescription are plaintext: the call encrypts each under the new
// conversation key it generates. CurrentAvatarURL is the avatar's media URL,
// signed as is.
//
// PublicKeys are the identity keys of the current and the new members.
// Leave them nil to encrypt the key to the public keys this Chat has stored
// (AddPublicKeys, or a SetResolvePublicKeys hook) for the users in
// CurrentMemberIDs and NewMemberIDs.
type GroupMembersChangeParams struct {
	SenderID                            string           `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion                   string           `json:"signing_key_version,omitempty"` // empty = session identity
	PublicKeys                          []PublicKeyInput `json:"public_keys"`
	ConversationID                      string           `json:"conversation_id"`
	NewMemberIDs                        []string         `json:"new_member_ids"`
	CurrentMemberIDs                    []string         `json:"current_member_ids"`
	CurrentAdminIDs                     []string         `json:"current_admin_ids"`
	CurrentPendingMemberIDs             []string         `json:"current_pending_member_ids"`
	CurrentTitle                        string           `json:"current_title,omitempty"`       // empty = unset
	CurrentAvatarURL                    string           `json:"current_avatar_url,omitempty"`  // empty = unset
	CurrentDescription                  string           `json:"current_description,omitempty"` // empty = unset
	CurrentTTLMsec                      *int64           `json:"current_ttl_msec,omitempty"`
	CurrentScreenCaptureBlockingEnabled *bool            `json:"current_screen_capture_blocking_enabled,omitempty"`
}

// GroupCreateParams are the parameters for PrepareGroupCreate.
// SenderID and SigningKeyVersion are optional overrides: empty resolves from
// the session identity set via SetIdentity. Title is plaintext: the create
// encrypts it under the new conversation key. A create sets no avatar; set it
// afterwards with PrepareGroupAvatarChange.
//
// PublicKeys are the identity keys of every member, the creator included.
// Leave them nil to encrypt the key to the public keys this Chat has stored
// (AddPublicKeys, or a SetResolvePublicKeys hook) for the users in MemberIDs
// and AdminIDs.
type GroupCreateParams struct {
	SenderID          string           `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string           `json:"signing_key_version,omitempty"` // empty = session identity
	PublicKeys        []PublicKeyInput `json:"public_keys"`
	ConversationID    string           `json:"conversation_id"`
	MemberIDs         []string         `json:"member_ids"`
	AdminIDs          []string         `json:"admin_ids"`
	Title             string           `json:"title,omitempty"` // empty = unset
	TTLMsec           *int64           `json:"ttl_msec,omitempty"`
}

// SetIdentityParams are the parameters for SetIdentity.
type SetIdentityParams struct {
	// UserID is your user ID (or the app owner's user ID in connected-app mode).
	UserID string `json:"user_id"`
	// SigningKeyVersion is the public_key_version the X API returned when
	// your keys were registered.
	SigningKeyVersion string `json:"signing_key_version"`
	// ClientAppID turns on connected-app mode when non-empty.
	ClientAppID string `json:"client_app_id,omitempty"`
}

// ImportKeysParams are the parameters for ImportKeys.
type ImportKeysParams struct {
	// Keys is the blob ExportKeys returned. It is passed to the native side
	// directly and never serialized.
	Keys []byte `json:"-"`
	// SigningKeyVersion is the public_key_version the X API returned when the
	// keys were registered; empty leaves the signing-key version unset.
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// EncryptMessageParams are the parameters for EncryptMessage.
//
// Only ConversationID and Text are required. The identity fields (SenderID,
// SigningKeyVersion) and key fields (ConversationKey, ConversationKeyVersion)
// are optional overrides: left at their zero value they resolve from the
// session identity (SetIdentity) and the opt-in key cache (SetCacheKeys).
// ConversationKey and ConversationKeyVersion travel together — set both or
// neither. Each file in Attachments names the media hash key its upload
// started with; encrypt the files afterwards with EncryptFile or
// FileEncryptor and the returned payload's EventB64. Upload each file for one
// message only: reusing another message's uploads can give this message that
// message's id.
type EncryptMessageParams struct {
	ConversationID         string                 `json:"conversation_id"`
	Text                   string                 `json:"text"`
	SenderID               string                 `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string                 `json:"signing_key_version,omitempty"`      // empty = session identity
	ConversationKey        []byte                 `json:"conversation_key,omitempty"`         // raw 32-byte key; nil = key cache
	ConversationKeyVersion string                 `json:"conversation_key_version,omitempty"` // empty = key cache
	// Entities are rich-text entities to embed. When nil, the SDK extracts
	// them automatically from Text; an explicit slice overrides extraction,
	// and a non-nil empty slice ([]EntityTuple{}) sends no entities.
	Entities               []EntityTuple          `json:"entities,omitempty"`
	Attachments            []AttachmentDescriptor `json:"attachments,omitempty"`
	QuickReply             *QuickReply            `json:"quick_reply,omitempty"`
	CTAs                   []CallToAction         `json:"ctas,omitempty"`
	ShouldNotify           *bool                  `json:"should_notify,omitempty"`
	TTLMsec                *int64                 `json:"ttl_msec,omitempty"`
}

// MarshalJSON preserves the distinction between a nil Entities slice (omitted,
// auto-extract) and a non-nil empty slice ([]EntityTuple{}, send no entities).
func (p EncryptMessageParams) MarshalJSON() ([]byte, error) {
	type alias EncryptMessageParams
	var entities *[]EntityTuple
	if p.Entities != nil {
		entities = &p.Entities
	}
	return json.Marshal(struct {
		alias
		Entities *[]EntityTuple `json:"entities,omitempty"`
	}{
		alias:    alias(p),
		Entities: entities,
	})
}

// EncryptForwardParams are the parameters for EncryptForward.
//
// A forward is a new message carrying another message: its full text and
// entities as ForwardedText and ForwardedEntities, and its attachments, each
// file uploaded again to this conversation, as Attachments. Text is an
// optional comment, with Entities as offsets into it. A forward with an
// empty ForwardedText needs Attachments. The identity and key fields resolve
// as in EncryptMessageParams.
type EncryptForwardParams struct {
	ConversationID         string                 `json:"conversation_id"`
	ForwardedText          string                 `json:"forwarded_text"`
	// ForwardedEntities are rich-text entities of ForwardedText. When nil,
	// extracted automatically; a non-nil empty slice sends no entities.
	ForwardedEntities      []EntityTuple          `json:"forwarded_entities,omitempty"`
	Text                   string                 `json:"text,omitempty"`
	// Entities are rich-text entities of the comment Text. When nil and
	// Text is non-empty, extracted automatically; a non-nil empty slice
	// sends no entities.
	Entities               []EntityTuple          `json:"entities,omitempty"`
	Attachments            []AttachmentDescriptor `json:"attachments,omitempty"`
	SenderID               string                 `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string                 `json:"signing_key_version,omitempty"`      // empty = session identity
	ConversationKey        []byte                 `json:"conversation_key,omitempty"`         // raw 32-byte key; nil = key cache
	ConversationKeyVersion string                 `json:"conversation_key_version,omitempty"` // empty = key cache
	ShouldNotify           *bool                  `json:"should_notify,omitempty"`
	TTLMsec                *int64                 `json:"ttl_msec,omitempty"`
}

// MarshalJSON preserves the distinction between nil and non-nil empty slices
// for ForwardedEntities and Entities.
func (p EncryptForwardParams) MarshalJSON() ([]byte, error) {
	type alias EncryptForwardParams
	var forwardedEntities, entities *[]EntityTuple
	if p.ForwardedEntities != nil {
		forwardedEntities = &p.ForwardedEntities
	}
	if p.Entities != nil {
		entities = &p.Entities
	}
	return json.Marshal(struct {
		alias
		ForwardedEntities *[]EntityTuple `json:"forwarded_entities,omitempty"`
		Entities          *[]EntityTuple `json:"entities,omitempty"`
	}{
		alias:             alias(p),
		ForwardedEntities: forwardedEntities,
		Entities:          entities,
	})
}

// EntityTuple represents a text entity: [start, end, type]. start and end
// are a non-empty half-open range [start, end) of UTF-16 code units in the
// text, so 0 <= start < end <= utf16Len(text) and neither offset may split a
// UTF-16 surrogate pair; other offsets fail the call with an error of kind
// ErrorKindInvalidInput naming them. Convert Go UTF-8 byte offsets or rune
// offsets with [UTF8ByteOffsetToUTF16] and [CodePointOffsetToUTF16].
type EntityTuple [3]interface{}

// NewEntity creates an EntityTuple. entityType is one of "url", "mention",
// "hashtag", "cashtag", "email", "address" or "phone_number"; any other
// value, an empty one included, fails the call with an error of kind
// ErrorKindInvalidInput naming it.
func NewEntity(start, end int, entityType string) EntityTuple {
	return EntityTuple{start, end, entityType}
}

// AttachmentDescriptor describes an attachment.
type AttachmentDescriptor struct {
	AttachmentType string `json:"attachment_type"` // "media", "url", or "post"
	// The media fields are always marshaled (no omitempty): core requires
	// them on "media" attachments and a zero width or height is valid, so
	// omitting zeros would be rejected. FilesizeBytes is the encrypted
	// file's size, EncryptedFileSize of its size; an empty Filename, a
	// FilesizeBytes of 0 or less, or a negative Width or Height fails the
	// send with an error of kind ErrorKindInvalidInput, as does a "url"
	// attachment with an empty URL (sent even when empty, so the error names
	// it) or a "post" one with neither RestID nor PostURL. Other variants
	// ignore the media fields.
	MediaHashKey   string  `json:"media_hash_key"`
	Width          int64   `json:"width"`
	Height         int64   `json:"height"`
	FilesizeBytes  int64   `json:"filesize_bytes"`
	Filename       string  `json:"filename"`
	MediaType      *int32  `json:"media_type,omitempty"`
	DurationMillis *int64  `json:"duration_millis,omitempty"`
	URL            string  `json:"url"`
	DisplayTitle   *string `json:"display_title,omitempty"`
	// Optional encrypted preview images for "url" attachments. Supplying a
	// display title plus a banner image makes receiving clients render a
	// full clickable preview card: start the image's upload to the
	// conversation's media store, reference the media hash key it returns
	// here, then encrypt the image with EncryptFile or FileEncryptor and the
	// message's EventB64 and finish the upload.
	BannerImage  *URLAttachmentImageDescriptor `json:"banner_image,omitempty"`
	FaviconImage *URLAttachmentImageDescriptor `json:"favicon_image,omitempty"`
	RestID       *string                       `json:"rest_id,omitempty"`
	PostURL      *string                       `json:"post_url,omitempty"`
	// PlaintextSHA256 is the base64 SHA-256 of a "media" attachment's
	// plaintext file, which recipients can check the decrypted file
	// against. The message carries and signs it, and the message is built
	// before its files are encrypted, so hash the file yourself. One that
	// is not the base64 of 32 bytes fails the send with an error of kind
	// ErrorKindInvalidInput.
	PlaintextSHA256 *string `json:"plaintext_sha256,omitempty"`
}

// URLAttachmentImageDescriptor references an encrypted preview image
// (banner or favicon) from a "url" attachment by its media hash key.
//
// FilesizeBytes and Filename are required alongside MediaHashKey: receiving
// clients' shared ingest silently discards the whole preview image when
// either is missing on the wire, so an empty Filename or a FilesizeBytes of
// 0 or less fails the send with an error of kind ErrorKindInvalidInput, as
// does a negative Width or Height. FilesizeBytes is the encrypted image's
// size, EncryptedFileSize of the image's size.
type URLAttachmentImageDescriptor struct {
	MediaHashKey  string `json:"media_hash_key"`
	FilesizeBytes int64  `json:"filesize_bytes"`
	Filename      string `json:"filename"`
	Width         *int64 `json:"width,omitempty"`
	Height        *int64 `json:"height,omitempty"`
}

// QuickReply is a quick reply carried by a text message: set exactly one of
// Request (offering selectable options) or Response (selecting one). The same
// type is decoded into TextContent.QuickReply, so a received value can be sent
// back unchanged.
type QuickReply struct {
	Request  *QuickReplyRequest  `json:"request,omitempty"`
	Response *QuickReplyResponse `json:"response,omitempty"`
}

// QuickReplyRequest offers a set of selectable options.
type QuickReplyRequest struct {
	Options QuickReplyOptionsRequest `json:"options"`
}

// QuickReplyResponse selects a previously offered option.
type QuickReplyResponse struct {
	Options QuickReplyOptionsResponse `json:"options"`
}

// QuickReplyOptionsRequest lists the options offered by a quick-reply request.
type QuickReplyOptionsRequest struct {
	ID      *string            `json:"id,omitempty"`
	Options []QuickReplyOption `json:"options,omitempty"`
}

// QuickReplyOptionsResponse identifies the option selected in a quick-reply response.
type QuickReplyOptionsResponse struct {
	RequestID        *string `json:"request_id,omitempty"`
	Metadata         *string `json:"metadata,omitempty"`
	SelectedOptionID *string `json:"selected_option_id,omitempty"`
}

// QuickReplyOption is a single selectable quick-reply option.
type QuickReplyOption struct {
	ID          *string `json:"id,omitempty"`
	Label       *string `json:"label,omitempty"`
	Metadata    *string `json:"metadata,omitempty"`
	Description *string `json:"description,omitempty"`
}

// CallToAction is a call-to-action button (label plus URL) attached to a text
// message. The same type is decoded into TextContent.CTAs, so received values
// can be sent back unchanged.
type CallToAction struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// EncryptReplyParams are the parameters for EncryptReply.
//
// The preferred reply target is ReplyToEvent — the base64 raw signed event
// being replied to — from which the SDK derives the reply preview (sequence
// id, message id, sender, text, entities, attachments) and which it embeds
// so recipients can validate the preview. The explicit ReplyTo* field
// overrides remain for callers that no longer hold the raw event. A reply
// built from them needs ReplyToMessageID, the signed message_id of the
// message it quotes: recipients treat a v1 reply that names no original as
// invalid. With ReplyToEvent, a ReplyToMessageID other than the id the event
// carries fails with an error of kind ErrorKindInvalidInput.
//
// The identity and key fields are optional overrides, and the reply's files
// work, as on EncryptMessageParams.
type EncryptReplyParams struct {
	ConversationID string `json:"conversation_id"`
	Text           string `json:"text"`
	// ReplyToEvent is the base64 raw signed event being replied to.
	ReplyToEvent string `json:"reply_to_event,omitempty"`
	// ReplyToEvents are base64 raw events held for the target message, in
	// any order (original, edits, and any key-change events; extra events
	// are ignored). The SDK classifies them, picking the original and the
	// latest edit by the original's sender. Explicit ReplyToEvent,
	// ReplyToEditEvent, and ReplyToCkces override what ReplyToEvents derives.
	ReplyToEvents []string `json:"reply_to_events,omitempty"`
	// ReplyToEditEvent is the base64 raw signed edit event, when the
	// original was edited.
	ReplyToEditEvent string `json:"reply_to_edit_event,omitempty"`
	// ReplyToCkces are base64 raw key-change events needed to decrypt the
	// original when it was encrypted under a different key version than
	// this reply.
	ReplyToCkces           []string               `json:"reply_to_ckces,omitempty"`
	SenderID               string                 `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string                 `json:"signing_key_version,omitempty"`      // empty = session identity
	ConversationKey        []byte                 `json:"conversation_key,omitempty"`         // raw 32-byte key; nil = key cache
	ConversationKeyVersion string                 `json:"conversation_key_version,omitempty"` // empty = key cache
	ReplyToSequenceID      string                 `json:"reply_to_sequence_id,omitempty"`     // empty = derived from ReplyToEvent
	ReplyToMessageID       string                 `json:"reply_to_message_id,omitempty"`      // empty = derived from ReplyToEvent
	ReplyToSenderID        string                 `json:"reply_to_sender_id,omitempty"`       // digits; empty = derived from ReplyToEvent
	ReplyToText            *string                `json:"reply_to_text,omitempty"`
	// Entities are rich-text entities for the reply body. When nil,
	// extracted automatically from Text; a non-nil empty slice sends none.
	Entities               []EntityTuple          `json:"entities,omitempty"`
	Attachments            []AttachmentDescriptor `json:"attachments,omitempty"`
	ReplyToEntities        []EntityTuple          `json:"reply_to_entities,omitempty"`
	ReplyToAttachments     []AttachmentDescriptor `json:"reply_to_attachments,omitempty"`
	// ReplyToAttachmentID is the attachment_id of the one attachment of the
	// original being replied to; empty replies to the whole message. It
	// needs ReplyToEvent, and ReplyToAttachments must stay nil: the preview
	// quotes only that attachment.
	ReplyToAttachmentID string              `json:"reply_to_attachment_id,omitempty"`
	QuickReply          *QuickReply         `json:"quick_reply,omitempty"`
	CTAs                []CallToAction      `json:"ctas,omitempty"`
	ShouldNotify        *bool               `json:"should_notify,omitempty"`
	TTLMsec             *int64              `json:"ttl_msec,omitempty"`
}

// MarshalJSON preserves the distinction between nil and non-nil empty slices
// for Entities and ReplyToEntities.
func (p EncryptReplyParams) MarshalJSON() ([]byte, error) {
	type alias EncryptReplyParams
	var entities, replyToEntities *[]EntityTuple
	if p.Entities != nil {
		entities = &p.Entities
	}
	if p.ReplyToEntities != nil {
		replyToEntities = &p.ReplyToEntities
	}
	return json.Marshal(struct {
		alias
		Entities        *[]EntityTuple `json:"entities,omitempty"`
		ReplyToEntities *[]EntityTuple `json:"reply_to_entities,omitempty"`
	}{
		alias:           alias(p),
		Entities:        entities,
		ReplyToEntities: replyToEntities,
	})
}

// EncryptReactionParams are the parameters for EncryptAddReaction/EncryptRemoveReaction.
//
// The preferred reaction target is TargetEvent — the base64 raw event being
// reacted to — from which the SDK derives ConversationID and
// TargetMessageSequenceID; the explicit fields remain as overrides for
// callers that no longer hold the raw event. The same value can be passed to
// both EncryptAddReaction and EncryptRemoveReaction.
//
// The identity and key fields are optional overrides, as on
// EncryptMessageParams.
type EncryptReactionParams struct {
	// TargetEvent is the base64 raw event being reacted to.
	TargetEvent             string `json:"target_event,omitempty"`
	Emoji                   string `json:"emoji"`
	ConversationID          string `json:"conversation_id,omitempty"`            // empty = derived from TargetEvent
	TargetMessageSequenceID string `json:"target_message_sequence_id,omitempty"` // empty = derived from TargetEvent
	SenderID                string `json:"sender_id,omitempty"`                  // empty = session identity
	SigningKeyVersion       string `json:"signing_key_version,omitempty"`        // empty = session identity
	ConversationKey         []byte `json:"conversation_key,omitempty"`           // raw 32-byte key; nil = key cache
	ConversationKeyVersion  string `json:"conversation_key_version,omitempty"`   // empty = key cache
	// TargetAttachmentID is the attachment_id of the attachment of the
	// target the reaction is for; empty reacts to the whole message. It
	// needs TargetEvent, which the SDK decrypts to check the attachment
	// belongs to it.
	TargetAttachmentID string `json:"target_attachment_id,omitempty"`
}

// EncryptEditParams are the parameters for EncryptEdit.
//
// The preferred edit target is TargetEvent — the base64 raw event of the
// message being edited — from which the SDK derives ConversationID,
// TargetMessageSequenceID and, for a v1 edit, TargetMessageID; the explicit
// fields remain as overrides for callers that no longer hold the raw event.
// TargetMessageID is the signed message_id of the message being edited: a
// v1 edit names the message it edits, so a v1 edit built without
// TargetEvent needs it, and a v0 edit names none. With TargetEvent, a
// TargetMessageID other than the id the event carries fails with an error of
// kind ErrorKindInvalidInput.
//
// The identity and key fields are optional overrides, as on
// EncryptMessageParams.
type EncryptEditParams struct {
	// TargetEvent is the base64 raw event being edited.
	TargetEvent string `json:"target_event,omitempty"`
	UpdatedText string `json:"updated_text"`
	// Entities are rich-text entities for the replacement text. When nil,
	// extracted automatically from UpdatedText; a non-nil empty slice
	// ([]EntityTuple{}) sends none and clears any entities the original carried.
	Entities                []EntityTuple       `json:"entities,omitempty"`
	ConversationID          string              `json:"conversation_id,omitempty"`            // empty = derived from TargetEvent
	TargetMessageSequenceID string              `json:"target_message_sequence_id,omitempty"` // empty = derived from TargetEvent
	TargetMessageID         string              `json:"target_message_id,omitempty"`          // empty = derived from TargetEvent
	SenderID                string              `json:"sender_id,omitempty"`                  // empty = session identity
	SigningKeyVersion       string              `json:"signing_key_version,omitempty"`        // empty = session identity
	ConversationKey         []byte              `json:"conversation_key,omitempty"`           // raw 32-byte key; nil = key cache
	ConversationKeyVersion  string              `json:"conversation_key_version,omitempty"`   // empty = key cache
}

// MarshalJSON preserves the distinction between a nil Entities slice (omitted,
// auto-extract) and a non-nil empty slice ([]EntityTuple{}, clear entities).
func (p EncryptEditParams) MarshalJSON() ([]byte, error) {
	type alias EncryptEditParams
	var entities *[]EntityTuple
	if p.Entities != nil {
		entities = &p.Entities
	}
	return json.Marshal(struct {
		alias
		Entities *[]EntityTuple `json:"entities,omitempty"`
	}{
		alias:    alias(p),
		Entities: entities,
	})
}

// ScreenCaptureChange is the setting signed by PrepareScreenCapture.
//
// Blocking names are the events X clients sign. Detection names are the
// events this SDK's verifier reconstructs.
type ScreenCaptureChange string

const (
	BlockingEnabled   ScreenCaptureChange = "BlockingEnabled"
	BlockingDisabled  ScreenCaptureChange = "BlockingDisabled"
	DetectionEnabled  ScreenCaptureChange = "DetectionEnabled"
	DetectionDisabled ScreenCaptureChange = "DetectionDisabled"
)

// GroupMembersRemoveParams are the parameters for PrepareGroupMembersRemove.
//
// PublicKeys are the identity keys of the members who stay, yours included:
// the call rotates the conversation key for them, and a member left out can't
// read what the group sends under the new key. Leave them nil and name those
// members in RemainingMemberIDs to encrypt the key to the public keys this
// Chat has stored for them (AddPublicKeys, or a SetResolvePublicKeys hook).
// Title and Description are the group's current plaintext metadata; pass each
// one the group has. Each one set is encrypted under the new key and signed
// with the removal as a key-rotation re-encryption, which recipients' decrypt
// drops rather than show as a change.
type GroupMembersRemoveParams struct {
	// PublicKeys are the identity keys of the members who stay, yours included.
	PublicKeys     []PublicKeyInput `json:"public_keys"`
	ConversationID string           `json:"conversation_id"`
	// UserIDs are the user ids being removed.
	UserIDs           []string `json:"user_ids"`
	Title             string   `json:"title,omitempty"`       // empty = unset
	Description       string   `json:"description,omitempty"` // empty = unset
	SenderID          string   `json:"sender_id,omitempty"`
	SigningKeyVersion string   `json:"signing_key_version,omitempty"`
	// RemainingMemberIDs are the user ids of the members who stay, yours
	// included. They are read only when PublicKeys is empty, to name the
	// users whose stored public keys the new key is encrypted to.
	RemainingMemberIDs []string `json:"remaining_member_ids,omitempty"`
}

// GroupLeaveParams are the parameters for PrepareGroupLeave.
//
// Leave removes the sender and does not rotate the conversation key.
// PromoteAdminID adds an admin-promotion signature.
type GroupLeaveParams struct {
	ConversationID string `json:"conversation_id"`
	// PromoteAdminID is the user promoted to admin, when the sender is the only admin.
	PromoteAdminID string `json:"promote_admin_id,omitempty"`
	// ConversationKeyVersion is the key version the removal names; its
	// signature doesn't cover it.
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"`
	SenderID               string `json:"sender_id,omitempty"`
	SigningKeyVersion      string `json:"signing_key_version,omitempty"`
}

// GroupTitleChangeParams are the parameters for PrepareGroupTitleChange.
//
// NewTitle is plaintext: the call encrypts it under the conversation key, the
// ConversationKey / ConversationKeyVersion pair or, both empty, the key cache.
type GroupTitleChangeParams struct {
	ConversationID         string `json:"conversation_id"`
	NewTitle               string `json:"new_title"`
	SenderID               string `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string `json:"signing_key_version,omitempty"`      // empty = session identity
	ConversationKey        []byte `json:"conversation_key,omitempty"`         // raw 32-byte key; nil = key cache
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"` // empty = key cache
}

// GroupAvatarChangeParams are the parameters for PrepareGroupAvatarChange.
//
// A group's avatar URL is not encrypted. NewAvatarURL is the media URL of the
// avatar image, which the app encrypts under the conversation key and uploads
// first; ConversationKeyVersion is the version of the key the image is
// encrypted under. Leave it empty to sign the version of the conversation's
// newest key in the opt-in key cache (SetCacheKeys).
type GroupAvatarChangeParams struct {
	ConversationID         string `json:"conversation_id"`
	NewAvatarURL           string `json:"new_avatar_url"`
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"` // empty = newest cached key's version
	SenderID               string `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string `json:"signing_key_version,omitempty"`      // empty = session identity
}

// GroupDescriptionChangeParams are the parameters for PrepareGroupDescriptionChange.
//
// NewDescription is plaintext: the call encrypts it under the conversation key, the
// ConversationKey / ConversationKeyVersion pair or, both empty, the key cache.
type GroupDescriptionChangeParams struct {
	ConversationID         string `json:"conversation_id"`
	NewDescription         string `json:"new_description"`
	SenderID               string `json:"sender_id,omitempty"`                // empty = session identity
	SigningKeyVersion      string `json:"signing_key_version,omitempty"`      // empty = session identity
	ConversationKey        []byte `json:"conversation_key,omitempty"`         // raw 32-byte key; nil = key cache
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"` // empty = key cache
}

// GroupAdminsAddParams are the parameters for PrepareGroupAdminsAdd.
type GroupAdminsAddParams struct {
	ConversationID    string   `json:"conversation_id"`
	UserIDs           []string `json:"user_ids"`
	SenderID          string   `json:"sender_id,omitempty"`
	SigningKeyVersion string   `json:"signing_key_version,omitempty"`
}

// GroupAdminsRemoveParams are the parameters for PrepareGroupAdminsRemove.
type GroupAdminsRemoveParams struct {
	ConversationID    string   `json:"conversation_id"`
	UserIDs           []string `json:"user_ids"`
	SenderID          string   `json:"sender_id,omitempty"`
	SigningKeyVersion string   `json:"signing_key_version,omitempty"`
}

// GroupInviteEnableParams are the parameters for PrepareGroupInviteEnable.
// A nil ExpiresAtMsec and an empty AffiliateID sign null.
type GroupInviteEnableParams struct {
	ConversationID    string `json:"conversation_id"`
	InviteURL         string `json:"invite_url"`
	ExpiresAtMsec     *int64 `json:"expires_at_msec,omitempty"`
	AffiliateID       string `json:"affiliate_id,omitempty"`
	SenderID          string `json:"sender_id,omitempty"`
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// GroupInviteDisableParams are the parameters for PrepareGroupInviteDisable.
// An empty DisabledBy uses the sender.
type GroupInviteDisableParams struct {
	ConversationID    string `json:"conversation_id"`
	DisabledBy        string `json:"disabled_by,omitempty"`
	SenderID          string `json:"sender_id,omitempty"`
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// GroupJoinRequestParams are the parameters for PrepareGroupJoinRequest.
// An empty RequestingUserID uses the sender. Set Token so RequestBody is ready
// to POST as is; the token is not signed.
type GroupJoinRequestParams struct {
	ConversationID    string `json:"conversation_id"`
	RequestingUserID  string `json:"requesting_user_id,omitempty"`
	Token             string `json:"token,omitempty"`
	SenderID          string `json:"sender_id,omitempty"`
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// GroupJoinRejectParams are the parameters for PrepareGroupJoinReject.
type GroupJoinRejectParams struct {
	ConversationID    string   `json:"conversation_id"`
	UserIDs           []string `json:"user_ids"`
	SenderID          string   `json:"sender_id,omitempty"`
	SigningKeyVersion string   `json:"signing_key_version,omitempty"`
}

// MessageTtlChangeParams are the parameters for PrepareMessageTtlChange.
type MessageTtlChangeParams struct {
	ConversationID    string `json:"conversation_id"`
	TTLMsec           int64  `json:"ttl_msec"`
	SenderID          string `json:"sender_id,omitempty"`
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// MessageTtlRemoveParams are the parameters for PrepareMessageTtlRemove.
type MessageTtlRemoveParams struct {
	ConversationID    string `json:"conversation_id"`
	SenderID          string `json:"sender_id,omitempty"`
	SigningKeyVersion string `json:"signing_key_version,omitempty"`
}

// ConversationMuteParams are the parameters for PrepareConversationMute.
// ConversationID is a group id or a one-to-one id, in either "A:B" or "A-B"
// form. Muted true signs a mute, false an unmute. SenderID and
// SigningKeyVersion are optional overrides: empty resolves from the session
// identity set via SetIdentity.
type ConversationMuteParams struct {
	ConversationID    string `json:"conversation_id"`
	Muted             bool   `json:"muted"`
	SenderID          string `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string `json:"signing_key_version,omitempty"` // empty = session identity
}

// ScreenCaptureParams are the parameters for PrepareScreenCapture.
type ScreenCaptureParams struct {
	ConversationID    string              `json:"conversation_id"`
	Change            ScreenCaptureChange `json:"change"`
	SenderID          string              `json:"sender_id,omitempty"`
	SigningKeyVersion string              `json:"signing_key_version,omitempty"`
}

// ConversationArchiveParams are the parameters for
// PrepareConversationArchive. ConversationID is a group id or a one-to-one id,
// in either "A:B" or "A-B" form. Archived true signs an archive, false an
// unarchive. SenderID and SigningKeyVersion are optional overrides: empty
// resolves from the session identity set via SetIdentity.
type ConversationArchiveParams struct {
	ConversationID    string `json:"conversation_id"`
	Archived          bool   `json:"archived"`
	SenderID          string `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string `json:"signing_key_version,omitempty"` // empty = session identity
}

// ConversationDeleteParams are the parameters for PrepareConversationDelete.
// ConversationID is a group id or a one-to-one id, in either "A:B" or "A-B"
// form. SenderID and SigningKeyVersion are optional overrides: empty resolves
// from the session identity set via SetIdentity.
type ConversationDeleteParams struct {
	ConversationID    string `json:"conversation_id"`
	SenderID          string `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string `json:"signing_key_version,omitempty"` // empty = session identity
}

// MessageDeleteParams are the parameters for PrepareMessageDelete.
//
// A delete is a signed plaintext event, not an encrypted message, so no
// conversation key is involved. SenderID and SigningKeyVersion are optional
// overrides: empty resolves from the session identity set via SetIdentity.
type MessageDeleteParams struct {
	ConversationID string `json:"conversation_id"`
	// SequenceIDs are the sequence_ids of the messages to delete.
	SequenceIDs []string `json:"sequence_ids"`
	// DeleteForAll deletes for every participant (true, own messages only)
	// or only from the caller's view (false).
	DeleteForAll      bool   `json:"delete_for_all"`
	SenderID          string `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string `json:"signing_key_version,omitempty"` // empty = session identity
}

// MarkConversationReadParams are the parameters for
// PrepareMarkConversationRead.
//
// A read receipt is a signed plaintext event, not an encrypted message, so
// no conversation key is involved. SenderID and SigningKeyVersion are
// optional overrides: empty resolves from the session identity set via
// SetIdentity.
type MarkConversationReadParams struct {
	ConversationID string `json:"conversation_id"`
	// SeenUntilSequenceID is the sequence_id of the newest event read.
	SeenUntilSequenceID string `json:"seen_until_sequence_id"`
	// SeenAtMsec is when the conversation was read, in milliseconds since
	// the Unix epoch; nil takes the current time.
	SeenAtMsec        *int64              `json:"seen_at_msec,omitempty"`
	SenderID          string              `json:"sender_id,omitempty"`           // empty = session identity
	SigningKeyVersion string `json:"signing_key_version,omitempty"` // empty = session identity
}

// DecryptEventParams are the parameters for DecryptEvent.
type DecryptEventParams struct {
	// EventB64 is the base64 event, as delivered.
	EventB64 string `json:"event_b64"`
	// ConversationKeys maps key version to the raw 32-byte conversation key,
	// from DecryptEvents or ExtractConversationKeys. Leave it nil for events
	// without message contents, or to take the keys from the opt-in key cache
	// (SetCacheKeys).
	ConversationKeys map[string][]byte `json:"conversation_keys"`
	// SigningKeys verify the event; nil or empty uses the keys stored via
	// SetSigningKeys, AddSigningKeys and AddPublicKeys.
	SigningKeys []SigningKeyEntry `json:"signing_keys,omitempty"`
}

// DecryptEventsParams are the parameters for DecryptEvents.
type DecryptEventsParams struct {
	// Events are the base64 events, as delivered. Their key changes supply
	// the conversation keys the messages among them are decrypted with.
	Events []string `json:"events"`
	// SigningKeys are the signing keys of all participants; nil or empty uses
	// the keys stored via SetSigningKeys, AddSigningKeys and AddPublicKeys.
	SigningKeys []SigningKeyEntry `json:"signing_keys,omitempty"`
}

// EncryptFileParams are the parameters for EncryptFile.
type EncryptFileParams struct {
	// File is the file to encrypt.
	File []byte `json:"file"`
	// EventB64 is the EventB64 of the payload that EncryptMessage or
	// EncryptReply returned for the message carrying the file.
	EventB64 string `json:"event_b64"`
	// MediaHashKey is the media hash key the file's upload started with, as
	// listed in the message's attachments.
	MediaHashKey string `json:"media_hash_key"`
	// ConversationKey is the raw 32-byte conversation key the message was
	// encrypted under; with ConversationKeyVersion empty too, it resolves from
	// the key cache, as for EncryptMessageParams.
	ConversationKey []byte `json:"conversation_key,omitempty"`
	// ConversationKeyVersion is the version of ConversationKey: the message's
	// key version.
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"`
}

// FileEncryptorParams are the parameters for FileEncryptor: those of
// EncryptFile apart from the file, which is fed to the encryptor.
type FileEncryptorParams struct {
	EventB64               string `json:"event_b64"`
	MediaHashKey           string `json:"media_hash_key"`
	ConversationKey        []byte `json:"conversation_key,omitempty"`         // nil = key cache
	ConversationKeyVersion string `json:"conversation_key_version,omitempty"` // empty = key cache
}

// DecryptFileParams are the parameters for DecryptFile.
type DecryptFileParams struct {
	// Encrypted is the encrypted file, as downloaded.
	Encrypted []byte `json:"encrypted"`
	// EventB64 is the base64 event of the message that carries the file, as
	// passed to DecryptEvent.
	EventB64 string `json:"event_b64"`
	// ConversationKeys is the conversation's key map, as passed to
	// DecryptEvent; it must hold the key for the message's version. Leave it
	// nil (or empty) to take the conversation's keys from the opt-in key
	// cache (SetCacheKeys).
	ConversationKeys map[string][]byte `json:"conversation_keys"`
	// MediaHashKey is the file's media hash key from the decrypted message: a
	// media attachment, a link card's banner or favicon, or media quoted in
	// its reply preview.
	MediaHashKey string `json:"media_hash_key"`
}

// FileDecryptorParams are the parameters for FileDecryptor: those of
// DecryptFile apart from the encrypted file, which is fed to the decryptor.
type FileDecryptorParams struct {
	EventB64         string            `json:"event_b64"`
	ConversationKeys map[string][]byte `json:"conversation_keys"` // nil or empty = key cache
	MediaHashKey     string            `json:"media_hash_key"`
}

// EncryptFileWithKeyParams are the parameters for EncryptFileWithKey: a file
// under a key you already hold rather than a file attached to a message, such
// as a group's avatar image under the conversation key whose version is signed
// next to the avatar URL, or an app's own files at rest.
type EncryptFileWithKeyParams struct {
	// File is the file to encrypt.
	File []byte `json:"file"`
	// Key is the raw 32-byte key to encrypt the file under, such as a
	// conversation key.
	Key []byte `json:"key"`
}

// DecryptFileWithKeyParams are the parameters for DecryptFileWithKey.
type DecryptFileWithKeyParams struct {
	// Encrypted is the encrypted file, as downloaded.
	Encrypted []byte `json:"encrypted"`
	// Key is the raw 32-byte key the file was encrypted under.
	Key []byte `json:"key"`
}

// ActionSignature authenticates a conversation key change, group change,
// message delete, or read receipt. It is shaped as an entry of a request's
// action_signatures: the signature is nested under message_event_signature.
type ActionSignature struct {
	MessageID                 string                `json:"message_id"`
	EncodedMessageEventDetail string                `json:"encoded_message_event_detail"`
	MessageEventSignature     MessageEventSignature `json:"message_event_signature"`
}

// MessageEventSignature is the signature of an ActionSignature.
// For direct user actions, the four top-level fields are populated and
// ThirdPartyAppSignature is nil. In connected-app mode, all four top-level
// fields are empty (omitted in JSON) and ThirdPartyAppSignature carries the
// signature.
type MessageEventSignature struct {
	Signature        string `json:"signature,omitempty"`
	SignatureVersion string `json:"signature_version,omitempty"`
	PublicKeyVersion string `json:"public_key_version,omitempty"`
	// SigningPublicKey is the signer's base64 signing public key, as
	// GetPublicKeys returns it.
	SigningPublicKey string `json:"signing_public_key,omitempty"`
	// ThirdPartyAppSignature is set when prepared in connected-app mode (all
	// top-level signature fields are empty/omitted).
	ThirdPartyAppSignature *ThirdPartyAppSignature `json:"third_party_app_signature,omitempty"`
}

// PreparedAction holds the signed actions for a request that does not rotate a
// conversation key: the action_signatures it carries. Returned by
// PrepareMessageDelete, PrepareMarkConversationRead, and the group-action
// prepares other than PrepareGroupMembersRemove; PrepareGroupLeave returns one
// entry per signed event.
type PreparedAction struct {
	ActionSignatures   []ActionSignature `json:"action_signatures"`
	RestConversationID string            `json:"rest_conversation_id"`
	RequestBody        json.RawMessage   `json:"request_body"`
}

// PreparedGroupMetadataChange is a signed group title or description change,
// returned by PrepareGroupTitleChange and PrepareGroupDescriptionChange.
type PreparedGroupMetadataChange struct {
	// EncryptedValue is the value encrypted under the conversation key,
	// base64: the title or description the request sends.
	EncryptedValue string `json:"encrypted_value"`
	// ConversationKeyVersion is the version of the key the value is
	// encrypted under.
	ConversationKeyVersion string            `json:"conversation_key_version"`
	ActionSignatures       []ActionSignature `json:"action_signatures"`
	RestConversationID     string            `json:"rest_conversation_id"`
	RequestBody            json.RawMessage   `json:"request_body"`
}

// orEmpty returns a non-nil slice so JSON marshals it as [] rather than null.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// orEmptyKeys returns a non-nil map so JSON marshals it as {} rather than
// null.
func orEmptyKeys(keys map[string][]byte) map[string][]byte {
	if keys == nil {
		return map[string][]byte{}
	}
	return keys
}

// orEmptyBytes returns a non-nil slice so JSON marshals it as "" rather
// than null.
func orEmptyBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// EventMeta contains common metadata for all events.
type EventMeta struct {
	SequenceID     *string `json:"sequence_id,omitempty"`
	ID             *string `json:"id,omitempty"`
	SenderID       *string `json:"sender_id,omitempty"`
	ConversationID *string `json:"conversation_id,omitempty"`
	CreatedAtMsec  *int64  `json:"created_at_msec,omitempty"`
}

// Event is a decrypted event from the X Chat API.
// Use the Type field to determine which variant it is,
// then access the appropriate fields.
type Event struct {
	// Type is the discriminator selecting the variant: "Message", "KeyChange", "GroupChange", …
	Type string `json:"type"`
	// Remaining fields are decoded based on Type
	raw json.RawMessage
}

// UnmarshalJSON implements custom JSON unmarshaling for Event.
func (e *Event) UnmarshalJSON(data []byte) error {
	e.raw = data
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return err
	}
	e.Type = peek.Type
	return nil
}

// AsMessage decodes the event as a Message. Returns nil if type != "Message".
func (e *Event) AsMessage() *Message {
	if e.Type != "Message" {
		return nil
	}
	var msg Message
	if err := json.Unmarshal(e.raw, &msg); err != nil {
		return nil
	}
	return &msg
}

// AsKeyChange decodes the event as a KeyChangeEvent.
func (e *Event) AsKeyChange() *KeyChangeEvent {
	if e.Type != "KeyChange" {
		return nil
	}
	var kc KeyChangeEvent
	if err := json.Unmarshal(e.raw, &kc); err != nil {
		return nil
	}
	return &kc
}

// AsGroupChange decodes the event as a GroupChangeEvent.
func (e *Event) AsGroupChange() *GroupChangeEvent {
	if e.Type != "GroupChange" {
		return nil
	}
	var gc GroupChangeEvent
	if err := json.Unmarshal(e.raw, &gc); err != nil {
		return nil
	}
	return &gc
}

// Raw returns the raw JSON bytes of the event for custom decoding.
func (e *Event) Raw() json.RawMessage {
	return e.raw
}

// Message is a decrypted chat message.
type Message struct {
	EventMeta
	Content                MessageContent       `json:"content"`
	ConversationKeyVersion *string              `json:"conversation_key_version,omitempty"`
	Verified               bool                 `json:"verified"`
	ShouldNotify           *bool                `json:"should_notify,omitempty"`
	TTLMsec                *int64               `json:"ttl_msec,omitempty"`
	Attachments            []json.RawMessage    `json:"attachments,omitempty"`
	MediaHashes            []MediaHashReference `json:"media_hashes,omitempty"`
	// ReplyPreviewValidation is the outcome of validating the reply preview
	// against the raw signed original event embedded in it: "Valid" when the
	// raw event verified and the preview matches the original, "Invalid" when
	// it did not (treat the preview as untrusted), and empty when the message
	// carries no preview or the preview carries no raw event.
	ReplyPreviewValidation string `json:"reply_preview_validation,omitempty"`
}

// Text returns the message text if this is a text message.
func (m *Message) Text() string {
	if m.Content.ContentType == "Text" && m.Content.TextContent != nil {
		return m.Content.TextContent.Text
	}
	return ""
}

// MessageContent wraps the content of a decrypted message.
type MessageContent struct {
	// ContentType is the discriminator: "Text", "Reaction", "ReactionRemoved", "Edit", …
	ContentType string `json:"content_type"`
	// Populated for Text messages
	TextContent *TextContent `json:"-"`
	// Populated for Reaction messages
	ReactionContent *ReactionContent `json:"-"`
	// Populated for Edit messages
	EditContent *EditContent `json:"-"`
	// Raw JSON for custom decoding
	raw json.RawMessage
}

// UnmarshalJSON implements custom unmarshaling for MessageContent.
func (mc *MessageContent) UnmarshalJSON(data []byte) error {
	mc.raw = data
	var peek struct {
		ContentType string `json:"content_type"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return err
	}
	mc.ContentType = peek.ContentType

	switch peek.ContentType {
	case "Text":
		var tc TextContent
		if err := json.Unmarshal(data, &tc); err == nil {
			mc.TextContent = &tc
		}
	case "Reaction", "ReactionRemoved":
		var rc ReactionContent
		if err := json.Unmarshal(data, &rc); err == nil {
			mc.ReactionContent = &rc
		}
	case "Edit":
		var ec EditContent
		if err := json.Unmarshal(data, &ec); err == nil {
			mc.EditContent = &ec
		}
	}
	return nil
}

// EditContent contains the fields for a message edit.
type EditContent struct {
	TargetMessageSequenceID string          `json:"target_message_sequence_id"`
	TargetMessageID         string          `json:"target_message_id,omitempty"`
	UpdatedText             string          `json:"updated_text"`
	Entities                json.RawMessage `json:"entities,omitempty"`
}

// TextContent contains the fields for a text message.
type TextContent struct {
	Text              string          `json:"text"`
	Entities          json.RawMessage `json:"entities,omitempty"`
	Attachments       json.RawMessage `json:"attachments,omitempty"`
	ReplyingToPreview json.RawMessage `json:"replying_to_preview,omitempty"`
	ForwardedMessage  json.RawMessage `json:"forwarded_message,omitempty"`
	SentFrom          json.RawMessage `json:"sent_from,omitempty"`
	QuickReply        *QuickReply     `json:"quick_reply,omitempty"`
	CTAs              []CallToAction  `json:"ctas,omitempty"`
}

// ReactionContent contains the fields for a reaction message.
type ReactionContent struct {
	Emoji string `json:"emoji"`
	// TargetMessageSequenceID is the sequence_id of the message reacted to.
	TargetMessageSequenceID string `json:"target_message_sequence_id"`
	// TargetAttachmentID is the attachment_id of the attachment of the
	// target the reaction is for; empty when it is for the whole message.
	TargetAttachmentID string `json:"target_attachment_id,omitempty"`
}

// MediaHashReference is a reference to a media hash key found in attachments.
type MediaHashReference struct {
	Source       string `json:"source"`
	MediaHashKey string `json:"media_hash_key"`
}

// KeyChangeEvent indicates a conversation key rotation.
type KeyChangeEvent struct {
	EventMeta
	ConversationKeyVersion       string                       `json:"conversation_key_version"`
	ConversationParticipantKeys  []ConversationParticipantKey `json:"conversation_participant_keys"`
	ConnectedAppConversationKeys []ConversationParticipantKey `json:"connected_app_conversation_keys,omitempty"`
	Verified                     bool                         `json:"verified"`
}

// FindKeyForUser returns the encrypted key for a specific user (participant or connected app owner).
func (kc *KeyChangeEvent) FindKeyForUser(userID string) *ConversationParticipantKey {
	for i := range kc.ConversationParticipantKeys {
		if kc.ConversationParticipantKeys[i].UserID == userID {
			return &kc.ConversationParticipantKeys[i]
		}
	}
	for i := range kc.ConnectedAppConversationKeys {
		if kc.ConnectedAppConversationKeys[i].UserID == userID {
			return &kc.ConnectedAppConversationKeys[i]
		}
	}
	return nil
}

// GroupChangeEvent indicates a group membership or settings change.
type GroupChangeEvent struct {
	EventMeta
	Change   json.RawMessage `json:"change"`
	Verified bool            `json:"verified"`
}

// GroupText is a group title or description as a received event carries it:
// the title of a Created group change, the new_title of a TitleChanged one and
// the new_description of a DescriptionChanged one. Kind "Text" carries Text:
// the value decrypted, or the plaintext an event that names no key version
// carries. Kind "Unavailable" carries Raw: a value the SDK could not decrypt,
// as the event carries it. 0.5.x apps sent titles as plaintext while naming a
// key version, so show Raw when a title isn't decryptable. A member removal
// re-encrypts the title and description under the new key; those
// re-encryptions aren't changes, and decrypt drops them.
type GroupText struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
	Raw  string `json:"raw,omitempty"`
}

// TypingEvent indicates someone is typing.
type TypingEvent struct {
	EventMeta
}

// ReadReceiptEvent indicates a conversation was marked as read.
type ReadReceiptEvent struct {
	EventMeta
	// SeenUntilSequenceID is the sequence_id of the newest event read.
	SeenUntilSequenceID *string `json:"seen_until_sequence_id,omitempty"`
	SeenAtMsec          *int64  `json:"seen_at_msec,omitempty"`
	Verified            bool    `json:"verified"`
}
