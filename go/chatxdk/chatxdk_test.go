package chatxdk

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sdkVectors struct {
	IdentityPrivateB64             string   `json:"identity_private_b64"`
	SigningPrivateB64              string   `json:"signing_private_b64"`
	PrivateKeysConcatB64           string   `json:"private_keys_concat_b64"`
	MessageUTF8                    string   `json:"message_utf8"`
	ConversationKeyB64             string   `json:"conversation_key_b64"`
	PlaintextB64                   string   `json:"plaintext_b64"`
	IdentityPublicB64              string   `json:"identity_public_b64"`
	SigningPublicB64               string   `json:"signing_public_b64"`
	SignatureB64                   string   `json:"signature_b64"`
	IdentityPublicKeySignatureB64  string   `json:"identity_public_key_signature_b64"`
	EventFailureB64                string   `json:"event_failure_b64"`
	EventGroupDescriptionB64       string   `json:"event_group_description_b64"`
	EventGroupDescription          string   `json:"event_group_description"`
	EventGroupID                   string   `json:"event_group_id"`
	EventGroupCreateB64            string   `json:"event_group_create_b64"`
	EventGroupCreateKeyB64         string   `json:"event_group_create_conversation_key_b64"`
	EventGroupCreateKeyVersion     string   `json:"event_group_create_conversation_key_version"`
	EventGroupCreateEncryptedTitle string   `json:"event_group_create_encrypted_title"`
	EventGroupTitle                string   `json:"event_group_title"`
	EventGroupAvatarChangeB64      string   `json:"event_group_avatar_change_b64"`
	EventGroupAvatarURL            string   `json:"event_group_avatar_url"`
	EventGroupRemovalFlowB64       []string `json:"event_group_removal_flow_b64"`
	EventGroupRemovalDropped       []int    `json:"event_group_removal_dropped_indices"`
	EventGroupRemovalKeyVersion    string   `json:"event_group_removal_conversation_key_version"`
	EventGroupRemovedMemberID      string   `json:"event_group_removed_member_id"`
	EventGroupRenamedTitle         string   `json:"event_group_renamed_title"`
	EventKeyChangeB64              string   `json:"event_key_change_b64"`
	EventMessageB64                string   `json:"event_message_b64"`
	EventReplyValidB64             string   `json:"event_reply_valid_b64"`
	EventReplyForgedB64            string   `json:"event_reply_forged_b64"`
	EventGarbageB64                string   `json:"event_garbage_b64"`
	EventSenderID                  string   `json:"event_sender_id"`
	EventConversationID            string   `json:"event_conversation_id"`
	EventConversationKeyVersion    string   `json:"event_conversation_key_version"`
	EventSigningKeyVersion         string   `json:"event_signing_key_version"`
	EventRecipientKeyVersion       string   `json:"event_recipient_key_version"`
	EventMessageText               string   `json:"event_message_text"`
	EventReplyText                 string   `json:"event_reply_text"`

	MessageKeyConversationKeyHex          string `json:"message_key_conversation_key_hex"`
	MessageKeyConversationKeyVersion      string `json:"message_key_conversation_key_version"`
	MessageKeySenderID                    string `json:"message_key_sender_id"`
	MessageKeyShortConversationKeyHex     string `json:"message_key_short_conversation_key_hex"`
	MessageKeyShortConversationKeyVersion string `json:"message_key_short_conversation_key_version"`
	MessageKeyShortSenderID               string `json:"message_key_short_sender_id"`
	EventMessageKeyB64                    string `json:"event_message_key_b64"`
	EventMessageKeyText                   string `json:"event_message_key_text"`
	EventMessageKeyShortB64               string `json:"event_message_key_short_b64"`
	EventMessageKeyShortText              string `json:"event_message_key_short_text"`
	EventKeyChangeMessageKeyB64           string `json:"event_key_change_message_key_b64"`
	EventReplyMessageKeyB64               string `json:"event_reply_message_key_b64"`
	EventReplyMessageKeyText              string `json:"event_reply_message_key_text"`
	EventReplyNamedB64                    string `json:"event_reply_named_b64"`
	EventReplyNamedText                   string `json:"event_reply_named_text"`
	MediaFirstHashKey                     string `json:"media_first_hash_key"`
	MediaFirstEncryptedB64                string `json:"media_first_encrypted_b64"`
	MediaFirstPlaintextB64                string `json:"media_first_plaintext_b64"`
	MediaSecondHashKey                    string `json:"media_second_hash_key"`
	MediaSecondEncryptedB64               string `json:"media_second_encrypted_b64"`
	MediaSecondPlaintextB64               string `json:"media_second_plaintext_b64"`
	MediaShortHashKey                     string `json:"media_short_hash_key"`
	MediaShortEncryptedB64                string `json:"media_short_encrypted_b64"`
	MediaShortPlaintextB64                string `json:"media_short_plaintext_b64"`
	EventLinkCardB64                      string `json:"event_link_card_b64"`
	MediaBannerHashKey                    string `json:"media_banner_hash_key"`
	MediaBannerEncryptedB64               string `json:"media_banner_encrypted_b64"`
	MediaBannerPlaintextB64               string `json:"media_banner_plaintext_b64"`
	MediaFaviconHashKey                   string `json:"media_favicon_hash_key"`
	MediaFaviconEncryptedB64              string `json:"media_favicon_encrypted_b64"`
	MediaFaviconPlaintextB64              string `json:"media_favicon_plaintext_b64"`
	EventConversationKeyMediaB64          string `json:"event_conversation_key_media_b64"`
	MediaConversationKeyHashKey           string `json:"media_conversation_key_hash_key"`
	MediaConversationKeyEncryptedB64      string `json:"media_conversation_key_encrypted_b64"`
	MediaConversationKeyPlaintextB64      string `json:"media_conversation_key_plaintext_b64"`
	EventUnencryptedB64                   string `json:"event_unencrypted_b64"`
	EventUnencryptedBeforeEncryptionB64   string `json:"event_unencrypted_before_encryption_b64"`
	EventUnencryptedBeforeEncryptionText  string `json:"event_unencrypted_before_encryption_text"`
	EventUnencryptedText                  string `json:"event_unencrypted_text"`
	EventUnencryptedOtherConversationID   string `json:"event_unencrypted_other_conversation_id"`
	EventUnencryptedOtherConversationB64  string `json:"event_unencrypted_other_conversation_b64"`
	EventUnencryptedOtherConversationText string `json:"event_unencrypted_other_conversation_text"`
	EventUnsignedReadReceiptB64           string `json:"event_unsigned_read_receipt_b64"`
	MediaUnencryptedHashKey               string `json:"media_unencrypted_hash_key"`
	PayloadMessageV10Cev1                 string `json:"payload_message_v10_cev1"`
	PayloadMessageV10                     string `json:"payload_message_v10"`
	SignatureV10Cev1PublicKeyB64          string `json:"signature_v10_cev1_public_key_b64"`
	SignatureV10Cev1B64                   string `json:"signature_v10_cev1_b64"`
}

// eventSigningKeys builds the SigningKeyEntry list matching the fixture's
// event vectors (sender id, key version, and identity binding).
func (v sdkVectors) eventSigningKeys() []SigningKeyEntry {
	return v.signingKeysFor(v.EventSenderID)
}

// signingKeysFor registers the fixture signing key to each of userIDs.
func (v sdkVectors) signingKeysFor(userIDs ...string) []SigningKeyEntry {
	entries := make([]SigningKeyEntry, 0, len(userIDs))
	for _, userID := range userIDs {
		entries = append(entries, SigningKeyEntry{
			UserID:                     userID,
			PublicKeyVersion:           v.EventSigningKeyVersion,
			PublicKey:                  v.SigningPublicB64,
			IdentityPublicKey:          v.IdentityPublicB64,
			IdentityPublicKeySignature: v.IdentityPublicKeySignatureB64,
		})
	}
	return entries
}

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := HexToBytes(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func mustMessage(t *testing.T, event *Event, err error) *Message {
	t.Helper()
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil {
		t.Fatalf("expected a Message event, got %q", event.Type)
	}
	return msg
}

func loadVectors(t *testing.T) sdkVectors {
	t.Helper()
	// This file: go/chatxdk/chatxdk_test.go
	// Vectors:   tests/fixtures/sdk_vectors.json (2 directories up)
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..")
	path := filepath.Join(root, "tests", "fixtures", "sdk_vectors.json")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to load sdk_vectors.json: %v", err)
	}
	var v sdkVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("failed to parse sdk_vectors.json: %v", err)
	}
	return v
}

// conversationKey decodes the fixture's base64 conversation key into the raw
// 32 bytes the SDK's key-typed APIs take.
func (v sdkVectors) conversationKey(t *testing.T) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(v.ConversationKeyB64)
	if err != nil {
		t.Fatalf("failed to decode conversation_key_b64: %v", err)
	}
	return key
}

// conversationKeys is the key map of the fixture conversation key, which opens
// the conversation-key media message and the reply vectors.
func (v sdkVectors) conversationKeys(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{v.EventConversationKeyVersion: v.conversationKey(t)}
}

// messageKeyConversationKeys is the key map that opens the message-key and
// link-card vectors.
func (v sdkVectors) messageKeyConversationKeys(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{v.MessageKeyConversationKeyVersion: mustDecodeHex(t, v.MessageKeyConversationKeyHex)}
}

// openMedia decrypts media whole and in 700-byte chunks on a fresh instance,
// failing the test unless both succeed and agree.
func openMedia(t *testing.T, eventB64 string, keys map[string][]byte, mediaHashKey, encryptedB64 string) []byte {
	t.Helper()
	chat := New()
	defer chat.Close()
	encrypted := mustDecodeB64(t, encryptedB64)
	whole, err := chat.DecryptFile(DecryptFileParams{
		Encrypted: encrypted, EventB64: eventB64, ConversationKeys: keys, MediaHashKey: mediaHashKey,
	})
	if err != nil {
		t.Fatalf("DecryptFile(%s): %v", mediaHashKey, err)
	}
	dec, err := chat.FileDecryptor(FileDecryptorParams{
		EventB64: eventB64, ConversationKeys: keys, MediaHashKey: mediaHashKey,
	})
	if err != nil {
		t.Fatalf("FileDecryptor(%s): %v", mediaHashKey, err)
	}
	defer dec.Close()
	var incremental []byte
	for i := 0; i < len(encrypted); i += 700 {
		out, err := dec.Push(encrypted[i:min(i+700, len(encrypted))])
		if err != nil {
			t.Fatalf("Push(%s): %v", mediaHashKey, err)
		}
		incremental = append(incremental, out...)
	}
	out, err := dec.Finish()
	if err != nil {
		t.Fatalf("Finish(%s): %v", mediaHashKey, err)
	}
	if !bytes.Equal(append(incremental, out...), whole) {
		t.Fatalf("incremental and whole decryption of %s differ", mediaHashKey)
	}
	return whole
}

// privateKeys decodes the fixture's base64 private-key blob into the raw
// bytes ImportKeys takes.
func (v sdkVectors) privateKeys(t *testing.T) []byte {
	t.Helper()
	keys, err := base64.StdEncoding.DecodeString(v.PrivateKeysConcatB64)
	if err != nil {
		t.Fatalf("failed to decode private_keys_concat_b64: %v", err)
	}
	return keys
}

func TestPublicKeysAndSignature(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	if chat == nil {
		t.Fatal("New() returned nil")
	}
	defer chat.Close()

	// Import keys
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if !chat.IsUnlocked() {
		t.Fatal("expected IsUnlocked() == true after ImportKeys")
	}

	// Public keys must match fixture
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	if keys.Identity != v.IdentityPublicB64 {
		t.Errorf("identity key mismatch:\ngot  %s\nwant %s", keys.Identity, v.IdentityPublicB64)
	}
	if keys.Signing != v.SigningPublicB64 {
		t.Errorf("signing key mismatch:\ngot  %s\nwant %s", keys.Signing, v.SigningPublicB64)
	}

	// Deterministic signature must match fixture (raw bytes out, fixture is base64)
	sig, err := chat.Sign([]byte(v.MessageUTF8))
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if base64.StdEncoding.EncodeToString(sig) != v.SignatureB64 {
		t.Errorf("signature mismatch:\ngot  %s\nwant %s", base64.StdEncoding.EncodeToString(sig), v.SignatureB64)
	}

	// Verify: valid
	valid, err := chat.Verify(v.SigningPublicB64, sig, []byte(v.MessageUTF8))
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !valid {
		t.Error("expected valid signature, got invalid")
	}

	// Verify: tampered data
	valid, err = chat.Verify(v.SigningPublicB64, sig, []byte(v.MessageUTF8+"!"))
	if err != nil {
		t.Fatalf("Verify (tampered) failed: %v", err)
	}
	if valid {
		t.Error("expected invalid signature for tampered data, got valid")
	}
}

// Sign refuses data only the SDK signs: an event signature payload and a
// public key. Data that only resembles a payload is application data.
func TestSignRefusesDataOnlyTheSDKSigns(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	identity, err := base64.StdEncoding.DecodeString(v.IdentityPublicB64)
	if err != nil {
		t.Fatalf("decode identity key: %v", err)
	}
	keyChange := "ConversationKeyChangeEvent,mk1,1001,1001:1002,1800000000000,a2V5"
	for _, data := range [][]byte{[]byte(keyChange), identity} {
		if _, err := chat.Sign(data); err == nil || !strings.Contains(err.Error(), "only the SDK signs") {
			t.Errorf("Sign(%q) error = %v, want a refusal", data, err)
		}
	}
	if sig, err := chat.Sign([]byte(" " + keyChange)); err != nil || len(sig) != 64 {
		t.Errorf("Sign of application data: %d bytes, %v", len(sig), err)
	}
}

func TestECIESConversationKeyRoundtrip(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Prepare a key change for ourselves, then decrypt our own participant key.
	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	prep, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "conv-1",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	if len(prep.ConversationParticipantKeys) != 1 {
		t.Fatalf("expected 1 participant key, got %d", len(prep.ConversationParticipantKeys))
	}

	decrypted, err := chat.DecryptConversationKey(prep.ConversationParticipantKeys[0].EncryptedConversationKey)
	if err != nil {
		t.Fatalf("DecryptConversationKey failed: %v", err)
	}
	if !bytes.Equal(decrypted, prep.ConversationKey) {
		t.Errorf("decrypted key mismatch:\ngot  %x\nwant %x", decrypted, prep.ConversationKey)
	}
}

func TestEncryptMessageSmokeAndInvalidImport(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	// Invalid import (1 byte, not 32 or 64)
	err := chat.ImportKeys(ImportKeysParams{Keys: []byte{0x00}})
	if err == nil {
		t.Error("expected error for invalid key import, got nil")
	}

	// Import valid keys
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Encrypt a message using the raw conversation key directly.
	// The fixture key is the pre-decrypted 32-byte key — pass it straight
	// to EncryptMessage without going through ECIES.
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               "1001",
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "hello from Go",
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
	// The SDK generates and returns the message id.
	if payload.MessageID == "" {
		t.Error("expected non-empty message_id")
	}
}

func TestLockAndUnlockState(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	if chat.IsUnlocked() {
		t.Error("expected locked initially")
	}

	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if !chat.IsUnlocked() {
		t.Error("expected unlocked after import")
	}

	chat.Lock()
	if chat.IsUnlocked() {
		t.Error("expected locked after Lock()")
	}
}

func TestUtilityHelpers(t *testing.T) {
	for plaintextSize, want := range map[uint64]uint64{
		0: 24, 1: 42, 1024: 1065, 1025: 1083,
	} {
		got, err := EncryptedFileSize(plaintextSize)
		if err != nil {
			t.Fatalf("EncryptedFileSize(%d): %v", plaintextSize, err)
		}
		if got != want {
			t.Fatalf("EncryptedFileSize(%d): got %d want %d", plaintextSize, got, want)
		}
	}
	if _, err := EncryptedFileSize(^uint64(0)); err == nil {
		t.Fatal("expected overflow error")
	}

	// Base64 / hex roundtrip (parity with core utils tests)
	b64, err := BytesToBase64([]byte("Hello, World!"))
	if err != nil {
		t.Fatalf("BytesToBase64: %v", err)
	}
	raw, err := Base64ToBytes(b64)
	if err != nil {
		t.Fatalf("Base64ToBytes: %v", err)
	}
	if string(raw) != "Hello, World!" {
		t.Fatalf("base64 roundtrip: got %q", raw)
	}

	hexStr, err := BytesToHex([]byte{0xde, 0xad, 0xbe, 0xef})
	if err != nil {
		t.Fatalf("BytesToHex: %v", err)
	}
	if hexStr != "deadbeef" {
		t.Fatalf("BytesToHex: got %q", hexStr)
	}
	back, err := HexToBytes(hexStr)
	if err != nil {
		t.Fatalf("HexToBytes: %v", err)
	}
	if !bytes.Equal(back, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("hex roundtrip: got %v", back)
	}
	if _, err := HexToBytes("xyz"); err == nil {
		t.Fatal("expected error for invalid hex")
	}

	// MIME: PNG magic (needs >= 12 bytes for this detector)
	pngMagic := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0}
	mime, err := DetectMimeType(pngMagic)
	if err != nil {
		t.Fatalf("DetectMimeType: %v", err)
	}
	if mime != "image/png" {
		t.Fatalf("DetectMimeType: got %q want image/png", mime)
	}

	// Dimensions: minimal IHDR-style header (same construction as core tests)
	png := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	png = append(png, 0, 0, 0, 13)
	png = append(png, []byte("IHDR")...)
	var wh [8]byte
	binary.BigEndian.PutUint32(wh[0:4], 100)
	binary.BigEndian.PutUint32(wh[4:8], 200)
	png = append(png, wh[:]...)
	dims, err := DetectImageDimensions(png)
	if err != nil {
		t.Fatalf("DetectImageDimensions: %v", err)
	}
	if dims == nil || dims.Width != 100 || dims.Height != 200 {
		t.Fatalf("DetectImageDimensions: got %+v", dims)
	}
}

func TestExportImportRoundtrip(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	// Locked: ExportKeys fails, as the core does with no identity key.
	locked, err := chat.ExportKeys()
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidState || locked != nil {
		t.Fatalf("ExportKeys (locked): %v, %v", locked, err)
	}

	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Export: raw private key bytes
	exported, err := chat.ExportKeys()
	if err != nil {
		t.Fatalf("ExportKeys failed: %v", err)
	}
	if len(exported) == 0 {
		t.Fatal("expected non-empty exported keys")
	}
	if base64.StdEncoding.EncodeToString(exported) != v.PrivateKeysConcatB64 {
		t.Error("exported key bytes do not match the imported fixture keys")
	}

	// Lock and re-import
	chat.Lock()
	if err := chat.ImportKeys(ImportKeysParams{Keys: exported}); err != nil {
		t.Fatalf("ImportKeys (re-import) failed: %v", err)
	}

	// Keys should still match
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	if keys.Identity != v.IdentityPublicB64 {
		t.Error("identity key mismatch after re-import")
	}
}

func TestPrepareConversationKeyChangeGeneratesRandomKey(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	prep, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "conv-1",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}

	if len(prep.ConversationKey) != 32 {
		t.Fatalf("expected 32-byte key, got %d bytes", len(prep.ConversationKey))
	}

	// Two prepared changes must produce different keys (random).
	prep2, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "conv-1",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange (2nd) failed: %v", err)
	}
	if bytes.Equal(prep.ConversationKey, prep2.ConversationKey) {
		t.Error("two prepared conversation keys should not be identical")
	}
}

func TestGenerateKeypairs(t *testing.T) {
	chat := New()
	defer chat.Close()

	payload, err := chat.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs failed: %v", err)
	}
	if payload == nil {
		t.Fatal("expected non-nil payload")
	}
	if payload.PublicKey.PublicKey == "" {
		t.Error("expected non-empty public_key")
	}
	if payload.PublicKey.SigningPublicKey == "" {
		t.Error("expected non-empty signing_public_key")
	}
	if payload.PublicKey.IdentityPublicKeySignature == "" {
		t.Error("expected non-empty identity_public_key_signature")
	}
	if payload.PublicKey.RegistrationMethod == "" {
		t.Error("expected non-empty registration_method")
	}

	// After GenerateKeypairs the SDK should be unlocked
	if !chat.IsUnlocked() {
		t.Error("expected IsUnlocked() == true after GenerateKeypairs")
	}
}

func TestGetPublicKeyFingerprint(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	// Before import: should error
	_, err := chat.GetPublicKeyFingerprint()
	if err == nil {
		t.Error("expected error before importing keys")
	}

	// Import keys, then get fingerprint
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	fp, err := chat.GetPublicKeyFingerprint()
	if err != nil {
		t.Fatalf("GetPublicKeyFingerprint failed: %v", err)
	}
	if fp == "" {
		t.Error("expected non-empty fingerprint")
	}

	// Fingerprint should be deterministic for the same key
	fp2, err := chat.GetPublicKeyFingerprint()
	if err != nil {
		t.Fatalf("GetPublicKeyFingerprint (2nd) failed: %v", err)
	}
	if fp != fp2 {
		t.Errorf("fingerprint not deterministic: %q vs %q", fp, fp2)
	}
}

func TestHasIdentityKey(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	// Before import
	if chat.HasIdentityKey() {
		t.Error("expected HasIdentityKey() == false before import")
	}

	// After import
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if !chat.HasIdentityKey() {
		t.Error("expected HasIdentityKey() == true after import")
	}

	// After lock
	chat.Lock()
	if chat.HasIdentityKey() {
		t.Error("expected HasIdentityKey() == false after Lock()")
	}
}

// SetRejectUnverified decides whether a message from a sender whose signing
// key the chat lacks is rejected or returned unverified.
func TestSetRejectUnverified(t *testing.T) {
	chat := New()
	defer chat.Close()
	sender := New()
	defer sender.Close()
	for _, c := range []*Chat{chat, sender} {
		if _, err := c.GenerateKeypairs(); err != nil {
			t.Fatalf("GenerateKeypairs failed: %v", err)
		}
	}
	conversationKey := make([]byte, 32)
	payload, err := sender.EncryptMessage(EncryptMessageParams{
		SenderID:               "910005",
		SigningKeyVersion:      "1",
		ConversationID:         "910004:910005",
		Text:                   "hi",
		ConversationKey:        conversationKey,
		ConversationKeyVersion: "1",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	received := DecryptEventParams{EventB64: payload.EventB64, ConversationKeys: map[string][]byte{"1": conversationKey}}

	if _, err := chat.DecryptEvent(received); err == nil {
		t.Fatal("an unverified message decrypted under the default policy")
	}
	chat.SetRejectUnverified(false)
	event, err := chat.DecryptEvent(received)
	if err != nil {
		t.Fatalf("DecryptEvent with rejection off failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil || msg.Text() != "hi" || msg.Verified {
		t.Fatalf("want the message returned unverified, got %+v", msg)
	}
	chat.SetRejectUnverified(true)
	if _, err := chat.DecryptEvent(received); err == nil {
		t.Fatal("an unverified message decrypted once rejection was back on")
	}
}

func TestVerifyKeyBinding(t *testing.T) {
	chat := New()
	defer chat.Close()

	reg, err := chat.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs failed: %v", err)
	}

	ok, err := chat.VerifyKeyBinding(
		reg.PublicKey.PublicKey,
		reg.PublicKey.SigningPublicKey,
		reg.PublicKey.IdentityPublicKeySignature,
	)
	if err != nil {
		t.Fatalf("VerifyKeyBinding failed: %v", err)
	}
	if !ok {
		t.Error("expected a freshly generated key binding to verify")
	}
}

func TestMatchesRegisteredKey(t *testing.T) {
	chat := New()
	defer chat.Close()

	reg, err := chat.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs failed: %v", err)
	}

	// SPKI/DER form from the registration payload.
	ok, err := chat.MatchesRegisteredKey(reg.PublicKey.PublicKey)
	if err != nil {
		t.Fatalf("MatchesRegisteredKey (SPKI) failed: %v", err)
	}
	if !ok {
		t.Error("expected the registered SPKI key to match")
	}

	// Raw SEC1 form from GetPublicKeys.
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	ok, err = chat.MatchesRegisteredKey(keys.Identity)
	if err != nil {
		t.Fatalf("MatchesRegisteredKey (raw) failed: %v", err)
	}
	if !ok {
		t.Error("expected the raw identity key to match")
	}

	// A different identity's key must not match.
	other := New()
	defer other.Close()
	otherReg, err := other.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs failed: %v", err)
	}
	ok, err = chat.MatchesRegisteredKey(otherReg.PublicKey.PublicKey)
	if err != nil {
		t.Fatalf("MatchesRegisteredKey (other) failed: %v", err)
	}
	if ok {
		t.Error("expected a different identity's key not to match")
	}

	// No identity loaded and invalid base64 are errors, not false.
	locked := New()
	defer locked.Close()
	if _, err := locked.MatchesRegisteredKey(reg.PublicKey.PublicKey); err == nil {
		t.Error("expected an error with no identity keypair loaded")
	}
	if _, err := chat.MatchesRegisteredKey("not base64!!"); err == nil {
		t.Error("expected an error for invalid base64 input")
	}
}

// TestDecryptReadsTheTitleATitleChangeSends decrypts the encrypted title a
// title change returns, the value the X API stores as the group name.
func TestDecryptReadsTheTitleATitleChangeSends(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	title := "Hello, encryption roundtrip, \u00e9\u00e8"
	params := GroupTitleChangeParams{
		SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100", NewTitle: title,
		ConversationKey: v.conversationKey(t), ConversationKeyVersion: "4",
	}
	first, err := chat.PrepareGroupTitleChange(params)
	if err != nil {
		t.Fatalf("PrepareGroupTitleChange failed: %v", err)
	}
	if first.EncryptedValue == "" || first.EncryptedValue == title {
		t.Fatalf("expected ciphertext, got %q", first.EncryptedValue)
	}
	second, err := chat.PrepareGroupTitleChange(params)
	if err != nil {
		t.Fatalf("PrepareGroupTitleChange failed: %v", err)
	}
	if second.EncryptedValue == first.EncryptedValue {
		t.Error("two encryptions of one title should differ (random nonce)")
	}

	decrypted, err := chat.Decrypt(first.EncryptedValue, v.conversationKey(t))
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if decrypted != title {
		t.Errorf("decrypt mismatch:\ngot  %q\nwant %q", decrypted, title)
	}
}

// TestGroupDescriptionChangeFixtureVector decrypts the fixture description
// change: DecryptEvent returns the description decrypted under the fixture
// conversation key, and without that key the change fails instead of coming
// back as ciphertext.
func TestGroupDescriptionChangeFixtureVector(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventGroupDescriptionB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	change := event.AsGroupChange()
	if change == nil || !change.Verified {
		t.Fatalf("expected a verified group change, got %+v", event)
	}
	if change.ConversationID == nil || *change.ConversationID != v.EventGroupID {
		t.Errorf("unexpected conversation_id: %v", change.ConversationID)
	}
	type descriptionChange struct {
		ChangeType     string    `json:"change_type"`
		NewDescription GroupText `json:"new_description"`
	}
	var description descriptionChange
	if err := json.Unmarshal(change.Change, &description); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if description.ChangeType != "DescriptionChanged" ||
		description.NewDescription != (GroupText{Kind: "Text", Text: v.EventGroupDescription}) {
		t.Errorf("unexpected change: %+v", description)
	}

	// Without the key the description was encrypted under, the change still
	// decrypts, with the description unavailable.
	event, err = chat.DecryptEvent(DecryptEventParams{
		EventB64:    v.EventGroupDescriptionB64,
		SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent without the key failed: %v", err)
	}
	var keyless descriptionChange
	if err := json.Unmarshal(event.AsGroupChange().Change, &keyless); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if keyless.NewDescription.Kind != "Unavailable" || keyless.NewDescription.Raw == "" ||
		keyless.NewDescription.Raw == v.EventGroupDescription {
		t.Errorf("expected an unavailable description, got %+v", keyless.NewDescription)
	}
}

func TestGroupAvatarChangeFixtureVector(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	// The avatar URL is not encrypted, so the change reads without any key.
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:    v.EventGroupAvatarChangeB64,
		SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	change := event.AsGroupChange()
	if change == nil || !change.Verified {
		t.Fatalf("expected a verified group change, got %+v", event)
	}
	var avatar struct {
		ChangeType             string `json:"change_type"`
		NewAvatarURL           string `json:"new_avatar_url"`
		ConversationKeyVersion string `json:"conversation_key_version"`
	}
	if err := json.Unmarshal(change.Change, &avatar); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if avatar.ChangeType != "AvatarChanged" || avatar.NewAvatarURL != v.EventGroupAvatarURL ||
		avatar.ConversationKeyVersion != v.EventConversationKeyVersion {
		t.Errorf("unexpected change: %+v", avatar)
	}
}

// A group removal flow: decrypt keeps the removal, its key change and a later
// rename, and drops the title and description the removal re-encrypts under
// the new key, on both paths.
func TestGroupRemovalFixtureVector(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	flow := v.EventGroupRemovalFlowB64
	result, err := chat.DecryptEvents(DecryptEventsParams{Events: flow, SigningKeys: v.eventSigningKeys()})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	var dropped []int
	for index := range result.Errors {
		i, err := strconv.Atoi(index)
		if err != nil {
			t.Fatalf("error index %q: %v", index, err)
		}
		dropped = append(dropped, i)
	}
	sort.Ints(dropped)
	if !reflect.DeepEqual(dropped, v.EventGroupRemovalDropped) {
		t.Fatalf("dropped %v, want %v: %v", dropped, v.EventGroupRemovalDropped, result.Errors)
	}
	latest := result.ConversationKeys.LatestVersion
	if latest == nil || *latest != v.EventGroupRemovalKeyVersion {
		t.Errorf("latest version %v, want %s", latest, v.EventGroupRemovalKeyVersion)
	}
	if len(result.Events) != 3 {
		t.Fatalf("kept %d events, want 3", len(result.Events))
	}
	var removed struct {
		ChangeType string   `json:"change_type"`
		MemberIDs  []string `json:"member_ids"`
	}
	removal := result.Events[0].Event.AsGroupChange()
	if removal == nil || !removal.Verified {
		t.Fatalf("expected a verified removal, got %+v", result.Events[0].Event)
	}
	if err := json.Unmarshal(removal.Change, &removed); err != nil {
		t.Fatalf("decode removal: %v", err)
	}
	if removed.ChangeType != "MembersRemoved" ||
		!reflect.DeepEqual(removed.MemberIDs, []string{v.EventGroupRemovedMemberID}) {
		t.Errorf("unexpected removal: %+v", removed)
	}
	keyChange := result.Events[1].Event.AsKeyChange()
	if keyChange == nil || !keyChange.Verified || keyChange.ConversationKeyVersion != v.EventGroupRemovalKeyVersion {
		t.Errorf("expected the verified key change, got %+v", result.Events[1].Event)
	}
	var renamed struct {
		ChangeType string    `json:"change_type"`
		NewTitle   GroupText `json:"new_title"`
	}
	rename := result.Events[2].Event.AsGroupChange()
	if rename == nil || !rename.Verified {
		t.Fatalf("expected a verified rename, got %+v", result.Events[2].Event)
	}
	if err := json.Unmarshal(rename.Change, &renamed); err != nil {
		t.Fatalf("decode rename: %v", err)
	}
	if renamed.ChangeType != "TitleChanged" || renamed.NewTitle != (GroupText{Kind: "Text", Text: v.EventGroupRenamedTitle}) {
		t.Errorf("unexpected rename: %+v", renamed)
	}

	// The single-event path drops the same events, as invalid input.
	for _, index := range v.EventGroupRemovalDropped {
		_, err := chat.DecryptEvent(DecryptEventParams{
			EventB64:         flow[index],
			ConversationKeys: result.ConversationKeys.Keys,
			SigningKeys:      v.eventSigningKeys(),
		})
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput ||
			chatErr.Message != result.Errors[strconv.Itoa(index)] {
			t.Errorf("event %d: got %v, want the invalid-input drop %q", index, err, result.Errors[strconv.Itoa(index)])
		}
	}
}

func TestGroupCreateFixtureVector(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	key, err := base64.StdEncoding.DecodeString(v.EventGroupCreateKeyB64)
	if err != nil {
		t.Fatalf("decode create key: %v", err)
	}
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventGroupCreateB64,
		ConversationKeys: map[string][]byte{v.EventGroupCreateKeyVersion: key},
		SigningKeys:      v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	change := event.AsGroupChange()
	if change == nil || !change.Verified {
		t.Fatalf("expected a verified group change, got %+v", event)
	}
	type createdChange struct {
		ChangeType             string     `json:"change_type"`
		MemberIDs              []string   `json:"member_ids"`
		Title                  *GroupText `json:"title"`
		AvatarURL              *string    `json:"avatar_url"`
		ConversationKeyVersion *string    `json:"conversation_key_version"`
	}
	var created createdChange
	if err := json.Unmarshal(change.Change, &created); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if created.ChangeType != "Created" || created.Title == nil ||
		*created.Title != (GroupText{Kind: "Text", Text: v.EventGroupTitle}) || created.AvatarURL != nil ||
		created.ConversationKeyVersion == nil || *created.ConversationKeyVersion != v.EventGroupCreateKeyVersion {
		t.Errorf("unexpected change: %+v", created)
	}

	// Without the key the create seeded, the create still decrypts, on both
	// paths, with its title unavailable as the ciphertext it carries.
	unavailable := GroupText{Kind: "Unavailable", Raw: v.EventGroupCreateEncryptedTitle}
	event, err = chat.DecryptEvent(DecryptEventParams{
		EventB64:    v.EventGroupCreateB64,
		SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent without the key failed: %v", err)
	}
	var keyless createdChange
	if err := json.Unmarshal(event.AsGroupChange().Change, &keyless); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if len(keyless.MemberIDs) != 1 || keyless.MemberIDs[0] != v.EventSenderID ||
		keyless.Title == nil || *keyless.Title != unavailable {
		t.Errorf("unexpected keyless change: %+v", keyless)
	}
	batch, err := chat.DecryptEvents(DecryptEventsParams{
		Events:      []string{v.EventGroupCreateB64},
		SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(batch.Errors) != 0 || len(batch.Events) != 1 {
		t.Fatalf("unexpected batch: %+v", batch)
	}
	var batched createdChange
	if err := json.Unmarshal(batch.Events[0].Event.AsGroupChange().Change, &batched); err != nil {
		t.Fatalf("decode change: %v", err)
	}
	if batched.Title == nil || *batched.Title != unavailable {
		t.Errorf("unexpected batched title: %+v", batched.Title)
	}
}

// mediaSender returns a chat signing as the fixture sender, with that
// sender as its session identity.
func mediaSender(t *testing.T, v sdkVectors) *Chat {
	t.Helper()
	chat := newV1Chat(t)
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		chat.Close()
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		chat.Close()
		t.Fatalf("SetIdentity failed: %v", err)
	}
	return chat
}

func mediaAttachment(mediaHashKey string) AttachmentDescriptor {
	mediaType := int32(1)
	return AttachmentDescriptor{
		AttachmentType: "media",
		MediaHashKey:   mediaHashKey,
		Width:          4,
		Height:         3,
		FilesizeBytes:  64,
		Filename:       mediaHashKey + ".jpg",
		MediaType:      &mediaType,
	}
}

// sendFiles sends a v1 message carrying attachments, checks it verifies,
// and returns its payload.
func sendFiles(t *testing.T, chat *Chat, v sdkVectors, text string, attachments []AttachmentDescriptor) *SendPayload {
	t.Helper()
	waitForV1(t, chat)
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   text,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		Attachments:            attachments,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if payload.SignatureInfo.SignatureVersion != "10" {
		t.Errorf("signature version %q, want 10", payload.SignatureInfo.SignatureVersion)
	}
	decrypted, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         payload.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	msg := mustMessage(t, decrypted, err)
	if !msg.Verified {
		t.Error("expected the sent message to verify")
	}
	if msg.Text() != text {
		t.Errorf("sent text %q, want %q", msg.Text(), text)
	}
	return payload
}

// A v1 send built without the original event names it through the explicit
// fields, and a media attachment carries the SHA-256 of its plaintext file:
// ReplyToMessageID, TargetMessageID and PlaintextSHA256 each read back from
// the decrypted send.
func TestV1SendsNameTheOriginalAndCarryTheFileHashFromExplicitFields(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	sum := sha256.Sum256([]byte("the photo's plaintext bytes"))
	hash := base64.StdEncoding.EncodeToString(sum[:])
	photo := mediaAttachment("photo")
	photo.PlaintextSHA256 = &hash
	original := sendFiles(t, chat, v, "a photo", []AttachmentDescriptor{photo, mediaAttachment("other")})
	decrypted, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         original.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	var hashes []*string
	for _, raw := range mustMessage(t, decrypted, err).Attachments {
		var info struct {
			PlaintextSHA256 *string `json:"plaintext_sha256"`
		}
		if err := json.Unmarshal(raw, &info); err != nil {
			t.Fatalf("attachment %s: %v", raw, err)
		}
		hashes = append(hashes, info.PlaintextSHA256)
	}
	if len(hashes) != 2 || hashes[0] == nil || *hashes[0] != hash || hashes[1] != nil {
		t.Errorf("decrypted plaintext_sha256s %v, want [%s <nil>]", hashes, hash)
	}

	replyText := "a photo"
	reply, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "nice",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		ReplyToSequenceID:      "100",
		ReplyToMessageID:       original.MessageID,
		ReplyToSenderID:        v.EventSenderID,
		ReplyToText:            &replyText,
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	var preview struct {
		ReplyingToMessageID string `json:"replying_to_message_id"`
	}
	if err := json.Unmarshal(decryptOwnText(t, chat, v, reply).ReplyingToPreview, &preview); err != nil {
		t.Fatalf("reply preview: %v", err)
	}
	if preview.ReplyingToMessageID != original.MessageID {
		t.Errorf("replying_to_message_id %q, want %q", preview.ReplyingToMessageID, original.MessageID)
	}

	edit, err := chat.EncryptEdit(EncryptEditParams{
		ConversationID:          v.EventConversationID,
		TargetMessageSequenceID: "100",
		TargetMessageID:         original.MessageID,
		UpdatedText:             "a better photo",
		ConversationKey:         v.conversationKey(t),
		ConversationKeyVersion:  v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptEdit failed: %v", err)
	}
	decrypted, err = chat.DecryptEvent(DecryptEventParams{
		EventB64:         edit.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	var edited struct {
		TargetMessageID string `json:"target_message_id"`
	}
	if err := json.Unmarshal(mustMessage(t, decrypted, err).Content.raw, &edited); err != nil {
		t.Fatalf("edit content: %v", err)
	}
	if edited.TargetMessageID != original.MessageID {
		t.Errorf("target_message_id %q, want %q", edited.TargetMessageID, original.MessageID)
	}

	// With the original's event, an explicit id must be the one it carries.
	other := "6f1c0a4e-6a4b-4f8e-9c3d-2b7a5e9d1c0f"
	_, err = chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "nice",
		ReplyToEvent:           original.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		ReplyToSequenceID:      "100",
		ReplyToMessageID:       other,
	})
	wantReply := "reply_to_message_id '" + other + "' is not the message_id '" + original.MessageID +
		"' that reply_to_event carries: pass that id or leave reply_to_message_id unset"
	var replyErr *Error
	if !errors.As(err, &replyErr) || replyErr.Kind != ErrorKindInvalidInput || replyErr.Message != wantReply {
		t.Errorf("a mismatched ReplyToMessageID: got %v, want an invalid-input error %q", err, wantReply)
	}
	_, err = chat.EncryptEdit(EncryptEditParams{
		TargetEvent:             original.EventB64,
		ConversationID:          v.EventConversationID,
		TargetMessageSequenceID: "100",
		TargetMessageID:         other,
		UpdatedText:             "a better photo",
		ConversationKey:         v.conversationKey(t),
		ConversationKeyVersion:  v.EventConversationKeyVersion,
	})
	wantEdit := "target_message_id '" + other + "' is not the message_id '" + original.MessageID +
		"' that target_event carries: pass that id or leave target_message_id unset"
	var editErr *Error
	if !errors.As(err, &editErr) || editErr.Kind != ErrorKindInvalidInput || editErr.Message != wantEdit {
		t.Errorf("a mismatched TargetMessageID: got %v, want an invalid-input error %q", err, wantEdit)
	}

	short := "c2hvcnQ="
	photo.PlaintextSHA256 = &short
	_, err = chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "a photo",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		Attachments:            []AttachmentDescriptor{photo},
	})
	want := "media_hash_key 'photo' has plaintext_sha256 'c2hvcnQ=': pass the base64 SHA-256 of the file's plaintext bytes (32 bytes)"
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput || chatErr.Message != want {
		t.Errorf("a short plaintext_sha256: got %v, want an invalid-input error %q", err, want)
	}
}

// fileParams names the file mediaHashKey of the sent message payload.
func fileParams(t *testing.T, v sdkVectors, payload *SendPayload, mediaHashKey string) DecryptFileParams {
	t.Helper()
	return DecryptFileParams{
		EventB64:         payload.EventB64,
		ConversationKeys: v.conversationKeys(t),
		MediaHashKey:     mediaHashKey,
	}
}

// delivered returns eventB64 as delivered: with the sequence id the server
// assigns, prepended as Thrift string field 1.
func delivered(t *testing.T, eventB64, sequenceID string) string {
	t.Helper()
	field := []byte{11, 0, 1}
	field = binary.BigEndian.AppendUint32(field, uint32(len(sequenceID)))
	field = append(field, sequenceID...)
	return base64.StdEncoding.EncodeToString(append(field, mustDecodeB64(t, eventB64)...))
}

func TestEncryptFileDecryptFileRoundtrip(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	// The fixture stores the payload base64-encoded; the API takes raw bytes.
	plaintext, err := base64.StdEncoding.DecodeString(v.PlaintextB64)
	if err != nil {
		t.Fatalf("failed to decode plaintext_b64: %v", err)
	}
	payload := sendFiles(t, chat, v, "a photo", []AttachmentDescriptor{mediaAttachment("photo")})

	// A chat with no identity encrypts the file from the payload.
	worker := New()
	defer worker.Close()
	encrypted, err := worker.EncryptFile(EncryptFileParams{
		File:                   plaintext,
		EventB64:               payload.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "photo",
	})
	if err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}
	size, err := EncryptedFileSize(uint64(len(plaintext)))
	if err != nil || uint64(len(encrypted)) != size {
		t.Errorf("encrypted size %d, want %d (%v)", len(encrypted), size, err)
	}

	params := fileParams(t, v, payload, "photo")
	params.Encrypted = encrypted
	decrypted, err := chat.DecryptFile(params)
	if err != nil {
		t.Fatalf("DecryptFile failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("file roundtrip mismatch:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}

// TestFileWithKeyRoundtrip covers files under a key the caller holds: a round
// trip at every frame count, the files the released 0.5.0 and 0.5.2 encrypted
// with encrypt_stream (a text file, an avatar-shaped file and an empty file),
// and the error kinds.
func TestFileWithKeyRoundtrip(t *testing.T) {
	chat := New()
	defer chat.Close()
	key := bytes.Repeat([]byte{7}, 32)
	for _, size := range []int{0, 1, 1024, 3050} {
		file := make([]byte, size)
		for i := range file {
			file[i] = byte(i % 251)
		}
		encrypted, err := chat.EncryptFileWithKey(EncryptFileWithKeyParams{File: file, Key: key})
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if want, _ := EncryptedFileSize(uint64(size)); uint64(len(encrypted)) != want {
			t.Errorf("size %d: encrypted %d bytes, want %d", size, len(encrypted), want)
		}
		decrypted, err := chat.DecryptFileWithKey(DecryptFileWithKeyParams{Encrypted: encrypted, Key: key})
		if err != nil || !bytes.Equal(decrypted, file) {
			t.Errorf("size %d: roundtrip = %x, %v", size, decrypted, err)
		}
	}

	_, thisFile, _, _ := runtime.Caller(0)
	for _, version := range []string{"0_5_0", "0_5_2"} {
		path := filepath.Join(filepath.Dir(thisFile), "..", "..", "tests", "fixtures", "compat_v"+version+".json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fixture map[string]any
		if err := json.Unmarshal(data, &fixture); err != nil {
			t.Fatal(err)
		}
		decode := func(field any) []byte {
			b, err := base64.StdEncoding.DecodeString(field.(string))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		conversationKey := decode(fixture["conversation_key_b64"])
		for _, name := range []string{"file", "avatar_file", "empty_file"} {
			entry := fixture[name].(map[string]any)
			opened, err := chat.DecryptFileWithKey(DecryptFileWithKeyParams{
				Encrypted: decode(entry["ciphertext_b64"]),
				Key:       conversationKey,
			})
			if err != nil || !bytes.Equal(opened, decode(entry["plaintext_b64"])) {
				t.Errorf("%s %s: opened %d bytes, %v", version, name, len(opened), err)
			}
		}
	}

	kindOf := func(err error) ErrorKind {
		t.Helper()
		var chatErr *Error
		if !errors.As(err, &chatErr) {
			t.Fatalf("expected an *Error, got %v", err)
		}
		return chatErr.Kind
	}
	encrypted, err := chat.EncryptFileWithKey(EncryptFileWithKeyParams{File: []byte("avatar"), Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chat.EncryptFileWithKey(EncryptFileWithKeyParams{File: []byte("avatar"), Key: key[:31]}); kindOf(err) != ErrorKindInvalidInput {
		t.Errorf("a 31-byte key: %v", err)
	}
	if _, err := chat.DecryptFileWithKey(DecryptFileWithKeyParams{Encrypted: encrypted, Key: nil}); kindOf(err) != ErrorKindInvalidInput {
		t.Errorf("no key: %v", err)
	}
	if _, err := chat.DecryptFileWithKey(DecryptFileWithKeyParams{Encrypted: encrypted[:len(encrypted)-1], Key: key}); kindOf(err) != ErrorKindDecryption {
		t.Errorf("a truncated file: %v", err)
	}
	if _, err := chat.DecryptFileWithKey(DecryptFileWithKeyParams{Encrypted: encrypted, Key: bytes.Repeat([]byte{9}, 32)}); kindOf(err) != ErrorKindDecryption {
		t.Errorf("another key: %v", err)
	}
}

func TestFileEncryptorDecryptorRoundtrip(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	// A multi-frame file so chunking and re-framing are exercised, sent as
	// the second of two photos.
	plaintext := bytes.Repeat([]byte{0xAB}, 5000)
	payload := sendFiles(t, chat, v, "two photos", []AttachmentDescriptor{mediaAttachment("first"), mediaAttachment("second")})
	enc, err := chat.FileEncryptor(FileEncryptorParams{
		EventB64:               payload.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "second",
	})
	if err != nil {
		t.Fatalf("FileEncryptor failed: %v", err)
	}
	var ciphertext []byte
	for i := 0; i < len(plaintext); i += 700 {
		out, err := enc.Push(plaintext[i:min(i+700, len(plaintext))])
		if err != nil {
			enc.Close()
			t.Fatalf("encryptor Push failed: %v", err)
		}
		ciphertext = append(ciphertext, out...)
	}
	final, err := enc.Finish()
	if err != nil {
		enc.Close()
		t.Fatalf("encryptor Finish failed: %v", err)
	}
	ciphertext = append(ciphertext, final...)
	enc.Close()

	asFirst := fileParams(t, v, payload, "first")
	asFirst.Encrypted = ciphertext
	if _, err := chat.DecryptFile(asFirst); err == nil {
		t.Error("expected the second photo's file not to open as the first")
	}
	dec, err := chat.FileDecryptor(FileDecryptorParams{
		EventB64:         payload.EventB64,
		ConversationKeys: v.conversationKeys(t),
		MediaHashKey:     "second",
	})
	if err != nil {
		t.Fatalf("FileDecryptor failed: %v", err)
	}
	var got []byte
	for i := 0; i < len(ciphertext); i += 333 {
		out, err := dec.Push(ciphertext[i:min(i+333, len(ciphertext))])
		if err != nil {
			dec.Close()
			t.Fatalf("decryptor Push failed: %v", err)
		}
		got = append(got, out...)
	}
	tail, err := dec.Finish()
	dec.Close()
	if err != nil {
		t.Fatalf("decryptor Finish failed: %v", err)
	}
	got = append(got, tail...)
	if !bytes.Equal(got, plaintext) {
		t.Error("incremental file roundtrip mismatch")
	}
}

func TestLinkCardImagesTakeTheCardsKey(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	payload := sendFiles(t, chat, v, "a link", []AttachmentDescriptor{{
		AttachmentType: "url",
		URL:            "https://example.com",
		BannerImage:    &URLAttachmentImageDescriptor{MediaHashKey: "banner", FilesizeBytes: 12, Filename: "banner.png"},
		FaviconImage:   &URLAttachmentImageDescriptor{MediaHashKey: "favicon", FilesizeBytes: 13, Filename: "favicon.png"},
	}})
	for _, name := range []string{"banner", "favicon"} {
		encrypted, err := chat.EncryptFile(EncryptFileParams{
			File:                   []byte(name + " bytes"),
			EventB64:               payload.EventB64,
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: v.EventConversationKeyVersion,
			MediaHashKey:           name,
		})
		if err != nil {
			t.Fatalf("EncryptFile (%s) failed: %v", name, err)
		}
		params := fileParams(t, v, payload, name)
		params.Encrypted = encrypted
		got, err := chat.DecryptFile(params)
		if err != nil {
			t.Fatalf("DecryptFile (%s) failed: %v", name, err)
		}
		if string(got) != name+" bytes" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestAMessageWithFilesTakesTheIDItsFilesDerive(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	photos := []AttachmentDescriptor{mediaAttachment("photo-a"), mediaAttachment("photo-b")}
	draft := sendFiles(t, chat, v, "draft", photos)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(draft.MessageID) {
		t.Errorf("message id %q is not a lowercase v4 UUID", draft.MessageID)
	}
	encrypted, err := chat.EncryptFile(EncryptFileParams{
		File:                   []byte("photo b"),
		EventB64:               draft.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "photo-b",
	})
	if err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}

	// Building the message again gives the same id, so its encrypted files
	// stay valid.
	rebuilt := sendFiles(t, chat, v, "final text", photos)
	if rebuilt.MessageID != draft.MessageID {
		t.Errorf("rebuilt id %q, want %q", rebuilt.MessageID, draft.MessageID)
	}
	params := fileParams(t, v, rebuilt, "photo-b")
	params.Encrypted = encrypted
	if got, err := chat.DecryptFile(params); err != nil || string(got) != "photo b" {
		t.Errorf("file from the draft through the rebuilt message: %q, %v", got, err)
	}

	reordered := sendFiles(t, chat, v, "draft", []AttachmentDescriptor{photos[1], photos[0]})
	if reordered.MessageID == draft.MessageID {
		t.Error("expected files in another order to give another id")
	}
	if sendFiles(t, chat, v, "no files", nil).MessageID == sendFiles(t, chat, v, "no files", nil).MessageID {
		t.Error("expected messages without files to take random ids")
	}
}

func TestFileSendInputIsChecked(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()
	key := v.conversationKey(t)

	expectError := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: expected an error containing %q, got %v", what, want, err)
		}
	}
	_, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "twice",
		ConversationKey:        key,
		ConversationKeyVersion: v.EventConversationKeyVersion,
		Attachments:            []AttachmentDescriptor{mediaAttachment("photo"), mediaAttachment("photo")},
	})
	expectError("one hash key in two attachments", err, "media_hash_key 'photo' is in more than one attachment")

	payload := sendFiles(t, chat, v, "a photo", []AttachmentDescriptor{mediaAttachment("photo")})
	_, err = chat.EncryptFile(EncryptFileParams{
		File:                   []byte("x"),
		EventB64:               payload.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "other",
	})
	expectError("a hash key the message lacks", err, "is not one of the message's files")
	_, err = chat.EncryptFile(EncryptFileParams{
		File:                   []byte("x"),
		EventB64:               payload.EventB64,
		ConversationKey:        []byte{1, 2, 3},
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "photo",
	})
	expectError("a short key", err, "expected 32 bytes")
	_, err = chat.EncryptFile(EncryptFileParams{
		File:                   []byte("x"),
		EventB64:               payload.EventB64,
		ConversationKey:        key,
		ConversationKeyVersion: "9",
		MediaHashKey:           "photo",
	})
	expectError("another key version", err,
		"conversation_key_version '9' is not the message's key version '"+v.EventConversationKeyVersion+"'")

	// A reply needs the delivered event, which carries the sequence id; the
	// files it quotes belong to the quoted message.
	_, err = chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "too early",
		ReplyToEvent:           payload.EventB64,
		ConversationKey:        key,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	expectError("a reply to the outgoing event", err, "reply_to_event carries no sequence_id")
	reply, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "and mine",
		ReplyToEvent:           delivered(t, payload.EventB64, "100"),
		ConversationKey:        key,
		ConversationKeyVersion: v.EventConversationKeyVersion,
		Attachments:            []AttachmentDescriptor{mediaAttachment("reply-photo")},
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	_, err = chat.EncryptFile(EncryptFileParams{
		File:                   []byte("x"),
		EventB64:               reply.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "photo",
	})
	expectError("quoted media", err, "is media the reply quotes")

	noIdentity := New()
	defer noIdentity.Close()
	if err := noIdentity.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	_, err = noIdentity.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "a photo",
		ConversationKey:        key,
		ConversationKeyVersion: v.EventConversationKeyVersion,
		Attachments:            []AttachmentDescriptor{mediaAttachment("photo")},
	})
	expectError("files without an identity", err, "set_identity")
}

func TestEncryptReply(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	replyText := "quoted reply text"
	payload, err := chat.EncryptReply(EncryptReplyParams{
		SenderID:               "1001",
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "this is my reply",
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
		ReplyToSequenceID:      "seq-42",
		ReplyToText:            &replyText,
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
	if payload.EncodedMessageEventSignature == "" {
		t.Error("expected non-empty encoded_message_event_signature")
	}
	if payload.ConversationKeyVersion != "1" {
		t.Errorf("expected conversation_key_version '1', got %q", payload.ConversationKeyVersion)
	}
}

func TestEncryptAddReaction(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	payload, err := chat.EncryptAddReaction(EncryptReactionParams{
		SenderID:                "1001",
		ConversationID:          "conv-1",
		ConversationKey:         v.conversationKey(t),
		TargetMessageSequenceID: "seq-99",
		Emoji:                   "\U0001F44D",
		ConversationKeyVersion:  "1",
		SigningKeyVersion:       "1",
	})
	if err != nil {
		t.Fatalf("EncryptAddReaction failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
}

func TestEncryptRemoveReaction(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	payload, err := chat.EncryptRemoveReaction(EncryptReactionParams{
		SenderID:                "1001",
		ConversationID:          "conv-1",
		ConversationKey:         v.conversationKey(t),
		TargetMessageSequenceID: "seq-99",
		Emoji:                   "\U0001F44D",
		ConversationKeyVersion:  "1",
		SigningKeyVersion:       "1",
	})
	if err != nil {
		t.Fatalf("EncryptRemoveReaction failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
}

func TestEncryptEdit(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	payload, err := chat.EncryptEdit(EncryptEditParams{
		SenderID:                "111",
		ConversationID:          "conv-1",
		ConversationKey:         v.conversationKey(t),
		TargetMessageSequenceID: "seq-99",
		UpdatedText:             "see https://example.com",
		Entities:                []EntityTuple{NewEntity(4, 23, "url")},
		ConversationKeyVersion:  "1",
		SigningKeyVersion:       "1",
	})
	if err != nil {
		t.Fatalf("EncryptEdit failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
	if payload.EncodedMessageEventSignature == "" {
		t.Error("expected non-empty encoded_message_event_signature")
	}
	if payload.MessageID == "" {
		t.Error("expected non-empty message_id")
	}
}

// onlyAction returns the one action_signatures entry of a prepared delete or
// read receipt.
func onlyAction(t *testing.T, prepared *PreparedAction, err error) ActionSignature {
	t.Helper()
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if len(prepared.ActionSignatures) != 1 {
		t.Fatalf("expected one action signature, got %d", len(prepared.ActionSignatures))
	}
	return prepared.ActionSignatures[0]
}

// signedOver reports whether sig's signature verifies, under the signer's
// own signing key, over payload: the comma-joined fields its event signs.
func signedOver(t *testing.T, chat *Chat, sig ActionSignature, payload string) bool {
	t.Helper()
	raw, err := base64.RawStdEncoding.DecodeString(sig.MessageEventSignature.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	valid, err := chat.Verify(sig.MessageEventSignature.SigningPublicKey, raw, []byte(payload))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return valid
}

func TestPrepareMessageDelete(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// A 1:1 id is signed in its canonical colon form; delete-for-all signs
	// the wire action 2.
	prepared, err := chat.PrepareMessageDelete(MessageDeleteParams{
		SenderID:          "111",
		SigningKeyVersion: "1",
		ConversationID:    "222-111",
		SequenceIDs:       []string{"seq-10", "seq-11"},
		DeleteForAll:      true,
	})
	sig := onlyAction(t, prepared, err)
	if sig.MessageID == "" {
		t.Error("expected non-empty message_id")
	}
	if sig.EncodedMessageEventDetail == "" {
		t.Error("expected non-empty encoded_message_event_detail")
	}
	// The signature is nested as the request's action_signatures carry it.
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	signed := sig.MessageEventSignature
	if signed.Signature == "" || signed.SignatureVersion != "7" || signed.PublicKeyVersion != "1" ||
		signed.SigningPublicKey != keys.Signing {
		t.Errorf("unexpected message_event_signature: %+v", signed)
	}
	var body struct {
		ActionSignatures []map[string]any `json:"action_signatures"`
	}
	data, err := json.Marshal(prepared)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	entry := body.ActionSignatures[0]
	if _, flat := entry["signature"]; flat {
		t.Errorf("signature is flat in %s", data)
	}
	if nested, ok := entry["message_event_signature"].(map[string]any); !ok || nested["signing_public_key"] != keys.Signing {
		t.Errorf("message_event_signature missing from %s", data)
	}
	want := fmt.Sprintf("MessageDeleteEvent,%s,111,111:222,2,seq-10,seq-11", sig.MessageID)
	if !signedOver(t, chat, sig, want) {
		t.Errorf("expected the delete to sign %q", want)
	}

	// Group ids pass through unchanged; delete-for-self signs the wire
	// action 1.
	selfPrepared, err := chat.PrepareMessageDelete(MessageDeleteParams{
		SenderID:          "111",
		SigningKeyVersion: "1",
		ConversationID:    "g999",
		SequenceIDs:       []string{"seq-1"},
		DeleteForAll:      false,
	})
	selfSig := onlyAction(t, selfPrepared, err)
	want = fmt.Sprintf("MessageDeleteEvent,%s,111,g999,1,seq-1", selfSig.MessageID)
	if !signedOver(t, chat, selfSig, want) {
		t.Errorf("expected the delete to sign %q", want)
	}
}

func TestGroupActionSignatures(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys: %v", err)
	}

	rotated, err := chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
		PublicKeys: []PublicKeyInput{{
			UserID: "111", IdentityPublicKey: keys.Identity, PublicKeyVersion: "1",
		}},
		ConversationID:    "g100",
		UserIDs:           []string{"910007"},
		SenderID:          "111",
		SigningKeyVersion: "1",
	})
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(rotated.ConversationKey) != 32 || len(rotated.ConversationParticipantKeys) != 1 || len(rotated.ActionSignatures) != 2 {
		t.Fatalf("remove shape: key %d participant keys %d sigs %d",
			len(rotated.ConversationKey), len(rotated.ConversationParticipantKeys), len(rotated.ActionSignatures))
	}
	removal := rotated.ActionSignatures[0]
	if removal.MessageEventSignature.SignatureVersion != "7" ||
		!signedOver(t, chat, removal, "GroupChangeEvent.GroupMemberRemoveChange,"+removal.MessageID+
			",111,g100,910007") {
		t.Fatalf("removal signature: %+v", removal)
	}
	_, err = chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
		ConversationID:    "g100",
		UserIDs:           []string{"910007"},
		SenderID:          "111",
		SigningKeyVersion: "1",
	})
	if err == nil || err.Error() != "public_keys is empty: pass the public keys of the remaining members" {
		t.Fatalf("remove without the remaining members' keys: %v", err)
	}

	left, err := chat.PrepareGroupLeave(GroupLeaveParams{
		SenderID:               "111",
		SigningKeyVersion:      "1",
		ConversationID:         "g100",
		PromoteAdminID:         "910008",
		ConversationKeyVersion: "7",
	})
	if err != nil {
		t.Fatalf("leave: %v", err)
	}
	if len(left.ActionSignatures) != 3 ||
		left.ActionSignatures[0].MessageEventSignature.SignatureVersion != "7" ||
		!signedOver(t, chat, left.ActionSignatures[0], "GroupChangeEvent.GroupMemberRemoveChange,"+
			left.ActionSignatures[0].MessageID+",111,g100,111") ||
		!signedOver(t, chat, left.ActionSignatures[1], "GroupChangeEvent.GroupAdminAddChange,"+
			left.ActionSignatures[1].MessageID+",111,g100,910008") ||
		!signedOver(t, chat, left.ActionSignatures[2], "ConversationDeleteEvent,"+
			left.ActionSignatures[2].MessageID+",111,g100") {
		t.Fatalf("leave signatures: %+v", left.ActionSignatures)
	}

	key := rotated.ConversationKey
	version := rotated.ConversationKeyVersion
	metadata := []struct {
		prefix, plaintext string
		prepare           func() (*PreparedGroupMetadataChange, error)
	}{
		{"GroupChangeEvent.GroupTitleChange,", "Board: layoffs, Q3", func() (*PreparedGroupMetadataChange, error) {
			return chat.PrepareGroupTitleChange(GroupTitleChangeParams{
				SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100",
				NewTitle: "Board: layoffs, Q3", ConversationKey: key, ConversationKeyVersion: version,
			})
		}},
		{"GroupChangeEvent.GroupDescriptionChange,", "Rules: be kind", func() (*PreparedGroupMetadataChange, error) {
			return chat.PrepareGroupDescriptionChange(GroupDescriptionChangeParams{
				SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100",
				NewDescription: "Rules: be kind", ConversationKey: key, ConversationKeyVersion: version,
			})
		}},
	}
	for _, m := range metadata {
		prepared, err := m.prepare()
		if err != nil {
			t.Fatalf("%s: %v", m.prefix, err)
		}
		if prepared.ConversationKeyVersion != version || len(prepared.ActionSignatures) != 1 {
			t.Fatalf("%s shape: %+v", m.prefix, prepared)
		}
		sig := prepared.ActionSignatures[0]
		if !signedOver(t, chat, sig, m.prefix+sig.MessageID+",111,g100,"+version+","+prepared.EncryptedValue) {
			t.Fatalf("%s signature: %+v", m.prefix, sig)
		}
		decrypted, err := chat.Decrypt(prepared.EncryptedValue, key)
		if err != nil || decrypted != m.plaintext {
			t.Fatalf("decrypt %s: %q, %v", m.prefix, decrypted, err)
		}
	}
	avatarURL := "https://ton.x.com/xchat_media/g100/avatar"
	avatar, err := chat.PrepareGroupAvatarChange(GroupAvatarChangeParams{
		SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100",
		NewAvatarURL: avatarURL, ConversationKeyVersion: version,
	})
	avatarSig := onlyAction(t, avatar, err)
	if !signedOver(t, chat, avatarSig, "GroupChangeEvent.GroupAvatarUrlChange,"+avatarSig.MessageID+
		",111,g100,"+version+","+avatarURL) {
		t.Fatalf("avatar signature: %+v", avatarSig)
	}
	if _, err := chat.PrepareGroupTitleChange(GroupTitleChangeParams{
		SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100", NewTitle: "Board",
	}); err == nil || !strings.Contains(err.Error(), "no cached conversation key for 'g100'") {
		t.Fatalf("title change without a key: %v", err)
	}
	withTitle, err := chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
		PublicKeys: []PublicKeyInput{{
			UserID: "111", IdentityPublicKey: keys.Identity, PublicKeyVersion: "1",
		}},
		ConversationID:    "g100",
		UserIDs:           []string{"910007"},
		Title:             "Board",
		SenderID:          "111",
		SigningKeyVersion: "1",
	})
	if err != nil {
		t.Fatalf("remove with title: %v", err)
	}
	if len(withTitle.ActionSignatures) != 3 ||
		withTitle.ActionSignatures[1].MessageEventSignature.SignatureVersion != "7" ||
		withTitle.ActionSignatures[1].EncodedMessageEventDetail == "" {
		t.Fatalf("remove with title signatures: %+v", withTitle.ActionSignatures)
	}
	blockingPrepared, err := chat.PrepareScreenCapture(ScreenCaptureParams{
		SenderID: "111", SigningKeyVersion: "1", ConversationID: "g100",
		Change: BlockingEnabled,
	})
	blocking := onlyAction(t, blockingPrepared, err)
	if !signedOver(t, chat, blocking, "ConversationMetadataChangeEvent.EnableScreenCaptureBlocking,"+
		blocking.MessageID+",111,g100") {
		t.Fatalf("screen capture signature: %+v", blocking)
	}
}

// While a chat sends v1, its group actions sign at version 10, as its
// messages do.
func TestGroupActionsSignAtVersion10WhileSendsAreV1(t *testing.T) {
	v := loadVectors(t)
	chat := newV1Chat(t)
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	waitForV1(t, chat)
	left, err := chat.PrepareGroupLeave(GroupLeaveParams{
		SenderID:          "111",
		SigningKeyVersion: "1",
		ConversationID:    "g100",
	})
	if err != nil {
		t.Fatalf("leave: %v", err)
	}
	if len(left.ActionSignatures) != 2 {
		t.Fatalf("leave signatures: %+v", left.ActionSignatures)
	}
	removal, deletion := left.ActionSignatures[0], left.ActionSignatures[1]
	if removal.MessageEventSignature.SignatureVersion != "10" ||
		!signedOver(t, chat, removal, "GroupChangeEvent.GroupMemberRemoveChange,"+
			removal.MessageID+",111,g100,111,signature_version=10") {
		t.Errorf("removal signature: %+v", removal)
	}
	if deletion.MessageEventSignature.SignatureVersion != "10" ||
		!signedOver(t, chat, deletion, "ConversationDeleteEvent,"+
			deletion.MessageID+",111,g100,signature_version=10") {
		t.Errorf("delete signature: %+v", deletion)
	}
}

// The group and conversation-metadata actions each sign one action at
// signature version 7 over the event name, the action's message id, the
// sender, the conversation and the signed fields, and the signature verifies
// with the signer's signing key.
func TestPrepareGroupActionsSignEachAction(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "111", SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	// Each case returns the prepared action and the fields it signs after the
	// sender.
	action := func(fields string) func(*PreparedAction, error) (*PreparedAction, string, error) {
		return func(prepared *PreparedAction, err error) (*PreparedAction, string, error) {
			return prepared, fields, err
		}
	}
	cases := []struct {
		name, event string
		prepare     func() (*PreparedAction, string, error)
	}{
		{"avatar", "GroupChangeEvent.GroupAvatarUrlChange", func() (*PreparedAction, string, error) {
			return action(",g100,4,https://img/a.png")(chat.PrepareGroupAvatarChange(GroupAvatarChangeParams{ConversationID: "g100", NewAvatarURL: "https://img/a.png", ConversationKeyVersion: "4"}))
		}},
		{"description", "GroupChangeEvent.GroupDescriptionChange", func() (*PreparedAction, string, error) {
			changed, err := chat.PrepareGroupDescriptionChange(GroupDescriptionChangeParams{
				ConversationID:         "g100",
				NewDescription:         "Ships the app",
				ConversationKey:        make([]byte, 32),
				ConversationKeyVersion: "4",
			})
			if err != nil {
				return nil, "", err
			}
			return &PreparedAction{ActionSignatures: changed.ActionSignatures}, ",g100,4," + changed.EncryptedValue, nil
		}},
		{"admins add", "GroupChangeEvent.GroupAdminAddChange", func() (*PreparedAction, string, error) {
			return action(",g100,910008,910009")(chat.PrepareGroupAdminsAdd(GroupAdminsAddParams{ConversationID: "g100", UserIDs: []string{"910008", "910009"}}))
		}},
		{"admins remove", "GroupChangeEvent.GroupAdminRemoveChange", func() (*PreparedAction, string, error) {
			return action(",g100,910008")(chat.PrepareGroupAdminsRemove(GroupAdminsRemoveParams{ConversationID: "g100", UserIDs: []string{"910008"}}))
		}},
		{"invite enable", "GroupChangeEvent.GroupInviteEnable", func() (*PreparedAction, string, error) {
			return action(",g100,https://x.com/i/invite/abc,null,null")(chat.PrepareGroupInviteEnable(GroupInviteEnableParams{ConversationID: "g100", InviteURL: "https://x.com/i/invite/abc"}))
		}},
		{"invite disable", "GroupChangeEvent.GroupInviteDisable", func() (*PreparedAction, string, error) {
			return action(",g100,111")(chat.PrepareGroupInviteDisable(GroupInviteDisableParams{ConversationID: "g100"}))
		}},
		{"join request", "GroupChangeEvent.GroupJoinRequest", func() (*PreparedAction, string, error) {
			return action(",g100,111")(chat.PrepareGroupJoinRequest(GroupJoinRequestParams{ConversationID: "g100"}))
		}},
		{"join reject", "GroupChangeEvent.GroupJoinReject", func() (*PreparedAction, string, error) {
			return action(",g100,910010")(chat.PrepareGroupJoinReject(GroupJoinRejectParams{ConversationID: "g100", UserIDs: []string{"910010"}}))
		}},
		{"ttl change", "ConversationMetadataChangeEvent.MessageDurationChange", func() (*PreparedAction, string, error) {
			return action(",g100,86400000")(chat.PrepareMessageTtlChange(MessageTtlChangeParams{ConversationID: "g100", TTLMsec: 86400000}))
		}},
		{"ttl remove", "ConversationMetadataChangeEvent.MessageDurationRemove", func() (*PreparedAction, string, error) {
			return action(",g100")(chat.PrepareMessageTtlRemove(MessageTtlRemoveParams{ConversationID: "g100"}))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			prepared, fields, err := c.prepare()
			sig := onlyAction(t, prepared, err)
			if sig.MessageEventSignature.SignatureVersion != "7" || sig.MessageEventSignature.SigningPublicKey != keys.Signing {
				t.Fatalf("signature version %q, signing key %q", sig.MessageEventSignature.SignatureVersion, sig.MessageEventSignature.SigningPublicKey)
			}
			payload := c.event + "," + sig.MessageID + ",111" + fields
			if !signedOver(t, chat, sig, payload) {
				t.Fatalf("the signature does not verify over %q", payload)
			}
		})
	}
}

func TestPrepareConversationArchive(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// A 1:1 id is signed in its canonical colon form; a group id as it is.
	// The payload ends at the conversation id.
	for _, c := range []struct {
		conversation, signed string
		archived             bool
		event                string
	}{
		{"222-111", "111:222", true, "ArchiveConversation"},
		{"222-111", "111:222", false, "UnarchiveConversation"},
		{"g999", "g999", true, "ArchiveConversation"},
		{"g999", "g999", false, "UnarchiveConversation"},
	} {
		prepared, err := chat.PrepareConversationArchive(ConversationArchiveParams{
			SenderID:          "111",
			SigningKeyVersion: "1",
			ConversationID:    c.conversation,
			Archived:          c.archived,
		})
		sig := onlyAction(t, prepared, err)
		if sig.MessageID == "" || sig.EncodedMessageEventDetail == "" {
			t.Errorf("%s: expected a message_id and an encoded detail", c.event)
		}
		if sig.MessageEventSignature.PublicKeyVersion != "1" {
			t.Errorf("expected public_key_version 1, got %q", sig.MessageEventSignature.PublicKeyVersion)
		}
		want := fmt.Sprintf("ConversationMetadataChangeEvent.%s,%s,111,%s", c.event, sig.MessageID, c.signed)
		if sig.MessageEventSignature.SigningPublicKey != v.SigningPublicB64 || !signedOver(t, chat, sig, want) {
			t.Errorf("expected the action to sign %q", want)
		}
	}

	// With no identity in the params the session identity signs.
	if err := chat.SetIdentity(SetIdentityParams{UserID: "111", SigningKeyVersion: "7"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	prepared, err := chat.PrepareConversationArchive(ConversationArchiveParams{ConversationID: "g999"})
	sig := onlyAction(t, prepared, err)
	if sig.MessageEventSignature.PublicKeyVersion != "7" {
		t.Errorf("expected public_key_version 7, got %q", sig.MessageEventSignature.PublicKeyVersion)
	}
	want := fmt.Sprintf("ConversationMetadataChangeEvent.UnarchiveConversation,%s,111,g999", sig.MessageID)
	if !signedOver(t, chat, sig, want) {
		t.Errorf("expected an unset Archived to sign an unarchive: %q", want)
	}

	_, err = chat.PrepareConversationArchive(ConversationArchiveParams{Archived: true})
	if err == nil || !strings.Contains(err.Error(), "conversation_id is empty") {
		t.Errorf("expected an empty conversation_id error, got %v", err)
	}
}

func TestPrepareMarkConversationRead(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// A 1:1 id is signed in its canonical colon form, followed by the read
	// point and its time.
	seenAt := int64(1700000000123)
	prepared, err := chat.PrepareMarkConversationRead(MarkConversationReadParams{
		SenderID:            "111",
		SigningKeyVersion:   "1",
		ConversationID:      "222-111",
		SeenUntilSequenceID: "2011626338877079553",
		SeenAtMsec:          &seenAt,
	})
	sig := onlyAction(t, prepared, err)
	if sig.MessageID == "" {
		t.Error("expected non-empty message_id")
	}
	if sig.EncodedMessageEventDetail == "" {
		t.Error("expected non-empty encoded_message_event_detail")
	}
	if sig.MessageEventSignature.PublicKeyVersion != "1" {
		t.Errorf("expected public_key_version 1, got %q", sig.MessageEventSignature.PublicKeyVersion)
	}
	want := fmt.Sprintf(
		"MarkConversationReadEvent,%s,111,111:222,2011626338877079553,1700000000123",
		sig.MessageID,
	)
	if sig.MessageEventSignature.SigningPublicKey != v.SigningPublicB64 || !signedOver(t, chat, sig, want) {
		t.Errorf("expected the read receipt to sign %q", want)
	}

	// With no identity in the params the session identity signs, and a nil
	// SeenAtMsec takes the current time.
	if err := chat.SetIdentity(SetIdentityParams{UserID: "111", SigningKeyVersion: "7"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	before := time.Now().UnixMilli()
	nowPrepared, err := chat.PrepareMarkConversationRead(MarkConversationReadParams{
		ConversationID:      "g999",
		SeenUntilSequenceID: "seq-1",
	})
	after := time.Now().UnixMilli()
	nowSig := onlyAction(t, nowPrepared, err)
	if nowSig.MessageEventSignature.PublicKeyVersion != "7" {
		t.Errorf("expected public_key_version 7, got %q", nowSig.MessageEventSignature.PublicKeyVersion)
	}
	prefix := fmt.Sprintf("MarkConversationReadEvent,%s,111,g999,seq-1,", nowSig.MessageID)
	signedNow := false
	for readAt := before; readAt <= after && !signedNow; readAt++ {
		signedNow = signedOver(t, chat, nowSig, prefix+strconv.FormatInt(readAt, 10))
	}
	if !signedNow {
		t.Errorf("expected the receipt to sign a seen_at in [%d, %d]", before, after)
	}

	_, err = chat.PrepareMarkConversationRead(MarkConversationReadParams{ConversationID: "g999"})
	if err == nil || !strings.Contains(err.Error(), "seen_until_sequence_id is empty") {
		t.Errorf("expected an empty seen_until_sequence_id error, got %v", err)
	}
}

// TestSendPayloadTakesTheRequestFieldNames checks that a payload marshals
// under the send request's field names and unmarshals unchanged.
func TestPrepareConversationMute(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// The event belongs to the signer's own 111:111 conversation and names
	// the muted one: a 1:1 id in canonical colon form, a group id as it is.
	for _, c := range []struct {
		conversation, mutedID string
		muted                 bool
		event                 string
	}{
		{"222-111", "111:222", true, "MuteConversation"},
		{"222-111", "111:222", false, "UnmuteConversation"},
		{"g999", "g999", true, "MuteConversation"},
		{"g999", "g999", false, "UnmuteConversation"},
	} {
		prepared, err := chat.PrepareConversationMute(ConversationMuteParams{
			SenderID:          "111",
			SigningKeyVersion: "1",
			ConversationID:    c.conversation,
			Muted:             c.muted,
		})
		sig := onlyAction(t, prepared, err)
		if sig.MessageID == "" || sig.EncodedMessageEventDetail == "" {
			t.Errorf("%s: expected a message_id and an encoded detail", c.event)
		}
		if sig.MessageEventSignature.PublicKeyVersion != "1" {
			t.Errorf("expected public_key_version 1, got %q", sig.MessageEventSignature.PublicKeyVersion)
		}
		want := fmt.Sprintf("ConversationMetadataChangeEvent.%s,%s,111,111:111,%s", c.event, sig.MessageID, c.mutedID)
		if sig.MessageEventSignature.SigningPublicKey != v.SigningPublicB64 || !signedOver(t, chat, sig, want) {
			t.Errorf("expected the action to sign %q", want)
		}
	}

	// With no identity in the params the session identity signs.
	if err := chat.SetIdentity(SetIdentityParams{UserID: "111", SigningKeyVersion: "7"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	prepared, err := chat.PrepareConversationMute(ConversationMuteParams{ConversationID: "g999"})
	sig := onlyAction(t, prepared, err)
	if sig.MessageEventSignature.PublicKeyVersion != "7" {
		t.Errorf("expected public_key_version 7, got %q", sig.MessageEventSignature.PublicKeyVersion)
	}
	want := fmt.Sprintf("ConversationMetadataChangeEvent.UnmuteConversation,%s,111,111:111,g999", sig.MessageID)
	if !signedOver(t, chat, sig, want) {
		t.Errorf("expected an unset Muted to sign an unmute: %q", want)
	}

	_, err = chat.PrepareConversationMute(ConversationMuteParams{Muted: true})
	if err == nil || !strings.Contains(err.Error(), "conversation_id is empty") {
		t.Errorf("expected an empty conversation_id error, got %v", err)
	}
}

func TestSendPayloadTakesTheRequestFieldNames(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "hi",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload.XdkVersion == "" ||
		fields["message_id"] != payload.MessageID ||
		fields["encoded_message_create_event"] != payload.EncodedMessageCreateEvent ||
		fields["encoded_message_event_signature"] != payload.EncodedMessageEventSignature ||
		fields["xdk_version"] != payload.XdkVersion {
		t.Errorf("payload JSON lacks the request field names: %s", data)
	}
	var roundTrip SendPayload
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(roundTrip, *payload) {
		t.Errorf("round trip changed the payload: %+v", roundTrip)
	}
}

func TestPrepareConversationKeyChange(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	publicKeys := []PublicKeyInput{
		{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
	}
	prepared, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "conv-1",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	if prepared == nil {
		t.Fatal("expected non-nil result")
	}
	if prepared.ConversationID != "conv-1" {
		t.Errorf("expected conversation_id 'conv-1', got %q", prepared.ConversationID)
	}
	if len(prepared.ConversationKey) == 0 {
		t.Error("expected non-empty conversation_key")
	}
	if prepared.ConversationKeyVersion == "" {
		t.Error("expected non-empty conversation_key_version")
	}
	if len(prepared.ConversationParticipantKeys) != 1 {
		t.Fatalf("expected 1 participant key, got %d", len(prepared.ConversationParticipantKeys))
	}
	if prepared.ConversationParticipantKeys[0].UserID != "910002" {
		t.Errorf("expected user_id '910002', got %q", prepared.ConversationParticipantKeys[0].UserID)
	}
	// The participant keys marshal under the request's field names.
	data, err := json.Marshal(prepared)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var fields struct {
		ConversationParticipantKeys []map[string]any `json:"conversation_participant_keys"`
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(fields.ConversationParticipantKeys) != 1 ||
		fields.ConversationParticipantKeys[0]["encrypted_conversation_key"] != prepared.ConversationParticipantKeys[0].EncryptedConversationKey {
		t.Errorf("prepared change JSON lacks the request field names: %s", data)
	}
	if len(prepared.ActionSignatures) != 1 {
		t.Fatalf("expected 1 action signature, got %d", len(prepared.ActionSignatures))
	}

	// The encrypted key should be decryptable back to the conversation key.
	decryptedKey, err := chat.DecryptConversationKey(prepared.ConversationParticipantKeys[0].EncryptedConversationKey)
	if err != nil {
		t.Fatalf("DecryptConversationKey (prepared) failed: %v", err)
	}
	if !bytes.Equal(decryptedKey, prepared.ConversationKey) {
		t.Error("decrypted key doesn't match prepared conversation key")
	}
}

func TestPrepareConversationKeyChangeDerivesOneToOneID(t *testing.T) {
	v := loadVectors(t)

	chat1 := New()
	defer chat1.Close()
	if err := chat1.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys (chat1) failed: %v", err)
	}

	chat2 := New()
	defer chat2.Close()
	payload2, err := chat2.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs (chat2) failed: %v", err)
	}

	// Numeric ids sort numerically; omitting conversation_id derives "min:max".
	publicKeys := []PublicKeyInput{
		{UserID: "1491585161162473473", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
		{UserID: "17380288", IdentityPublicKey: payload2.PublicKey.PublicKey, PublicKeyVersion: "1"},
	}

	prepared, err := chat1.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "1491585161162473473",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	if prepared.ConversationID != "17380288:1491585161162473473" {
		t.Errorf("unexpected derived conversation_id: %q", prepared.ConversationID)
	}
	if len(prepared.ConversationParticipantKeys) != 2 {
		t.Fatalf("expected 2 participant keys, got %d", len(prepared.ConversationParticipantKeys))
	}
}

func TestConversationKeyChangeParamsDeriveAndDecryptRoundTrip(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// No ConversationID set: the canonical one-to-one id is derived from the
	// two participants. Both entries reuse our identity key so every
	// participant key decrypts locally.
	publicKeys := []PublicKeyInput{
		{UserID: "17380288", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
		{UserID: "1491585161162473473", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
	}
	prepared, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "17380288",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	if prepared.ConversationID != "17380288:1491585161162473473" {
		t.Errorf("unexpected derived conversation_id: %q", prepared.ConversationID)
	}
	if len(prepared.ConversationParticipantKeys) != 2 {
		t.Fatalf("expected 2 participant keys, got %d", len(prepared.ConversationParticipantKeys))
	}

	for _, pk := range prepared.ConversationParticipantKeys {
		decrypted, err := chat.DecryptConversationKey(pk.EncryptedConversationKey)
		if err != nil {
			t.Fatalf("DecryptConversationKey (%s) failed: %v", pk.UserID, err)
		}
		if !bytes.Equal(decrypted, prepared.ConversationKey) {
			t.Errorf("decrypted key for %s doesn't match prepared conversation key", pk.UserID)
		}
	}
}

func TestPrepareGroupMembersChange(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	publicKeys := []PublicKeyInput{
		{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
	}
	prepared, err := chat.PrepareGroupMembersChange(GroupMembersChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "g123",
		NewMemberIDs:      []string{"910009"},
		CurrentMemberIDs:  []string{"910002"},
		CurrentAdminIDs:   []string{"910002"},
		CurrentTitle:      "Team",
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersChange failed: %v", err)
	}
	if prepared.ConversationID != "g123" {
		t.Errorf("expected conversation_id 'g123', got %q", prepared.ConversationID)
	}
	// A member add emits two signed actions: the key change and the add.
	if len(prepared.ActionSignatures) != 2 {
		t.Fatalf("expected 2 action signatures, got %d", len(prepared.ActionSignatures))
	}
	if prepared.ActionSignatures[0].EncodedMessageEventDetail == "" {
		t.Error("expected non-empty CKCE encoded event detail")
	}
	if prepared.ActionSignatures[1].EncodedMessageEventDetail == "" {
		t.Error("expected non-empty member-add encoded event detail")
	}
	// The title goes out encrypted under the new key, the value the request
	// sends as encrypted_title; the signature covers the ciphertext.
	add := prepared.ActionSignatures[1]
	if prepared.EncryptedTitle == nil || prepared.EncryptedDescription != nil {
		t.Fatalf("expected only an encrypted title: %+v", prepared)
	}
	if !signedOver(t, chat, add, "GroupChangeEvent.GroupMemberAddChange,"+add.MessageID+
		",910002,g123,910009,910002,910002,"+*prepared.EncryptedTitle+",null,null,"+prepared.ConversationKeyVersion+",null") {
		t.Errorf("the add must sign the encrypted title: %+v", add)
	}
	title, err := chat.Decrypt(*prepared.EncryptedTitle, prepared.ConversationKey)
	if err != nil || title != "Team" {
		t.Errorf("encrypted title decrypts to %q, %v", title, err)
	}
	if add.MessageEventSignature.SignatureVersion != "7" {
		t.Errorf("an add without a description signs at 7, got %q", add.MessageEventSignature.SignatureVersion)
	}

	// A description is encrypted the same way and signed at version 8, after
	// the screen-capture slot; the avatar URL is signed as passed.
	avatarURL := "https://ton.x.com/xchat_media/g123/avatar"
	described, err := chat.PrepareGroupMembersChange(GroupMembersChangeParams{
		SenderID:           "910002",
		SigningKeyVersion:  "1",
		PublicKeys:         publicKeys,
		ConversationID:     "g123",
		NewMemberIDs:       []string{"910009"},
		CurrentMemberIDs:   []string{"910002"},
		CurrentAdminIDs:    []string{"910002"},
		CurrentTitle:       "Team",
		CurrentDescription: "Ships the app",
		CurrentAvatarURL:   avatarURL,
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersChange with a description failed: %v", err)
	}
	if described.EncryptedDescription == nil {
		t.Fatal("expected an encrypted description")
	}
	description, err := chat.Decrypt(*described.EncryptedDescription, described.ConversationKey)
	if err != nil || description != "Ships the app" {
		t.Errorf("encrypted description decrypts to %q, %v", description, err)
	}
	describedAdd := described.ActionSignatures[1]
	if described.EncryptedTitle == nil || describedAdd.MessageEventSignature.SignatureVersion != "8" ||
		!signedOver(t, chat, describedAdd, "GroupChangeEvent.GroupMemberAddChange,"+describedAdd.MessageID+
			",910002,g123,910009,910002,910002,"+*described.EncryptedTitle+","+avatarURL+",null,"+
			described.ConversationKeyVersion+",null,"+*described.EncryptedDescription) {
		t.Errorf("unexpected described add: %+v", describedAdd)
	}
}

// The conversation key is secret: a prepared change carries it, but the JSON a
// request body is built from never does.
func TestPreparedConversationChangeJSONLeavesOutTheKey(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "910002", SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	publicKeys := []PublicKeyInput{
		{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
	}

	keyChange, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys:     publicKeys,
		ConversationID: "910002:910005",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	created, err := chat.PrepareGroupCreate(GroupCreateParams{
		PublicKeys:     publicKeys,
		ConversationID: "g123",
		MemberIDs:      []string{"910002", "910005"},
		AdminIDs:       []string{"910002"},
	})
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	added, err := chat.PrepareGroupMembersChange(GroupMembersChangeParams{
		PublicKeys:       publicKeys,
		ConversationID:   "g123",
		NewMemberIDs:     []string{"910005"},
		CurrentMemberIDs: []string{"910002"},
		CurrentAdminIDs:  []string{"910002"},
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersChange failed: %v", err)
	}
	removed, err := chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
		PublicKeys:     publicKeys,
		ConversationID: "g123",
		UserIDs:        []string{"910005"},
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersRemove failed: %v", err)
	}

	for name, prepared := range map[string]*PreparedConversationChange{
		"key change":     keyChange,
		"group create":   created,
		"members change": added,
		"members remove": removed,
	} {
		if len(prepared.ConversationKey) != 32 {
			t.Errorf("%s: expected a 32-byte conversation key, got %d bytes", name, len(prepared.ConversationKey))
		}
		data, err := json.Marshal(prepared)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		if _, leaked := fields["conversation_key"]; leaked {
			t.Errorf("%s: JSON carries the conversation key: %s", name, data)
		}
		for _, field := range []string{"conversation_id", "conversation_key_version", "conversation_participant_keys", "action_signatures", "rest_conversation_id", "request_body"} {
			if _, ok := fields[field]; !ok {
				t.Errorf("%s: JSON lacks %s: %s", name, field, data)
			}
		}
		if len(fields) != 6 {
			t.Errorf("%s: expected 6 JSON fields, got %d: %s", name, len(fields), data)
		}
	}
}

func TestPrepareGroupCreate(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	publicKeys := []PublicKeyInput{
		{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"},
	}
	prepared, err := chat.PrepareGroupCreate(GroupCreateParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "g123",
		MemberIDs:         []string{"910002", "910005"},
		AdminIDs:          []string{"910002"},
		Title:             "Team",
	})
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	if prepared.ConversationID != "g123" {
		t.Errorf("expected conversation_id 'g123', got %q", prepared.ConversationID)
	}
	// A group create emits two signed actions: the key change and the create.
	if len(prepared.ActionSignatures) != 2 {
		t.Fatalf("expected 2 action signatures, got %d", len(prepared.ActionSignatures))
	}
	if prepared.ActionSignatures[0].EncodedMessageEventDetail == "" {
		t.Error("expected non-empty CKCE encoded event detail")
	}
	if prepared.ActionSignatures[1].EncodedMessageEventDetail == "" {
		t.Error("expected non-empty group-create encoded event detail")
	}
	// The title goes out encrypted under the new key, the value the request
	// sends as group_name; the signature covers the ciphertext.
	if prepared.EncryptedTitle == nil {
		t.Fatal("expected an encrypted title")
	}
	create := prepared.ActionSignatures[1]
	if !signedOver(t, chat, create, "GroupChangeEvent.GroupCreate,"+create.MessageID+",910002,"+
		prepared.ConversationKeyVersion+",910002,910005,null,"+*prepared.EncryptedTitle+",null") {
		t.Errorf("the create must sign the encrypted title: %+v", create)
	}
	title, err := chat.Decrypt(*prepared.EncryptedTitle, prepared.ConversationKey)
	if err != nil || title != "Team" {
		t.Errorf("encrypted title decrypts to %q, %v", title, err)
	}
	if prepared.EncryptedDescription != nil {
		t.Errorf("unexpected encrypted description: %q", *prepared.EncryptedDescription)
	}
}

// TestPrepareGroupCreateEmptyTitleSignsNullSentinel pins absent-value
// normalization across the FFI: an empty (Go zero-value) title is "not set"
// and must sign the null sentinel, not an empty string.
func TestPrepareGroupCreateEmptyTitleSignsNullSentinel(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	prepared, err := chat.PrepareGroupCreate(GroupCreateParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}},
		ConversationID:    "g123",
		MemberIDs:         []string{"910002", "910005"},
		AdminIDs:          []string{"910002"},
		// Title left as the zero value.
	})
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	// Trailing slots: legacy upgrade, title, avatar_url — all unset → null
	// sentinels.
	create := prepared.ActionSignatures[1]
	if !signedOver(t, chat, create, "GroupChangeEvent.GroupCreate,"+create.MessageID+",910002,"+
		prepared.ConversationKeyVersion+",910002,910005,null,null,null") {
		t.Errorf("the title and avatar must sign as the null sentinel: %+v", create)
	}
	if prepared.EncryptedTitle != nil {
		t.Errorf("an unset title must not be encrypted: %+v", prepared)
	}
}

// TestPrepareGroupCreateEncryptsACommaTitle: the plaintext never enters the
// comma-joined signature payload, only its base64 ciphertext does, so a
// title with a comma encrypts and signs.
func TestPrepareGroupCreateEncryptsACommaTitle(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	prepared, err := chat.PrepareGroupCreate(GroupCreateParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}},
		ConversationID:    "g123",
		MemberIDs:         []string{"910002", "910005"},
		AdminIDs:          []string{"910002"},
		Title:             "Team, the sequel",
	})
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	title, err := chat.Decrypt(*prepared.EncryptedTitle, prepared.ConversationKey)
	if err != nil || title != "Team, the sequel" {
		t.Errorf("encrypted title decrypts to %q, %v", title, err)
	}
}

func TestDecryptEventInvalidInput(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Invalid base64 event should error
	_, err := chat.DecryptEvent(DecryptEventParams{EventB64: "not-valid-base64!!!"})
	if err == nil {
		t.Error("expected error for invalid base64 event input")
	}
}

func TestDecryptEventsEmptyList(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Empty events list should return an empty result, not an error
	result, err := chat.DecryptEvents(DecryptEventsParams{Events: []string{}})
	if err != nil {
		t.Fatalf("DecryptEvents (empty) failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result for empty events list")
	}
}

func TestDecryptEventsInvalidEvent(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// The batch API never throws for a bad event: it must return a result
	// with exactly one per-event error keyed by the event's index.
	result, err := chat.DecryptEvents(DecryptEventsParams{Events: []string{"not-valid-base64!!!"}})
	if err != nil {
		t.Fatalf("DecryptEvents must collect per-event errors, got top-level error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if len(result.Events) != 0 {
		t.Errorf("expected 0 messages, got %d", len(result.Events))
	}
	if len(result.Errors) != 1 {
		t.Fatalf("expected exactly 1 error, got %v", result.Errors)
	}
	if msg, ok := result.Errors["0"]; !ok || msg == "" {
		t.Errorf(`expected a non-empty error keyed "0", got %v`, result.Errors)
	}
}

// TestDecryptEventsFixtureVectors drives the batch and single-event decrypt
// contracts over the committed event vectors: a signed KeyChange carrying the
// fixture conversation key, a signed message under it, and a garbage entry.
func TestDecryptEventsFixtureVectors(t *testing.T) {
	v := loadVectors(t)

	chat := New() // default reject-unverified policy
	defer chat.Close()
	// Import + registered key version in one call.
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	signingKeys := v.eventSigningKeys()

	result, err := chat.DecryptEvents(DecryptEventsParams{
		Events:      []string{v.EventKeyChangeB64, v.EventMessageB64, v.EventGarbageB64},
		SigningKeys: signingKeys,
	})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}

	// The garbage event is the only error, keyed by its index.
	if len(result.Errors) != 1 {
		t.Fatalf("expected exactly 1 error, got %v", result.Errors)
	}
	if _, ok := result.Errors["2"]; !ok {
		t.Errorf(`expected the error keyed "2", got %v`, result.Errors)
	}

	// The signed KeyChange's key is adopted with the fixture bytes/version.
	if result.ConversationKeys.LatestVersion == nil ||
		*result.ConversationKeys.LatestVersion != v.EventConversationKeyVersion {
		t.Errorf("unexpected latest_version: %v", result.ConversationKeys.LatestVersion)
	}
	adopted, ok := result.ConversationKeys.Keys[v.EventConversationKeyVersion]
	if !ok {
		t.Fatalf("conversation key %q not adopted", v.EventConversationKeyVersion)
	}
	if !bytes.Equal(adopted, v.conversationKey(t)) {
		t.Errorf("adopted key mismatch:\ngot  %x\nwant %x", adopted, v.conversationKey(t))
	}

	// Exactly one verified KeyChange and one verified message with the
	// fixture text.
	var keyChanges []*KeyChangeEvent
	var messages []*Message
	for i := range result.Events {
		if kc := result.Events[i].Event.AsKeyChange(); kc != nil {
			keyChanges = append(keyChanges, kc)
		}
		if msg := result.Events[i].Event.AsMessage(); msg != nil {
			messages = append(messages, msg)
		}
	}
	if len(keyChanges) != 1 {
		t.Fatalf("expected 1 KeyChange, got %d", len(keyChanges))
	}
	if !keyChanges[0].Verified {
		t.Error("expected the fixture KeyChange to verify")
	}
	if keyChanges[0].ConversationKeyVersion != v.EventConversationKeyVersion {
		t.Errorf("unexpected KeyChange conversation_key_version: %q", keyChanges[0].ConversationKeyVersion)
	}
	if keys := keyChanges[0].ConversationParticipantKeys; len(keys) == 0 ||
		keys[0].UserID == "" || keys[0].EncryptedConversationKey == "" || keys[0].PublicKeyVersion == "" {
		t.Errorf("KeyChange conversation_participant_keys not read: %+v", keys)
	}
	if len(messages) != 1 {
		t.Fatalf("expected 1 message, got %d", len(messages))
	}
	if version := messages[0].ConversationKeyVersion; version == nil || *version != v.EventConversationKeyVersion {
		t.Errorf("unexpected message conversation_key_version: %v", version)
	}
	if messages[0].Text() != v.EventMessageText {
		t.Errorf("message text mismatch:\ngot  %q\nwant %q", messages[0].Text(), v.EventMessageText)
	}
	if !messages[0].Verified {
		t.Error("expected the fixture message to verify")
	}

	// Single-event path with pre-cached keys verifies the same message …
	cached := map[string][]byte{v.EventConversationKeyVersion: adopted}
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64: v.EventMessageB64, ConversationKeys: cached, SigningKeys: signingKeys,
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	single := event.AsMessage()
	if single == nil {
		t.Fatalf("expected a Message event, got type %q", event.Type)
	}
	if single.Text() != v.EventMessageText || !single.Verified {
		t.Errorf("unexpected single-event result: text=%q verified=%v", single.Text(), single.Verified)
	}

	// … and errors on the garbage event.
	if _, err := chat.DecryptEvent(DecryptEventParams{EventB64: v.EventGarbageB64, SigningKeys: signingKeys}); err == nil {
		t.Error("expected DecryptEvent to error on the garbage event")
	}
}

// TestFailureEventFixtureVector pins the decoded failure metadata: failure
// events are unsigned by protocol, so the vector decodes with no conversation
// or signing keys, and the JSON carries the PascalCase discriminator values.
func TestFailureEventFixtureVector(t *testing.T) {
	v := loadVectors(t)

	chat := New() // default reject-unverified policy
	defer chat.Close()

	event, err := chat.DecryptEvent(DecryptEventParams{EventB64: v.EventFailureB64})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	if event.Type != "Failure" {
		t.Fatalf("expected a Failure event, got type %q", event.Type)
	}
	var failure struct {
		EventMeta
		Failure       string `json:"failure"`
		RateLimitTier string `json:"rate_limit_tier"`
	}
	if err := json.Unmarshal(event.Raw(), &failure); err != nil {
		t.Fatalf("decode failure event: %v", err)
	}
	if failure.Failure != "RateLimitUpsell" {
		t.Errorf("unexpected failure type: %q", failure.Failure)
	}
	if failure.RateLimitTier != "Premium" {
		t.Errorf("unexpected rate limit tier: %q", failure.RateLimitTier)
	}
	if failure.SenderID == nil || *failure.SenderID != v.EventSenderID {
		t.Errorf("unexpected sender_id: %v", failure.SenderID)
	}
}

// TestUnencryptedMessagesDefaultPolicyAndDowngradeProtection verifies that
// unencrypted messages decode by default only when the conversation is not
// known to be encrypted, and are rejected otherwise (while non-message signed
// events without a signature stay rejected).
func TestUnencryptedMessagesDefaultPolicyAndDowngradeProtection(t *testing.T) {
	v := loadVectors(t)
	signingKeys := v.eventSigningKeys()

	isVerificationErr := func(err error) bool {
		var chatErr *Error
		return errors.As(err, &chatErr) && chatErr.Kind == ErrorKindVerification
	}

	fresh := New()
	defer fresh.Close()

	ev, err := fresh.DecryptEvent(DecryptEventParams{EventB64: v.EventUnencryptedB64})
	if err != nil {
		t.Fatalf("DecryptEvent(unencrypted) on fresh chat failed: %v", err)
	}
	msg := ev.AsMessage()
	if msg == nil {
		t.Fatalf("expected Message, got %q", ev.Type)
	}
	if msg.Text() != v.EventUnencryptedText {
		t.Errorf("unexpected text: %q", msg.Text())
	}
	if msg.ConversationKeyVersion != nil {
		t.Errorf("expected nil ConversationKeyVersion, got %q", *msg.ConversationKeyVersion)
	}
	if msg.Verified {
		t.Error("expected Verified=false")
	}

	// Non-message signed event without a signature is still rejected by default.
	if _, err := fresh.DecryptEvent(DecryptEventParams{EventB64: v.EventUnsignedReadReceiptB64}); err == nil {
		t.Fatal("expected unsigned read receipt to fail under default policy")
	} else if !isVerificationErr(err) {
		t.Errorf("expected ErrorKindVerification, got %v", err)
	}

	// Non-timestamp supplied key fails closed; ms-timestamp supplied key allows
	// strictly earlier messages and rejects messages at/after it.
	for _, evB64 := range []string{v.EventUnencryptedBeforeEncryptionB64, v.EventUnencryptedB64} {
		if _, err := fresh.DecryptEvent(DecryptEventParams{
			EventB64:         evB64,
			ConversationKeys: v.conversationKeys(t),
		}); err == nil {
			t.Fatal("expected non-timestamp supplied key to fail closed")
		} else if !isVerificationErr(err) || !strings.Contains(err.Error(), "known to be encrypted") {
			t.Errorf("unexpected error: %v", err)
		}
	}
	tsKeys := map[string][]byte{"1700000000000": mustDecodeB64(t, v.ConversationKeyB64)}
	if ev, err := fresh.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventUnencryptedBeforeEncryptionB64,
		ConversationKeys: tsKeys,
	}); err != nil {
		t.Fatalf("expected pre-encryption message before ms-timestamp key to succeed: %v", err)
	} else if m := ev.AsMessage(); m == nil || m.Text() != v.EventUnencryptedBeforeEncryptionText || m.Verified || m.ConversationKeyVersion != nil {
		t.Errorf("unexpected pre-encryption message: %+v", m)
	}
	if _, err := fresh.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventUnencryptedB64,
		ConversationKeys: tsKeys,
	}); err == nil {
		t.Fatal("expected at-start message with ms-timestamp key to fail")
	} else if !isVerificationErr(err) || !strings.Contains(err.Error(), "known to be encrypted") {
		t.Errorf("unexpected error: %v", err)
	}

	// Mixed-history decryptEvents batch: pre-encryption unencrypted succeeds,
	// KeyChange + encrypted verify, at/after-start unencrypted is rejected,
	// and another conversation's unencrypted message succeeds — independent of order.
	for _, newestFirst := range []bool{false, true} {
		mixed := New()
		defer mixed.Close()
		if err := mixed.ImportKeys(ImportKeysParams{
			Keys:              mustDecodeB64(t, v.PrivateKeysConcatB64),
			SigningKeyVersion: v.EventRecipientKeyVersion,
		}); err != nil {
			t.Fatalf("ImportKeys: %v", err)
		}
		events := []string{
			v.EventUnencryptedBeforeEncryptionB64,
			v.EventKeyChangeB64,
			v.EventMessageB64,
			v.EventUnencryptedB64,
			v.EventUnencryptedOtherConversationB64,
		}
		plainIdx := "3"
		if newestFirst {
			for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
				events[i], events[j] = events[j], events[i]
			}
			plainIdx = "1"
		}
		batch, err := mixed.DecryptEvents(DecryptEventsParams{Events: events, SigningKeys: signingKeys})
		if err != nil {
			t.Fatalf("DecryptEvents: %v", err)
		}
		if len(batch.Errors) != 1 || !strings.Contains(batch.Errors[plainIdx], "known to be encrypted") {
			t.Fatalf("expected downgrade error at index %s, got %v", plainIdx, batch.Errors)
		}
		gotByText := map[string]*Message{}
		for _, item := range batch.Events {
			if m := item.Event.AsMessage(); m != nil {
				gotByText[m.Text()] = m
			}
		}
		if len(gotByText) != 3 {
			t.Fatalf("expected 3 messages (pre-encryption, encrypted, other conv), got %d", len(gotByText))
		}
		if m := gotByText[v.EventMessageText]; m == nil || !m.Verified || m.ConversationKeyVersion == nil {
			t.Errorf("unexpected encrypted message: %+v", m)
		}
		if m := gotByText[v.EventUnencryptedBeforeEncryptionText]; m == nil || m.Verified || m.ConversationKeyVersion != nil {
			t.Errorf("unexpected pre-encryption message: %+v", m)
		}
		if m := gotByText[v.EventUnencryptedOtherConversationText]; m == nil || m.Verified || m.ConversationKeyVersion != nil {
			t.Errorf("unexpected other-conversation message: %+v", m)
		}

		// Follow-up single-event decrypt: pre-encryption succeeds, post-encryption fails.
		if ev, err := mixed.DecryptEvent(DecryptEventParams{EventB64: v.EventUnencryptedBeforeEncryptionB64}); err != nil {
			t.Fatalf("expected pre-encryption follow-up to succeed: %v", err)
		} else if m := ev.AsMessage(); m == nil || m.Text() != v.EventUnencryptedBeforeEncryptionText || m.Verified {
			t.Errorf("unexpected pre-encryption follow-up: %+v", m)
		}
		if _, err := mixed.DecryptEvent(DecryptEventParams{EventB64: v.EventUnencryptedB64}); err == nil {
			t.Fatal("expected post-encryption unencrypted message to fail")
		} else if !isVerificationErr(err) || !strings.Contains(err.Error(), "known to be encrypted") {
			t.Errorf("unexpected error: %v", err)
		}

		mixed.SetRejectUnverified(false)
		allowed, err := mixed.DecryptEvent(DecryptEventParams{EventB64: v.EventUnencryptedB64})
		if err != nil {
			t.Fatalf("SetRejectUnverified(false) should allow unencrypted message: %v", err)
		}
		if m := allowed.AsMessage(); m == nil || m.Text() != v.EventUnencryptedText || m.Verified {
			t.Errorf("unexpected permissive message: %+v", m)
		}
	}
}

// TestSigningKeyEntryJSONShape guards that SigningKeyEntry serializes the full
// 5-field shape the native core requires. The signing-key payload must include
// identity_public_key and identity_public_key_signature; the parser requires the
// full 5-field shape.
func TestSigningKeyEntryJSONShape(t *testing.T) {
	entry := SigningKeyEntry{
		UserID:                     "111",
		PublicKeyVersion:           "v1",
		PublicKey:                  "SIGNING_B64",
		IdentityPublicKey:          "IDENTITY_B64",
		IdentityPublicKeySignature: "BINDING_SIG_B64",
	}
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	for _, key := range []string{
		`"user_id"`, `"public_key_version"`, `"public_key"`,
		`"identity_public_key"`, `"identity_public_key_signature"`,
	} {
		if !bytes.Contains(data, []byte(key)) {
			t.Errorf("SigningKeyEntry JSON missing %s: %s", key, data)
		}
	}
}

// TestDecryptEventsMalformedSigningKeysError verifies the FFI surfaces an error
// for a structurally invalid signing-keys payload rather than silently skipping
// verification. A well-formed entry must be accepted.
func TestDecryptEventsMalformedSigningKeysError(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// The typed Go API always serializes the full 5-field entry (see
	// TestSigningKeyEntryJSONShape), so the malformed payload goes through
	// the raw FFI seam: an entry missing identity_public_key /
	// identity_public_key_signature must be rejected, not skipped.
	malformed := `{"events":[],"signing_keys":[{"user_id":"111","public_key_version":"v1","public_key":"SIGNING_B64"}]}`
	if _, err := ffiDecryptEvents(chat.h, malformed); err == nil {
		t.Error("expected an error for a signing-keys payload missing the identity binding fields")
	} else if !strings.Contains(err.Error(), "Invalid params JSON: missing field `identity_public_key`") {
		t.Errorf("unexpected error for malformed signing keys: %v", err)
	}

	// A well-formed (if unused) signing key must be accepted.
	goodKeys := []SigningKeyEntry{{
		UserID:                     "111",
		PublicKeyVersion:           "v1",
		PublicKey:                  "SIGNING_B64",
		IdentityPublicKey:          "IDENTITY_B64",
		IdentityPublicKeySignature: "BINDING_SIG_B64",
	}}
	if _, err := chat.DecryptEvents(DecryptEventsParams{Events: []string{}, SigningKeys: goodKeys}); err != nil {
		t.Fatalf("DecryptEvents with well-formed signing keys failed: %v", err)
	}
}

func TestUpdateConfigInvalid(t *testing.T) {
	chat := New()
	defer chat.Close()

	// UpdateConfig with invalid JSON should error
	err := chat.UpdateConfig("not-valid-json")
	if err == nil {
		t.Error("expected error for invalid JSON config")
	}
}

// TestErrorsCarryTheirKind checks that every failure is an *Error with the
// kind the core reports, and that an invalid-PIN error document's count
// reaches GuessesRemaining.
func TestErrorsCarryTheirKind(t *testing.T) {
	chat := New()
	defer chat.Close()
	kindOf := func(err error) ErrorKind {
		t.Helper()
		var chatErr *Error
		if !errors.As(err, &chatErr) {
			t.Fatalf("expected an *Error, got %v", err)
		}
		return chatErr.Kind
	}

	if kind := kindOf(chat.UpdateConfig("not-valid-json")); kind != ErrorKindInvalidInput {
		t.Errorf("UpdateConfig: %s", kind)
	}
	if _, err := chat.Setup([]byte("123")); kindOf(err) != ErrorKindInvalidInput {
		t.Errorf("weak PIN: %v", err)
	}
	if _, err := chat.DecryptEvent(DecryptEventParams{EventB64: "not base64!"}); kindOf(err) != ErrorKindParse {
		t.Errorf("garbage event: %v", err)
	}
	if _, err := chat.Verify("not base64!", make([]byte, 64), []byte("data")); kindOf(err) != ErrorKindInvalidInput {
		t.Errorf("malformed public key: %v", err)
	}
	if _, err := chat.Sign([]byte("data")); kindOf(err) != ErrorKindInvalidState {
		t.Errorf("sign while locked: %v", err)
	}

	wrongPin := errorFromDocument(`{"kind":"invalid_pin","message":"Juicebox error: Invalid PIN: guesses_remaining=3","guesses_remaining":3}`)
	if wrongPin.Kind != ErrorKindInvalidPin || wrongPin.GuessesRemaining == nil || *wrongPin.GuessesRemaining != 3 {
		t.Errorf("invalid PIN document: %+v", wrongPin)
	}
	noCount := errorFromDocument(`{"kind":"invalid_pin","message":"Juicebox error: Invalid PIN"}`)
	if noCount.GuessesRemaining != nil || noCount.Error() != "Juicebox error: Invalid PIN" {
		t.Errorf("invalid PIN without a count: %+v", noCount)
	}
}

// TestJuiceboxCallsWithoutAConfig checks that a chat created without a
// Juicebox config fails every Juicebox call with the core's invalid-state
// error, the same kind and message in every binding.
func TestJuiceboxCallsWithoutAConfig(t *testing.T) {
	chat := New()
	defer chat.Close()
	if _, err := chat.GenerateKeypairs(); err != nil {
		t.Fatal(err)
	}
	const want = "Invalid state: no Juicebox config: pass the juicebox_config the X API returns " +
		"when you create the chat, or call update_config() first"
	setupErr := func() error { _, err := chat.Setup([]byte("2580")); return err }
	for name, err := range map[string]error{
		"Setup":     setupErr(),
		"Unlock":    chat.Unlock([]byte("2580")),
		"ChangePin": chat.ChangePin([]byte("2580"), []byte("1359")),
		"Delete":    chat.Delete(),
	} {
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidState || chatErr.Message != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !chat.IsUnlocked() {
		t.Error("the keys stay loaded")
	}
}

func TestUpdateConfigXAPIJuiceboxConfigShape(t *testing.T) {
	chat := New()
	defer chat.Close()

	// The X API juicebox_config object (key_store_token_map_json + token_map)
	// must be accepted as-is; the embedded config carries realm public keys
	// and server thresholds that the realms require.
	xAPIConfig := `{
		"key_store_token_map_json": "{\"realms\":[{\"id\":\"aa11\",\"address\":\"https://realm-b.example/\"},{\"id\":\"bb22\",\"address\":\"https://realm-east.example/\",\"public_key\":\"e8b2\"}],\"register_threshold\":2,\"recover_threshold\":2,\"pin_hashing_mode\":\"Standard2019\"}",
		"max_guess_count": 20,
		"token_map": [
			{"key": "aa11", "value": {"address": "https://realm-b.example/", "token": "t1"}},
			{"key": "bb22", "value": {"address": "https://realm-east.example/", "token": "t2"}}
		]
	}`
	if err := chat.UpdateConfig(xAPIConfig); err != nil {
		t.Fatalf("UpdateConfig with X API juicebox_config shape failed: %v", err)
	}

	// A malformed embedded config must error, not silently fall back to the
	// lossy token_map derivation.
	badConfig := `{
		"key_store_token_map_json": "not json",
		"token_map": [
			{"key": "aa11", "value": {"address": "https://realm-b.example/", "token": "t1"}}
		]
	}`
	err := chat.UpdateConfig(badConfig)
	if err == nil {
		t.Fatal("expected error for malformed key_store_token_map_json")
	}
	if !strings.Contains(err.Error(), "Invalid key_store_token_map_json") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestGroupTitleDecryptsWithAGeneratedKey(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Get a fresh conversation key from a prepared key change and encrypt a
	// group title under it.
	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	prep, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "g100",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	key := prep.ConversationKey

	plaintext := "encrypted with a generated key"
	title, err := chat.PrepareGroupTitleChange(GroupTitleChangeParams{
		SenderID: "910002", SigningKeyVersion: "1", ConversationID: "g100", NewTitle: plaintext,
		ConversationKey: key, ConversationKeyVersion: prep.ConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("PrepareGroupTitleChange (generated key) failed: %v", err)
	}
	decrypted, err := chat.Decrypt(title.EncryptedValue, key)
	if err != nil {
		t.Fatalf("Decrypt (generated key) failed: %v", err)
	}
	if decrypted != plaintext {
		t.Errorf("roundtrip mismatch: got %q want %q", decrypted, plaintext)
	}
}

func TestEncryptMessageWithEntitiesAndAttachments(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	payload, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               "1001",
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "hello @user check this link",
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
		Entities:               []EntityTuple{NewEntity(6, 11, "mention")},
		Attachments: []AttachmentDescriptor{
			{
				AttachmentType: "url",
				URL:            "https://example.com",
			},
		},
	})
	if err != nil {
		t.Fatalf("EncryptMessage (entities+attachments) failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
}

func TestEncryptMessageMixedAttachmentTypesRejected(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Only image/gif/video media may appear in multiples; any other
	// attachment type must be the message's only attachment.
	_, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               "910002",
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "mixed attachments",
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
		Attachments: []AttachmentDescriptor{
			{
				AttachmentType: "media",
				MediaHashKey:   "h",
				Width:          100,
				Height:         100,
				FilesizeBytes:  1000,
				Filename:       "pic.jpg",
			},
			{
				AttachmentType: "url",
				URL:            "https://example.com",
			},
		},
	})
	if err == nil {
		t.Fatal("expected mixed attachment types to be rejected")
	}
	if !strings.Contains(err.Error(), "attachment combination") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestEncryptMessageURLAttachmentWithBannerImage(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	width := int64(1200)
	height := int64(630)
	title := "Example Product"
	attachment := AttachmentDescriptor{
		AttachmentType: "url",
		URL:            "https://example.com/product",
		DisplayTitle:   &title,
		BannerImage: &URLAttachmentImageDescriptor{
			MediaHashKey:  "banner-hash",
			FilesizeBytes: 24000,
			Filename:      "banner.jpg",
			Width:         &width,
			Height:        &height,
		},
		FaviconImage: &URLAttachmentImageDescriptor{
			MediaHashKey:  "favicon-hash",
			FilesizeBytes: 1200,
			Filename:      "favicon.ico",
		},
	}

	// The FFI marshals params with encoding/json, so serialize the same way
	// and confirm the banner reaches core under the snake_case keys core
	// deserializes: a JSON-tag typo would silently drop the image (core
	// ignores unknown keys) yet still encrypt successfully.
	marshaled, err := json.Marshal(attachment)
	if err != nil {
		t.Fatalf("marshal attachment: %v", err)
	}
	for _, key := range []string{
		`"banner_image"`, `"favicon_image"`, `"media_hash_key"`,
		`"filesize_bytes"`, `"filename"`,
	} {
		if !strings.Contains(string(marshaled), key) {
			t.Errorf("attachment JSON missing %s: %s", key, marshaled)
		}
	}

	if err := chat.SetIdentity(SetIdentityParams{UserID: "1001", SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "check this out",
		ConversationKeyVersion: "1",
		Attachments:            []AttachmentDescriptor{attachment},
	})
	if err != nil {
		t.Fatalf("EncryptMessage (url attachment with banner) failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
}

func TestDecryptWithWrongKey(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// A title encrypted under the fixture key
	title, err := chat.PrepareGroupTitleChange(GroupTitleChangeParams{
		SenderID: "910002", SigningKeyVersion: "1", ConversationID: "g100", NewTitle: "secret",
		ConversationKey: v.conversationKey(t), ConversationKeyVersion: "1",
	})
	if err != nil {
		t.Fatalf("PrepareGroupTitleChange failed: %v", err)
	}
	ciphertextB64 := title.EncryptedValue

	// Decrypt with a different key should fail
	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	wrong, err := chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		SenderID:          "910002",
		SigningKeyVersion: "1",
		PublicKeys:        publicKeys,
		ConversationID:    "conv-1",
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	_, err = chat.Decrypt(ciphertextB64, wrong.ConversationKey)
	if err == nil {
		t.Error("expected error when decrypting with wrong key")
	}
}

func TestGenerateKeypairsProducesDifferentKeys(t *testing.T) {
	chat1 := New()
	defer chat1.Close()
	p1, err := chat1.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs (1) failed: %v", err)
	}

	chat2 := New()
	defer chat2.Close()
	p2, err := chat2.GenerateKeypairs()
	if err != nil {
		t.Fatalf("GenerateKeypairs (2) failed: %v", err)
	}

	if p1.PublicKey.PublicKey == p2.PublicKey.PublicKey {
		t.Error("two GenerateKeypairs calls should produce different identity keys")
	}
	if p1.PublicKey.SigningPublicKey == p2.PublicKey.SigningPublicKey {
		t.Error("two GenerateKeypairs calls should produce different signing keys")
	}
}

func TestEncryptReplyWithAttachments(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	if err := chat.SetIdentity(SetIdentityParams{UserID: "1001", SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	replyText := "original message"
	payload, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "replying with media",
		ConversationKeyVersion: "1",
		ReplyToSequenceID:      "seq-100",
		ReplyToSenderID:        "12345",
		ReplyToText:            &replyText,
		Attachments: []AttachmentDescriptor{
			{
				AttachmentType: "media",
				MediaHashKey:   "abc123hash",
				Width:          640,
				Height:         480,
				FilesizeBytes:  102400,
				Filename:       "photo.jpg",
			},
		},
	})
	if err != nil {
		t.Fatalf("EncryptReply (with attachments) failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
}

func TestEncryptMessageMediaAttachmentZeroDimensions(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Zero-valued media dimensions are valid (e.g. audio or file media) and
	// must be transmitted rather than dropped by omitempty: core requires
	// the fields and would reject an attachment missing them.
	if err := chat.SetIdentity(SetIdentityParams{UserID: "1001", SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "attachment with zero dimensions",
		ConversationKeyVersion: "1",
		Attachments: []AttachmentDescriptor{
			{
				AttachmentType: "media",
				MediaHashKey:   "zerohash",
				Width:          0,
				Height:         0,
				FilesizeBytes:  2048,
				Filename:       "voice.ogg",
			},
		},
	})
	if err != nil {
		t.Fatalf("EncryptMessage (zero-dimension media) failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
}

func TestExportKeysIdentityOnly(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	identityOnly := v.privateKeys(t)[:32]
	if err := chat.ImportKeys(ImportKeysParams{Keys: identityOnly}); err != nil {
		t.Fatalf("ImportKeys (identity only) failed: %v", err)
	}

	// Identity-only sessions can export (32 bytes), matching core; only a
	// session with no identity key at all returns nil.
	exported, err := chat.ExportKeys()
	if err != nil {
		t.Fatalf("ExportKeys failed: %v", err)
	}
	if len(exported) != 32 {
		t.Fatalf("expected 32 exported bytes, got %d", len(exported))
	}
}

func TestPrepareGroupMembersChangeWithOptionalFields(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	ttl := int64(86400000)
	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	prepared, err := chat.PrepareGroupMembersChange(GroupMembersChangeParams{
		SenderID:                "910002",
		SigningKeyVersion:       "1",
		PublicKeys:              publicKeys,
		ConversationID:          "g123",
		NewMemberIDs:            []string{"910010"},
		CurrentMemberIDs:        []string{"910002"},
		CurrentAdminIDs:         []string{"910002"},
		CurrentPendingMemberIDs: []string{"910011"},
		CurrentTitle:            "My Group Chat",
		CurrentAvatarURL:        "https://example.com/avatar.png",
		CurrentTTLMsec:          &ttl,
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersChange (optional fields) failed: %v", err)
	}
	// Two signed actions: the key change and the member add. The add signs
	// the encrypted title, the avatar URL and the ttl; pending members are
	// not signed, and unset screen-capture blocking signs as the trailing
	// null sentinel.
	if len(prepared.ActionSignatures) != 2 || prepared.EncryptedTitle == nil {
		t.Fatalf("expected 2 action signatures and an encrypted title, got %+v", prepared)
	}
	add := prepared.ActionSignatures[1]
	if !signedOver(t, chat, add, "GroupChangeEvent.GroupMemberAddChange,"+add.MessageID+
		",910002,g123,910010,910002,910002,"+*prepared.EncryptedTitle+
		",https://example.com/avatar.png,86400000,"+prepared.ConversationKeyVersion+",null") {
		t.Errorf("unexpected member-add signature: %+v", add)
	}
}

func TestPrepareGroupMembersChangeScreenCaptureBlocking(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	enabled := true
	publicKeys := []PublicKeyInput{{UserID: "910002", IdentityPublicKey: v.IdentityPublicB64, PublicKeyVersion: "1"}}
	prepared, err := chat.PrepareGroupMembersChange(GroupMembersChangeParams{
		SenderID:                            "910002",
		SigningKeyVersion:                   "1",
		PublicKeys:                          publicKeys,
		ConversationID:                      "g123",
		NewMemberIDs:                        []string{"910010"},
		CurrentMemberIDs:                    []string{"910002"},
		CurrentAdminIDs:                     []string{"910002"},
		CurrentScreenCaptureBlockingEnabled: &enabled,
	})
	if err != nil {
		t.Fatalf("PrepareGroupMembersChange (screen capture) failed: %v", err)
	}
	// The group's screen-capture-blocking state fills the trailing signed slot.
	add := prepared.ActionSignatures[1]
	if !signedOver(t, chat, add, "GroupChangeEvent.GroupMemberAddChange,"+add.MessageID+
		",910002,g123,910010,910002,910002,null,null,null,"+prepared.ConversationKeyVersion+",true") {
		t.Errorf("expected the add to sign the screen-capture flag: %+v", add)
	}
	if prepared.ActionSignatures[1].EncodedMessageEventDetail == "" {
		t.Error("expected non-empty member-add encoded event detail")
	}
}

func TestEncryptFileLargerPayload(t *testing.T) {
	v := loadVectors(t)
	chat := mediaSender(t, v)
	defer chat.Close()

	// A file spanning several frames.
	file := bytes.Repeat([]byte{'A'}, 100_000)
	payload := sendFiles(t, chat, v, "a large file", []AttachmentDescriptor{mediaAttachment("large")})
	encrypted, err := chat.EncryptFile(EncryptFileParams{
		File:                   file,
		EventB64:               payload.EventB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		MediaHashKey:           "large",
	})
	if err != nil {
		t.Fatalf("EncryptFile (large) failed: %v", err)
	}
	params := fileParams(t, v, payload, "large")
	params.Encrypted = encrypted
	decrypted, err := chat.DecryptFile(params)
	if err != nil {
		t.Fatalf("DecryptFile (large) failed: %v", err)
	}
	if !bytes.Equal(decrypted, file) {
		t.Error("large file roundtrip mismatch")
	}
}

func TestDecryptEventsWithSigningKeys(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Pass signing keys with empty events; should succeed
	signingKeys := []SigningKeyEntry{
		{
			UserID:           "910002",
			PublicKeyVersion: "1",
			PublicKey:        v.SigningPublicB64,
		},
	}
	result, err := chat.DecryptEvents(DecryptEventsParams{Events: []string{}, SigningKeys: signingKeys})
	if err != nil {
		t.Fatalf("DecryptEvents (with signing keys) failed: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestEncryptMessageThenVerifySignature(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	payload, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               "1001",
		ConversationID:         "conv-1",
		ConversationKey:        v.conversationKey(t),
		Text:                   "verifiable message",
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}

	// SignatureInfo should have the versions we passed
	if payload.SignatureInfo.PublicKeyVersion == "" {
		t.Error("expected non-empty public_key_version in signature_info")
	}
	if payload.SignatureInfo.SignatureVersion == "" {
		t.Error("expected non-empty signature_version in signature_info")
	}
	if payload.EncodedMessageEventSignature == "" {
		t.Error("expected non-empty encoded_message_event_signature")
	}
}

func TestEventUnmarshalAndTypeAccessors(t *testing.T) {
	// Test Event.UnmarshalJSON and AsMessage
	msgJSON := `{
		"type": "Message",
		"content": {
			"content_type": "Text",
			"text": "hello world"
		},
		"verified": true,
		"sender_id": "123",
		"conversation_id": "conv-1"
	}`
	var event Event
	if err := json.Unmarshal([]byte(msgJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON failed: %v", err)
	}
	if event.Type != "Message" {
		t.Errorf("expected type 'Message', got %q", event.Type)
	}
	if event.Raw() == nil {
		t.Error("expected non-nil Raw()")
	}

	// AsMessage should work
	msg := event.AsMessage()
	if msg == nil {
		t.Fatal("AsMessage() returned nil for Message event")
	}
	if msg.Text() != "hello world" {
		t.Errorf("expected text 'hello world', got %q", msg.Text())
	}

	// AsKeyChange should return nil for a Message event
	if event.AsKeyChange() != nil {
		t.Error("AsKeyChange() should return nil for Message event")
	}
	// AsGroupChange should return nil for a Message event
	if event.AsGroupChange() != nil {
		t.Error("AsGroupChange() should return nil for Message event")
	}
}

func TestEventAsKeyChange(t *testing.T) {
	kcJSON := `{
		"type": "KeyChange",
		"conversation_key_version": "2",
		"sender_id": "910004",
		"verified": true,
		"conversation_participant_keys": [
			{"user_id": "910004", "encrypted_conversation_key": "abc123", "public_key_version": "1"},
			{"user_id": "910007", "encrypted_conversation_key": "def456", "public_key_version": "1"}
		]
	}`
	var event Event
	if err := json.Unmarshal([]byte(kcJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON (KeyChange) failed: %v", err)
	}
	if event.Type != "KeyChange" {
		t.Errorf("expected type 'KeyChange', got %q", event.Type)
	}

	kc := event.AsKeyChange()
	if kc == nil {
		t.Fatal("AsKeyChange() returned nil")
	}
	if kc.ConversationKeyVersion != "2" {
		t.Errorf("expected conversation_key_version '2', got %q", kc.ConversationKeyVersion)
	}
	if !kc.Verified {
		t.Error("expected verified == true on the typed KeyChangeEvent")
	}
	if len(kc.ConversationParticipantKeys) != 2 {
		t.Fatalf("expected 2 participant keys, got %d", len(kc.ConversationParticipantKeys))
	}
	if kc.ConversationParticipantKeys[1].EncryptedConversationKey != "def456" {
		t.Errorf("expected encrypted_conversation_key 'def456', got %q", kc.ConversationParticipantKeys[1].EncryptedConversationKey)
	}

	// AsMessage should return nil for a KeyChange event
	if event.AsMessage() != nil {
		t.Error("AsMessage() should return nil for KeyChange event")
	}
}

func TestEventAsGroupChange(t *testing.T) {
	gcJSON := `{
		"type": "GroupChange",
		"sender_id": "admin-1",
		"verified": true,
		"change": {"action": "member_added", "user_id": "910009"}
	}`
	var event Event
	if err := json.Unmarshal([]byte(gcJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON (GroupChange) failed: %v", err)
	}
	if event.Type != "GroupChange" {
		t.Errorf("expected type 'GroupChange', got %q", event.Type)
	}

	gc := event.AsGroupChange()
	if gc == nil {
		t.Fatal("AsGroupChange() returned nil")
	}
	if gc.Change == nil {
		t.Error("expected non-nil Change")
	}
	if !gc.Verified {
		t.Error("expected verified == true on the typed GroupChangeEvent")
	}
}

func TestReadReceiptEventVerified(t *testing.T) {
	rrJSON := `{
		"type": "ReadReceipt",
		"sender_id": "910004",
		"seen_until_sequence_id": "seq-77",
		"verified": true
	}`
	var rr ReadReceiptEvent
	if err := json.Unmarshal([]byte(rrJSON), &rr); err != nil {
		t.Fatalf("ReadReceiptEvent unmarshal failed: %v", err)
	}
	if !rr.Verified {
		t.Error("expected verified == true on the typed ReadReceiptEvent")
	}
	if rr.SeenUntilSequenceID == nil || *rr.SeenUntilSequenceID != "seq-77" {
		t.Errorf("unexpected seen_until_sequence_id: %v", rr.SeenUntilSequenceID)
	}
}

// TestDecryptEventsResultTypedEvents drives the same JSON decode path
// DecryptEvents uses and asserts batch events carry the typed Event (with
// working accessors and raw JSON retained), matching DecryptEvent's shape.
func TestDecryptEventsResultTypedEvents(t *testing.T) {
	resultJSON := `{
		"events": [
			{
				"event": {
					"type": "Message",
					"content": {"content_type": "Text", "text": "typed batch"},
					"verified": true
				},
				"original_b64": "b3JpZ2luYWw="
			}
		],
		"conversation_keys": {"keys": {}, "latest_version": null},
		"errors": {}
	}`
	var result DecryptEventsResult
	if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
		t.Fatalf("DecryptEventsResult unmarshal failed: %v", err)
	}
	if len(result.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(result.Events))
	}
	event := result.Events[0].Event
	if event.Type != "Message" {
		t.Errorf("expected type 'Message', got %q", event.Type)
	}
	msg := event.AsMessage()
	if msg == nil {
		t.Fatal("AsMessage() returned nil for a batch-decrypted Message event")
	}
	if msg.Text() != "typed batch" {
		t.Errorf("expected text 'typed batch', got %q", msg.Text())
	}
	if !msg.Verified {
		t.Error("expected verified == true on the batch message")
	}
	if event.Raw() == nil {
		t.Error("expected the batch event to retain its raw JSON")
	}
	if result.Events[0].OriginalB64 != "b3JpZ2luYWw=" {
		t.Errorf("unexpected original_b64: %q", result.Events[0].OriginalB64)
	}
}

func TestMessageContentReaction(t *testing.T) {
	reactionJSON := `{
		"type": "Message",
		"content": {
			"content_type": "Reaction",
			"emoji": "\ud83d\udc4d",
			"target_message_sequence_id": "seq-42"
		},
		"verified": false
	}`
	var event Event
	if err := json.Unmarshal([]byte(reactionJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON (Reaction) failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil {
		t.Fatal("AsMessage() returned nil for Reaction event")
	}
	if msg.Content.ContentType != "Reaction" {
		t.Errorf("expected content_type 'Reaction', got %q", msg.Content.ContentType)
	}
	if msg.Content.ReactionContent == nil {
		t.Fatal("expected non-nil ReactionContent")
	}
	if msg.Content.ReactionContent.Emoji != "\U0001F44D" {
		t.Errorf("expected thumbs up emoji, got %q", msg.Content.ReactionContent.Emoji)
	}
	if msg.Content.ReactionContent.TargetMessageSequenceID != "seq-42" {
		t.Errorf("expected target_message_sequence_id 'seq-42', got %q", msg.Content.ReactionContent.TargetMessageSequenceID)
	}
	// Text() should return empty for a Reaction
	if msg.Text() != "" {
		t.Errorf("expected empty text for Reaction, got %q", msg.Text())
	}
}

func TestMessageContentReactionRemoved(t *testing.T) {
	rrJSON := `{
		"type": "Message",
		"content": {
			"content_type": "ReactionRemoved",
			"emoji": "\ud83d\udc4e",
			"target_message_sequence_id": "seq-99"
		},
		"verified": false
	}`
	var event Event
	if err := json.Unmarshal([]byte(rrJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON (ReactionRemoved) failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil {
		t.Fatal("AsMessage() returned nil")
	}
	if msg.Content.ContentType != "ReactionRemoved" {
		t.Errorf("expected content_type 'ReactionRemoved', got %q", msg.Content.ContentType)
	}
	if msg.Content.ReactionContent == nil {
		t.Fatal("expected non-nil ReactionContent for ReactionRemoved")
	}
}

func TestFindKeyForUser(t *testing.T) {
	kc := &KeyChangeEvent{
		ConversationKeyVersion: "3",
		ConversationParticipantKeys: []ConversationParticipantKey{
			{UserID: "user-a", EncryptedConversationKey: "key-a", PublicKeyVersion: "1"},
			{UserID: "user-b", EncryptedConversationKey: "key-b", PublicKeyVersion: "2"},
			{UserID: "user-c", EncryptedConversationKey: "key-c", PublicKeyVersion: "1"},
		},
	}

	// Found
	pk := kc.FindKeyForUser("user-b")
	if pk == nil {
		t.Fatal("FindKeyForUser('user-b') returned nil")
	}
	if pk.EncryptedConversationKey != "key-b" {
		t.Errorf("expected encrypted_conversation_key 'key-b', got %q", pk.EncryptedConversationKey)
	}
	if pk.PublicKeyVersion != "2" {
		t.Errorf("expected public_key_version '2', got %q", pk.PublicKeyVersion)
	}

	// Not found
	pk = kc.FindKeyForUser("nonexistent")
	if pk != nil {
		t.Error("FindKeyForUser('nonexistent') should return nil")
	}
}

func TestExtractConversationKeysEmpty(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Extract from empty events list
	bundle, err := chat.ExtractConversationKeys([]string{})
	if err != nil {
		t.Fatalf("ExtractConversationKeys (empty) failed: %v", err)
	}
	if bundle == nil {
		t.Fatal("expected non-nil bundle")
	}
}

func TestExtractConversationKeysInvalid(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Malformed base64 events are skipped, not errored: the contract is a
	// non-nil bundle with no keys and no latest version.
	result, err := chat.ExtractConversationKeys([]string{"not-valid!!!"})
	if err != nil {
		t.Fatalf("ExtractConversationKeys must skip malformed events, got error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if len(result.Keys) != 0 {
		t.Errorf("expected 0 keys for malformed input, got %d", len(result.Keys))
	}
	if result.LatestVersion != nil {
		t.Errorf("expected nil latest_version for malformed input, got %q", *result.LatestVersion)
	}
}

// TestEncryptMessageRejectsAFileWithoutANameOrASize checks that the core
// rejects a file's empty filename or a size of 0, which receiving clients
// would discard the file for, with an invalid-input error naming the file.
func TestEncryptMessageRejectsAFileWithoutANameOrASize(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatal(err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "910002", SigningKeyVersion: "1"}); err != nil {
		t.Fatal(err)
	}
	const noName = "has an empty filename: pass the file's original name"
	const noSize = "has filesize_bytes 0: pass the encrypted file's size, which encrypted_file_size gives"
	media := func(size int64, filename string) AttachmentDescriptor {
		return AttachmentDescriptor{AttachmentType: "media", MediaHashKey: "photo", Width: 100, Height: 100, FilesizeBytes: size, Filename: filename}
	}
	card := func(banner, favicon *URLAttachmentImageDescriptor) AttachmentDescriptor {
		return AttachmentDescriptor{AttachmentType: "url", URL: "https://example.com", BannerImage: banner, FaviconImage: favicon}
	}
	cases := []struct {
		attachment AttachmentDescriptor
		want       string
	}{
		{media(1000, ""), "media_hash_key 'photo' " + noName},
		{media(0, "photo.jpg"), "media_hash_key 'photo' " + noSize},
		{card(&URLAttachmentImageDescriptor{MediaHashKey: "banner", FilesizeBytes: 1000}, nil), "media_hash_key 'banner' " + noName},
		{card(nil, &URLAttachmentImageDescriptor{MediaHashKey: "favicon", Filename: "favicon.png"}), "media_hash_key 'favicon' " + noSize},
	}
	for _, c := range cases {
		_, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         "conv-1",
			Text:                   "a file",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: "1",
			Attachments:            []AttachmentDescriptor{c.attachment},
		})
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput || chatErr.Message != c.want {
			t.Errorf("got %v, want %q", err, c.want)
		}
	}
}

// TestEncryptMessageRejectsAnUnknownEntityType checks that an unknown or
// empty entity type fails with an invalid-input error naming it instead of
// dropping the entity.
func TestEncryptMessageRejectsAnUnknownEntityType(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatal(err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "910002", SigningKeyVersion: "1"}); err != nil {
		t.Fatal(err)
	}
	for _, entityType := range []string{"bogus", ""} {
		_, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         "conv-1",
			Text:                   "hi @bob",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: "1",
			Entities:               []EntityTuple{NewEntity(3, 7, entityType)},
		})
		want := "Invalid entity_type '" + entityType + "': pass url, mention, hashtag, cashtag, email, address or phone_number"
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput || chatErr.Message != want {
			t.Errorf("%q: got %v, want %q", entityType, err, want)
		}
	}
}

// TestEncryptMessageRejectsInvalidOffsetsLinksPostsAndDimensions checks the
// core's invalid-input errors for entity offsets that aren't a valid range of
// the text's UTF-16 code units, a URL card without a url, a post without an id
// or URL, and a negative width or height.
func TestEncryptMessageRejectsInvalidOffsetsLinksPostsAndDimensions(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatal(err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "910002", SigningKeyVersion: "1"}); err != nil {
		t.Fatal(err)
	}
	send := func(text string, entities []EntityTuple, attachments []AttachmentDescriptor) error {
		_, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         "conv-1",
			Text:                   text,
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: "1",
			Entities:               entities,
			Attachments:            attachments,
		})
		return err
	}
	negative := int64(-1)
	photo := AttachmentDescriptor{AttachmentType: "media", MediaHashKey: "photo", Width: -1, Height: 100, FilesizeBytes: 1000, Filename: "photo.jpg"}
	banner := &URLAttachmentImageDescriptor{MediaHashKey: "banner", FilesizeBytes: 1000, Filename: "b.png", Height: &negative}
	cases := []struct {
		entities    []EntityTuple
		attachments []AttachmentDescriptor
		want        string
	}{
		{[]EntityTuple{NewEntity(-1, 4, "mention")}, nil, "Invalid entity offsets -1..4: offsets count UTF-16 code units of the text, from 0"},
		{[]EntityTuple{NewEntity(5, 3, "mention")}, nil, "Invalid entity offsets 5..3: end is before start"},
		{[]EntityTuple{NewEntity(3, 3, "mention")}, nil, "Invalid entity offsets 3..3: range is empty (start must be less than end)"},
		{[]EntityTuple{NewEntity(3, 8, "mention")}, nil, "Invalid entity offsets 3..8: end is past the end of the text, which is 7 UTF-16 code units"},
		{nil, []AttachmentDescriptor{{AttachmentType: "url"}}, "a URL card's url is empty: pass the link the card shows"},
		{nil, []AttachmentDescriptor{{AttachmentType: "post"}}, "a post attachment has neither rest_id nor post_url: pass the post's id or its URL"},
		{nil, []AttachmentDescriptor{photo}, "media_hash_key 'photo' has width -1: pass the width in pixels, 0 or more"},
		{nil, []AttachmentDescriptor{{AttachmentType: "url", URL: "https://example.com", BannerImage: banner}}, "media_hash_key 'banner' has height -1: pass the height in pixels, 0 or more"},
	}
	for _, c := range cases {
		err := send("hi @bob", c.entities, c.attachments)
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput || chatErr.Message != c.want {
			t.Errorf("got %v, want %q", err, c.want)
		}
	}
	// Offsets count UTF-16 code units: "é @bob" is 6 units ("@bob" is 2..6),
	// and "😀 @bob" is 7 units ("@bob" is 3..7).
	if err := send("é @bob", []EntityTuple{NewEntity(2, 6, "mention")}, nil); err != nil {
		t.Errorf("UTF-16 offsets (BMP): %v", err)
	}
	if err := send("😀 @bob", []EntityTuple{NewEntity(3, 7, "mention")}, nil); err != nil {
		t.Errorf("UTF-16 offsets (emoji): %v", err)
	}
	err := send("😀 @bob", []EntityTuple{NewEntity(0, 1, "mention")}, nil)
	var chatErr *Error
	const wantSurrogate = "Invalid entity offsets 0..1: end (1) splits a UTF-16 surrogate pair"
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput || chatErr.Message != wantSurrogate {
		t.Errorf("surrogate split: got %v, want %q", err, wantSurrogate)
	}

	repro := "こんにちは https://x.com 😀 https://www.amazon.com"
	b1 := strings.Index(repro, "https://x.com")
	b2 := strings.Index(repro, "https://www.amazon.com")
	u1Start, err := UTF8ByteOffsetToUTF16(repro, b1)
	if err != nil || u1Start != 6 {
		t.Fatalf("UTF8ByteOffsetToUTF16(u1Start): got %d, %v", u1Start, err)
	}
	u1End, err := UTF8ByteOffsetToUTF16(repro, b1+len("https://x.com"))
	if err != nil || u1End != 19 {
		t.Fatalf("UTF8ByteOffsetToUTF16(u1End): got %d, %v", u1End, err)
	}
	u2Start, err := UTF8ByteOffsetToUTF16(repro, b2)
	if err != nil || u2Start != 23 {
		t.Fatalf("UTF8ByteOffsetToUTF16(u2Start): got %d, %v", u2Start, err)
	}
	u2End, err := UTF8ByteOffsetToUTF16(repro, b2+len("https://www.amazon.com"))
	if err != nil || u2End != 45 {
		t.Fatalf("UTF8ByteOffsetToUTF16(u2End): got %d, %v", u2End, err)
	}
	if cp, err := CodePointOffsetToUTF16(repro, 22); err != nil || cp != 23 {
		t.Fatalf("CodePointOffsetToUTF16(22): got %d, %v", cp, err)
	}
	if err := send(repro, []EntityTuple{NewEntity(u1Start, u1End, "url"), NewEntity(u2Start, u2End, "url")}, nil); err != nil {
		t.Errorf("repro UTF-16 offsets: %v", err)
	}
	for _, badByte := range []int{-1, 1, len(repro) + 1} {
		if _, err := UTF8ByteOffsetToUTF16(repro, badByte); err == nil {
			t.Errorf("UTF8ByteOffsetToUTF16(%d): expected error", badByte)
		}
	}
	for _, badCP := range []int{-1, 45} {
		if _, err := CodePointOffsetToUTF16(repro, badCP); err == nil {
			t.Errorf("CodePointOffsetToUTF16(%d): expected error", badCP)
		}
	}
}

// TestAnEmptyJuiceboxConfigFailsWithTheNoConfigError checks that an empty or
// blank config fails as a chat without one does, at creation and in
// UpdateConfig.
func TestAnEmptyJuiceboxConfigFailsWithTheNoConfigError(t *testing.T) {
	const want = "Invalid state: no Juicebox config: pass the juicebox_config the X API returns " +
		"when you create the chat, or call update_config() first"
	noConfig := func(err error) bool {
		var chatErr *Error
		return errors.As(err, &chatErr) && chatErr.Kind == ErrorKindInvalidState && chatErr.Message == want
	}
	for _, empty := range []string{"", "  "} {
		if chat, err := NewWithJuiceboxConfig(empty); chat != nil || !noConfig(err) {
			t.Errorf("NewWithJuiceboxConfig(%q): %v", empty, err)
		}
	}
	chat := New()
	defer chat.Close()
	if err := chat.UpdateConfig(""); !noConfig(err) {
		t.Errorf("UpdateConfig(\"\"): %v", err)
	}
}

func TestNewEntityHelper(t *testing.T) {
	e := NewEntity(0, 5, "bold")
	if e[0] != 0 || e[1] != 5 || e[2] != "bold" {
		t.Errorf("NewEntity mismatch: got %v", e)
	}
}

func TestEventUnknownType(t *testing.T) {
	// An unknown event type should unmarshal without error
	unknownJSON := `{"type": "FutureEvent", "data": "something"}`
	var event Event
	if err := json.Unmarshal([]byte(unknownJSON), &event); err != nil {
		t.Fatalf("Event.UnmarshalJSON (unknown type) failed: %v", err)
	}
	if event.Type != "FutureEvent" {
		t.Errorf("expected type 'FutureEvent', got %q", event.Type)
	}
	// All typed accessors should return nil
	if event.AsMessage() != nil {
		t.Error("AsMessage should return nil for unknown type")
	}
	if event.AsKeyChange() != nil {
		t.Error("AsKeyChange should return nil for unknown type")
	}
	if event.AsGroupChange() != nil {
		t.Error("AsGroupChange should return nil for unknown type")
	}
	// Raw should still be available
	if event.Raw() == nil {
		t.Error("Raw() should be non-nil")
	}
}

// TestEncryptMessageSignatureVersionAndRoundtrip pins the v1 wire
// signature_version to "10" and decrypts the sent message from its framed
// event.
func TestEncryptMessageSignatureVersionAndRoundtrip(t *testing.T) {
	v := loadVectors(t)

	chat := newV1Chat(t)
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	waitForV1(t, chat)

	payload, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               v.EventSenderID,
		ConversationID:         v.EventConversationID,
		ConversationKey:        v.conversationKey(t),
		Text:                   "version ten please",
		ConversationKeyVersion: v.EventConversationKeyVersion,
		SigningKeyVersion:      v.EventSigningKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" {
		t.Error("expected non-empty encoded_message_create_event")
	}
	if payload.Signature == "" {
		t.Error("expected non-empty signature")
	}
	if payload.EncodedMessageEventSignature == "" {
		t.Error("expected non-empty encoded_message_event_signature")
	}
	if payload.ConversationKeyVersion != v.EventConversationKeyVersion {
		t.Errorf("expected conversation_key_version %q, got %q", v.EventConversationKeyVersion, payload.ConversationKeyVersion)
	}
	if payload.SignatureInfo.PublicKeyVersion != v.EventSigningKeyVersion {
		t.Errorf("expected signature_info.public_key_version %q, got %q", v.EventSigningKeyVersion, payload.SignatureInfo.PublicKeyVersion)
	}
	// signature_version is pinned to the v1 wire format.
	if payload.SignatureInfo.SignatureVersion != "10" {
		t.Errorf("expected signature_version '10', got %q", payload.SignatureInfo.SignatureVersion)
	}

	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         payload.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	msg := mustMessage(t, event, err)
	if !msg.Verified {
		t.Error("expected the sent message to verify")
	}
	if text := msg.Text(); text != "version ten please" {
		t.Errorf("decrypted text %q", text)
	}
}

// TestExtractConversationKeysEmptyResultShape verifies that ExtractConversationKeys
// returns a non-nil bundle with an empty key set for both an empty list and an
// unparseable event.
func TestExtractConversationKeysEmptyResultShape(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// Empty input: must yield a non-nil bundle carrying no keys.
	bundle, err := chat.ExtractConversationKeys([]string{})
	if err != nil {
		t.Fatalf("ExtractConversationKeys (empty) failed: %v", err)
	}
	if bundle == nil {
		t.Fatal("expected non-nil bundle for empty input")
	}
	if len(bundle.Keys) != 0 {
		t.Errorf("expected 0 keys for empty input, got %d", len(bundle.Keys))
	}
	if bundle.LatestVersion != nil {
		t.Errorf("expected nil latest_version for empty input, got %q", *bundle.LatestVersion)
	}

	// Garbage input: malformed events are skipped, yielding the same empty
	// bundle with no error.
	garbage, err := chat.ExtractConversationKeys([]string{"not-valid-base64!!!"})
	if err != nil {
		t.Fatalf("ExtractConversationKeys must skip malformed events, got error: %v", err)
	}
	if garbage == nil {
		t.Fatal("expected non-nil bundle for garbage input")
	}
	if len(garbage.Keys) != 0 {
		t.Errorf("expected 0 keys for garbage input, got %d", len(garbage.Keys))
	}
	if garbage.LatestVersion != nil {
		t.Errorf("expected nil latest_version for garbage input, got %q", *garbage.LatestVersion)
	}
}

// TestVerifyWithKeyFromGetPublicKeys signs bytes with the loaded key, fetches
// the signing public key via GetPublicKeys (rather than the fixture), and
// asserts Verify succeeds. A tampered signature must verify as false.
func TestVerifyWithKeyFromGetPublicKeys(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	if keys.Signing == "" {
		t.Fatal("expected non-empty signing public key")
	}

	data := []byte("verify me with the public key from GetPublicKeys")
	sig, err := chat.Sign(data)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("expected non-empty raw signature")
	}

	// Happy path: signature must verify against the reported signing key.
	valid, err := chat.Verify(keys.Signing, sig, data)
	if err != nil {
		t.Fatalf("Verify (valid) failed: %v", err)
	}
	if !valid {
		t.Error("expected valid signature to verify as true")
	}

	// Tampered signature: flip one byte of the raw signature, keeping the
	// same length, so verification must report false.
	tampered := append([]byte(nil), sig...)
	tampered[0] ^= 0xFF

	valid, err = chat.Verify(keys.Signing, tampered, data)
	if err != nil {
		t.Fatalf("Verify (tampered) failed: %v", err)
	}
	if valid {
		t.Error("expected tampered signature to verify as false")
	}
}

// TestDetectMimeTypeAndDimensionsJPEG covers the JPEG branch of the detectors
// (FF D8 FF magic + a minimal SOF0 header describing a 256x200 image).
func TestDetectMimeTypeAndDimensionsJPEG(t *testing.T) {
	// Minimal JPEG: SOI + SOF0 with width=256, height=200. >= 12 bytes so the
	// MIME detector (which needs >= 12 bytes) also accepts it.
	jpeg := []byte{
		0xFF, 0xD8, // SOI
		0xFF, 0xC0, // SOF0
		0x00, 0x11, // segment length
		0x08,       // precision
		0x00, 0xC8, // height = 200
		0x01, 0x00, // width = 256
		0x03, // pad to satisfy parser bounds
	}

	mime, err := DetectMimeType(jpeg)
	if err != nil {
		t.Fatalf("DetectMimeType (jpeg): %v", err)
	}
	if mime != "image/jpeg" {
		t.Fatalf("DetectMimeType: got %q want image/jpeg", mime)
	}

	dims, err := DetectImageDimensions(jpeg)
	if err != nil {
		t.Fatalf("DetectImageDimensions (jpeg): %v", err)
	}
	if dims == nil || dims.Width != 256 || dims.Height != 200 {
		t.Fatalf("DetectImageDimensions (jpeg): got %+v want 256x200", dims)
	}

	// Hex roundtrip on a distinct byte sequence (parity with util coverage).
	hexStr, err := BytesToHex([]byte{0x00, 0x7f, 0x80, 0xff})
	if err != nil {
		t.Fatalf("BytesToHex: %v", err)
	}
	if hexStr != "007f80ff" {
		t.Fatalf("BytesToHex: got %q want 007f80ff", hexStr)
	}
	back, err := HexToBytes(hexStr)
	if err != nil {
		t.Fatalf("HexToBytes: %v", err)
	}
	if !bytes.Equal(back, []byte{0x00, 0x7f, 0x80, 0xff}) {
		t.Fatalf("hex roundtrip: got %v", back)
	}
}

// TestImportKeysWithSigningKeyVersion pins the one-call import + key-version path: the
// imported keys must match the fixture and invalid key material must error.
func TestImportKeysWithSigningKeyVersion(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()

	if err := chat.ImportKeys(ImportKeysParams{Keys: []byte{0x00}, SigningKeyVersion: "1"}); err == nil {
		t.Error("expected an error for invalid key material")
	}

	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	if !chat.IsUnlocked() {
		t.Fatal("expected IsUnlocked() == true after ImportKeys")
	}
	keys, err := chat.GetPublicKeys()
	if err != nil {
		t.Fatalf("GetPublicKeys failed: %v", err)
	}
	if keys.Identity != v.IdentityPublicB64 {
		t.Error("identity key mismatch after ImportKeys")
	}
}

// TestSetIdentityResolvesEncryptDefaults drives the session-identity path:
// with SetIdentity, EncryptMessage needs no SenderID/SigningKeyVersion and
// signs with the session values; without any identity it must fail with an
// error naming the missing sender_id.
func TestSetIdentityResolvesEncryptDefaults(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}

	// No session identity and no explicit sender: the error names the field.
	_, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         "conv-1",
		Text:                   "no identity",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: "1",
	})
	if err == nil {
		t.Fatal("expected an error without a session identity")
	}
	if !strings.Contains(err.Error(), "sender_id") {
		t.Fatalf("expected the error to mention sender_id, got: %v", err)
	}

	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         "conv-1",
		Text:                   "session identity",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: "1",
	})
	if err != nil {
		t.Fatalf("EncryptMessage with session identity failed: %v", err)
	}
	if payload.SignatureInfo.PublicKeyVersion != v.EventSigningKeyVersion {
		t.Errorf("expected signature_info.public_key_version %q, got %q",
			v.EventSigningKeyVersion, payload.SignatureInfo.PublicKeyVersion)
	}
	if payload.MessageID == "" {
		t.Error("expected non-empty message_id")
	}
}

// TestGeneratedKeysSignOnlyWithTheRegisteredVersion pins that generated keys
// have no signing-key version: signing fails until SetIdentity or
// ImportKeysParams.SigningKeyVersion supplies it.
func TestGeneratedKeysSignOnlyWithTheRegisteredVersion(t *testing.T) {
	chat := New()
	defer chat.Close()

	if _, err := chat.GenerateKeypairs(); err != nil {
		t.Fatalf("GenerateKeypairs failed: %v", err)
	}
	deleteParams := MessageDeleteParams{
		SenderID:       "1234",
		ConversationID: "1234-5678",
		SequenceIDs:    []string{"seq-1"},
	}
	_, err := chat.PrepareMessageDelete(deleteParams)
	if err == nil || !strings.Contains(err.Error(), "signing_key_version") {
		t.Fatalf("expected an error naming signing_key_version, got: %v", err)
	}

	if err := chat.SetIdentity(SetIdentityParams{UserID: "1234", SigningKeyVersion: "1700000000123"}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	prepared, err := chat.PrepareMessageDelete(deleteParams)
	sig := onlyAction(t, prepared, err)
	if sig.MessageEventSignature.PublicKeyVersion != "1700000000123" {
		t.Errorf("expected public_key_version %q, got %q", "1700000000123", sig.MessageEventSignature.PublicKeyVersion)
	}

	// Restored keys carry the version passed to ImportKeys, and
	// none after a plain ImportKeys.
	keys, err := chat.ExportKeys()
	if err != nil {
		t.Fatalf("ExportKeys failed: %v", err)
	}
	restored := New()
	defer restored.Close()
	if err := restored.ImportKeys(ImportKeysParams{Keys: keys, SigningKeyVersion: "1700000000456"}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	prepared, err = restored.PrepareMessageDelete(deleteParams)
	sig = onlyAction(t, prepared, err)
	if sig.MessageEventSignature.PublicKeyVersion != "1700000000456" {
		t.Errorf("expected public_key_version %q, got %q", "1700000000456", sig.MessageEventSignature.PublicKeyVersion)
	}
	if err := restored.ImportKeys(ImportKeysParams{Keys: keys}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if _, err := restored.PrepareMessageDelete(deleteParams); err == nil {
		t.Fatal("expected an error after ImportKeys without a version")
	}
}

// TestSetCacheKeysResolvesConversationKey drives the opt-in key cache: after
// batch-decrypting the fixture key change, EncryptMessage needs no explicit
// conversation key and encrypts under the cached version; with the cache off
// the same call errors.
func TestSetCacheKeysResolvesConversationKey(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}

	// Cache off (the default): omitting the key pair is an error.
	if _, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID: v.EventConversationID,
		Text:           "no key, cache off",
	}); err == nil {
		t.Fatal("expected an error with the key cache disabled")
	}

	chat.SetCacheKeys(true)
	result, err := chat.DecryptEvents(DecryptEventsParams{
		Events: []string{v.EventKeyChangeB64}, SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected decrypt errors: %v", result.Errors)
	}

	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID: v.EventConversationID,
		Text:           "cached key",
	})
	if err != nil {
		t.Fatalf("EncryptMessage with cached key failed: %v", err)
	}
	if payload.ConversationKeyVersion != v.EventConversationKeyVersion {
		t.Errorf("expected conversation_key_version %q, got %q",
			v.EventConversationKeyVersion, payload.ConversationKeyVersion)
	}

	// A file of a message sent from the cache encrypts under the same cached key.
	photo, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID: v.EventConversationID,
		Text:           "a photo",
		Attachments:    []AttachmentDescriptor{mediaAttachment("photo")},
	})
	if err != nil {
		t.Fatalf("EncryptMessage with files and a cached key failed: %v", err)
	}
	file := []byte("photo bytes")
	encrypted, err := chat.EncryptFile(EncryptFileParams{File: file, EventB64: photo.EventB64, MediaHashKey: "photo"})
	if err != nil {
		t.Fatalf("EncryptFile with a cached key failed: %v", err)
	}
	decryptedFile, err := chat.DecryptFile(DecryptFileParams{
		Encrypted:        encrypted,
		EventB64:         photo.EventB64,
		ConversationKeys: v.conversationKeys(t),
		MediaHashKey:     "photo",
	})
	if err != nil || !bytes.Equal(decryptedFile, file) {
		t.Fatalf("DecryptFile = %q, %v; want %q", decryptedFile, err, file)
	}

	// Disabling the cache clears it; the omitted key errors again.
	chat.SetCacheKeys(false)
	if _, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID: v.EventConversationID,
		Text:           "cache cleared",
	}); err == nil {
		t.Error("expected an error after disabling the key cache")
	}
}

// TestSetSigningKeysFallback drives the stored-signing-keys path: with keys
// stored via SetSigningKeys, both decrypt paths verify the fixture message
// with nil signing keys (and, for the single-event path, a nil conversation
// key map resolved from the opt-in cache).
func TestSetSigningKeysFallback(t *testing.T) {
	v := loadVectors(t)

	chat := New() // default reject-unverified policy
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	chat.SetCacheKeys(true)
	if err := chat.SetSigningKeys(v.eventSigningKeys()); err != nil {
		t.Fatalf("SetSigningKeys failed: %v", err)
	}

	// Batch path: nil signing keys fall back to the stored set, so the
	// signed key change verifies and its key is adopted (and cached).
	result, err := chat.DecryptEvents(DecryptEventsParams{Events: []string{v.EventKeyChangeB64}})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected decrypt errors: %v", result.Errors)
	}

	// Single-event path: nil keys resolve from the session stores.
	event, err := chat.DecryptEvent(DecryptEventParams{EventB64: v.EventMessageB64})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil {
		t.Fatalf("expected a Message event, got type %q", event.Type)
	}
	if msg.Text() != v.EventMessageText || !msg.Verified {
		t.Errorf("unexpected result: text=%q verified=%v", msg.Text(), msg.Verified)
	}
}

// TestReplyPreviewValidationFixtureVectors drives the reply-preview contract
// over the committed vectors: the honestly derived reply validates as
// "Valid" and the reply carrying a forged preview text as "Invalid".
func TestReplyPreviewValidationFixtureVectors(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}

	result, err := chat.DecryptEvents(DecryptEventsParams{
		Events:      []string{v.EventKeyChangeB64, v.EventReplyValidB64, v.EventReplyForgedB64},
		SigningKeys: v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected decrypt errors: %v", result.Errors)
	}

	var replies []*Message
	for i := range result.Events {
		if msg := result.Events[i].Event.AsMessage(); msg != nil {
			replies = append(replies, msg)
		}
	}
	if len(replies) != 2 {
		t.Fatalf("expected 2 reply messages, got %d", len(replies))
	}
	// Batch results preserve input order: valid reply first, forged second.
	if replies[0].ReplyPreviewValidation != "Valid" {
		t.Errorf("expected the honest reply preview to be Valid, got %q", replies[0].ReplyPreviewValidation)
	}
	if replies[0].Text() != v.EventReplyText {
		t.Errorf("reply text mismatch:\ngot  %q\nwant %q", replies[0].Text(), v.EventReplyText)
	}
	if replies[1].ReplyPreviewValidation != "Invalid" {
		t.Errorf("expected the forged reply preview to be Invalid, got %q", replies[1].ReplyPreviewValidation)
	}
}

// TestEncryptReplyByEvent drives the preferred reply form: the raw signed
// original event is passed as ReplyToEvent and the SDK derives the preview
// from it (session identity, explicit fixture key).
func TestEncryptReplyByEvent(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}

	payload, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "replying by raw event",
		ReplyToEvent:           v.EventMessageB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptReply by event failed: %v", err)
	}
	if payload.EncodedMessageCreateEvent == "" || payload.Signature == "" || payload.MessageID == "" {
		t.Errorf("incomplete payload: %+v", payload)
	}
}

// TestEncryptReactionByTargetEvent drives the preferred reaction form: the
// raw event is passed as TargetEvent and the SDK derives the conversation id
// and target sequence id from it. Neither the reply target nor the reaction
// target may be entirely absent.
func TestEncryptReactionByTargetEvent(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}

	params := EncryptReactionParams{
		TargetEvent:            v.EventMessageB64,
		Emoji:                  "\U0001F44D",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	}
	add, err := chat.EncryptAddReaction(params)
	if err != nil {
		t.Fatalf("EncryptAddReaction by target event failed: %v", err)
	}
	if add.EncodedMessageCreateEvent == "" || add.MessageID == "" {
		t.Errorf("incomplete add payload: %+v", add)
	}
	// The reaction names its target by the target event's sequence id.
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         add.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent of the reaction failed: %v", err)
	}
	reaction := event.AsMessage()
	if reaction == nil || reaction.Content.ReactionContent == nil ||
		reaction.Content.ReactionContent.TargetMessageSequenceID != "1" {
		t.Fatalf("unexpected reaction: %+v", reaction)
	}
	// The same params value serves the matching remove.
	if _, err := chat.EncryptRemoveReaction(params); err != nil {
		t.Fatalf("EncryptRemoveReaction by target event failed: %v", err)
	}

	// No target at all is an error naming the missing field.
	params.TargetEvent = ""
	if _, err := chat.EncryptAddReaction(params); err == nil {
		t.Error("expected an error without a reaction target")
	}
}

func strPtr(s string) *string { return &s }

func quickReplyRequest() *QuickReply {
	return &QuickReply{Request: &QuickReplyRequest{Options: QuickReplyOptionsRequest{
		ID: strPtr("qr-1"),
		Options: []QuickReplyOption{
			{ID: strPtr("yes"), Label: strPtr("Yes"), Metadata: strPtr("m-yes"), Description: strPtr("Confirm")},
			{ID: strPtr("no"), Label: strPtr("No")},
		},
	}}}
}

func quickReplyResponse() *QuickReply {
	return &QuickReply{Response: &QuickReplyResponse{Options: QuickReplyOptionsResponse{
		RequestID:        strPtr("qr-1"),
		Metadata:         strPtr("m-yes"),
		SelectedOptionID: strPtr("yes"),
	}}}
}

func quickReplyJSON(t *testing.T, qr *QuickReply) string {
	t.Helper()
	out, err := json.Marshal(qr)
	if err != nil {
		t.Fatalf("marshal quick reply: %v", err)
	}
	return string(out)
}

func decryptOwnText(t *testing.T, chat *Chat, v sdkVectors, p *SendPayload) *TextContent {
	t.Helper()
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         p.EventB64,
		ConversationKeys: map[string][]byte{v.EventConversationKeyVersion: v.conversationKey(t)},
		SigningKeys:      v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil || !msg.Verified || msg.Content.TextContent == nil {
		t.Fatalf("expected a verified text message, got %+v", event)
	}
	return msg.Content.TextContent
}

func quickReplyChat(t *testing.T, v sdkVectors) *Chat {
	t.Helper()
	chat := New()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	return chat
}

// TestAttachmentTargetsReachTheCore checks TargetAttachmentID and
// ReplyToAttachmentID reach the core: each needs the raw event, which the
// SDK decrypts to find the attachment, so an id the event does not carry is
// rejected.
func TestAttachmentTargetsReachTheCore(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	wantInvalid := func(what string, err error, want string) {
		t.Helper()
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput ||
			!strings.Contains(chatErr.Message, want) {
			t.Errorf("%s: want an invalid-input error containing %q, got %v", what, want, err)
		}
	}

	reaction := EncryptReactionParams{
		TargetEvent:            v.EventMessageB64,
		Emoji:                  "\U0001F44D",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		TargetAttachmentID:     "att-1",
	}
	_, err := chat.EncryptAddReaction(reaction)
	wantInvalid("reaction to an unknown attachment", err, "target_attachment_id 'att-1' not found")
	reaction.TargetEvent = ""
	reaction.ConversationID = v.EventConversationID
	reaction.TargetMessageSequenceID = "1"
	_, err = chat.EncryptRemoveReaction(reaction)
	wantInvalid("reaction without the event", err, "target_attachment_id needs target_event")

	_, err = chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "replying to one attachment",
		ReplyToEvent:           v.EventMessageB64,
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		ReplyToAttachmentID:    "att-1",
	})
	wantInvalid("reply to an unknown attachment", err, "reply_to_attachment_id 'att-1' not found")
}

func TestMessageContentReactionToOneAttachment(t *testing.T) {
	var event Event
	err := json.Unmarshal([]byte(`{
		"type": "Message",
		"content": {
			"content_type": "Reaction",
			"emoji": "x",
			"target_message_sequence_id": "seq-42",
			"target_attachment_id": "att-1"
		},
		"verified": true
	}`), &event)
	if err != nil {
		t.Fatalf("Event.UnmarshalJSON failed: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil || msg.Content.ReactionContent == nil ||
		msg.Content.ReactionContent.TargetAttachmentID != "att-1" {
		t.Fatalf("unexpected reaction: %+v", msg)
	}
}

func TestEncryptMessageQuickReplyRoundTrip(t *testing.T) {
	v := loadVectors(t)
	chat := quickReplyChat(t, v)
	defer chat.Close()

	for _, qr := range []*QuickReply{quickReplyRequest(), quickReplyResponse()} {
		payload, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         v.EventConversationID,
			Text:                   "Continue?",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: v.EventConversationKeyVersion,
			QuickReply:             qr,
		})
		if err != nil {
			t.Fatalf("EncryptMessage failed: %v", err)
		}
		text := decryptOwnText(t, chat, v, payload)
		if !reflect.DeepEqual(text.QuickReply, qr) {
			t.Errorf("quick reply mismatch:\n got  %s\n want %s", quickReplyJSON(t, text.QuickReply), quickReplyJSON(t, qr))
		}
		// A received quick reply can be sent back unchanged.
		resent, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         v.EventConversationID,
			Text:                   "again",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: v.EventConversationKeyVersion,
			QuickReply:             text.QuickReply,
		})
		if err != nil {
			t.Fatalf("EncryptMessage (resend) failed: %v", err)
		}
		again := decryptOwnText(t, chat, v, resent)
		if !reflect.DeepEqual(again.QuickReply, qr) {
			t.Errorf("resent quick reply mismatch:\n got  %s\n want %s", quickReplyJSON(t, again.QuickReply), quickReplyJSON(t, qr))
		}
	}

	plain, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "no quick reply",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if qr := decryptOwnText(t, chat, v, plain).QuickReply; qr != nil {
		t.Errorf("expected no quick reply, got %s", quickReplyJSON(t, qr))
	}
}

func TestEncryptReplyQuickReplyRoundTrip(t *testing.T) {
	v := loadVectors(t)
	chat := quickReplyChat(t, v)
	defer chat.Close()

	originalText := "Continue?"
	payload, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "Yes",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		ReplyToSequenceID:      "seq-orig",
		ReplyToSenderID:        "1111",
		ReplyToText:            &originalText,
		QuickReply:             quickReplyResponse(),
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	text := decryptOwnText(t, chat, v, payload)
	if want := quickReplyResponse(); !reflect.DeepEqual(text.QuickReply, want) {
		t.Errorf("quick reply mismatch:\n got  %s\n want %s", quickReplyJSON(t, text.QuickReply), quickReplyJSON(t, want))
	}
}

func TestEncryptMessageRejectsInvalidQuickReply(t *testing.T) {
	v := loadVectors(t)
	chat := quickReplyChat(t, v)
	defer chat.Close()

	both := quickReplyRequest()
	both.Response = quickReplyResponse().Response
	for name, qr := range map[string]*QuickReply{"neither": {}, "both": both} {
		_, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         v.EventConversationID,
			Text:                   "bad",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: v.EventConversationKeyVersion,
			QuickReply:             qr,
		})
		if err == nil || !strings.Contains(err.Error(), "Invalid quick reply") {
			t.Errorf("%s: expected an invalid quick reply error, got %v", name, err)
		}
	}
}

func TestEncryptMessageAndReplyCTAsRoundTrip(t *testing.T) {
	v := loadVectors(t)
	chat := quickReplyChat(t, v)
	defer chat.Close()

	ctas := []CallToAction{
		{Label: "Visit us", URL: "https://example.com/"},
		{Label: "Help", URL: "https://example.com/help"},
	}

	payload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "Check these links",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		CTAs:                   ctas,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	text := decryptOwnText(t, chat, v, payload)
	if !reflect.DeepEqual(text.CTAs, ctas) {
		t.Fatalf("CTAs mismatch: got %+v, want %+v", text.CTAs, ctas)
	}

	// Received CTAs can be sent back unchanged.
	resent, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "again",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		CTAs:                   text.CTAs,
	})
	if err != nil {
		t.Fatalf("EncryptMessage (resend) failed: %v", err)
	}
	if again := decryptOwnText(t, chat, v, resent); !reflect.DeepEqual(again.CTAs, ctas) {
		t.Fatalf("resent CTAs mismatch: got %+v, want %+v", again.CTAs, ctas)
	}

	originalText := "Continue?"
	replyPayload, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "Reply with CTA",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
		ReplyToSequenceID:      "seq-orig",
		ReplyToSenderID:        "1111",
		ReplyToText:            &originalText,
		CTAs:                   ctas,
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	if replyText := decryptOwnText(t, chat, v, replyPayload); !reflect.DeepEqual(replyText.CTAs, ctas) {
		t.Fatalf("reply CTAs mismatch: got %+v, want %+v", replyText.CTAs, ctas)
	}

	for name, bad := range map[string][]CallToAction{
		"empty-label": {{Label: "", URL: "https://example.com/"}},
		"empty-url":   {{Label: "Visit us", URL: ""}},
	} {
		_, err := chat.EncryptMessage(EncryptMessageParams{
			ConversationID:         v.EventConversationID,
			Text:                   "bad",
			ConversationKey:        v.conversationKey(t),
			ConversationKeyVersion: v.EventConversationKeyVersion,
			CTAs:                   bad,
		})
		if err == nil || !strings.Contains(err.Error(), "Invalid CTA") {
			t.Errorf("%s: expected invalid CTA error, got %v", name, err)
		}
	}
}

// The message-key vectors' contents and media are encrypted directly under the
// known message and attachment keys, so they open only if the SDK derives the
// same keys from the conversation key.
func TestMessageKeyEventDecryptsWithTheConversationKey(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventMessageKeyB64,
		ConversationKeys: v.messageKeyConversationKeys(t),
		SigningKeys:      v.signingKeysFor(v.MessageKeySenderID),
	})
	msg := mustMessage(t, event, err)
	if !msg.Verified || msg.Text() != v.EventMessageKeyText {
		t.Fatalf("unexpected message: verified=%v text=%q", msg.Verified, msg.Text())
	}
	var hashes []string
	for _, h := range msg.MediaHashes {
		hashes = append(hashes, h.MediaHashKey)
	}
	if len(hashes) != 2 || hashes[0] != v.MediaFirstHashKey || hashes[1] != v.MediaSecondHashKey {
		t.Fatalf("unexpected media hash keys: %q", hashes)
	}
}

func TestSeveralMediaFilesOpenFromTheirMessage(t *testing.T) {
	v := loadVectors(t)
	keys := v.messageKeyConversationKeys(t)
	for _, media := range []struct{ hash, encrypted, plaintext string }{
		{v.MediaFirstHashKey, v.MediaFirstEncryptedB64, v.MediaFirstPlaintextB64},
		{v.MediaSecondHashKey, v.MediaSecondEncryptedB64, v.MediaSecondPlaintextB64},
	} {
		if got := openMedia(t, v.EventMessageKeyB64, keys, media.hash, media.encrypted); !bytes.Equal(got, mustDecodeB64(t, media.plaintext)) {
			t.Errorf("%s decrypted to the wrong bytes", media.hash)
		}
	}
}

func TestOneMediaFileOpensFromItsMessage(t *testing.T) {
	v := loadVectors(t)
	keys := map[string][]byte{v.MessageKeyShortConversationKeyVersion: mustDecodeHex(t, v.MessageKeyShortConversationKeyHex)}
	got := openMedia(t, v.EventMessageKeyShortB64, keys, v.MediaShortHashKey, v.MediaShortEncryptedB64)
	if !bytes.Equal(got, mustDecodeB64(t, v.MediaShortPlaintextB64)) {
		t.Error("the file decrypted to the wrong bytes")
	}
}

func TestLinkCardImagesOpenFromTheirMessage(t *testing.T) {
	v := loadVectors(t)
	keys := v.messageKeyConversationKeys(t)
	for _, image := range []struct{ hash, encrypted, plaintext string }{
		{v.MediaBannerHashKey, v.MediaBannerEncryptedB64, v.MediaBannerPlaintextB64},
		{v.MediaFaviconHashKey, v.MediaFaviconEncryptedB64, v.MediaFaviconPlaintextB64},
	} {
		if got := openMedia(t, v.EventLinkCardB64, keys, image.hash, image.encrypted); !bytes.Equal(got, mustDecodeB64(t, image.plaintext)) {
			t.Errorf("%s decrypted to the wrong bytes", image.hash)
		}
	}
}

func TestConversationKeyMediaOpensFromItsMessage(t *testing.T) {
	v := loadVectors(t)
	got := openMedia(t, v.EventConversationKeyMediaB64, v.conversationKeys(t), v.MediaConversationKeyHashKey, v.MediaConversationKeyEncryptedB64)
	if !bytes.Equal(got, mustDecodeB64(t, v.MediaConversationKeyPlaintextB64)) {
		t.Error("the file decrypted to the wrong bytes")
	}
}

func TestMediaErrorsSayWhatToPass(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	mkKeys := v.messageKeyConversationKeys(t)
	first := mustDecodeB64(t, v.MediaFirstEncryptedB64)
	second := mustDecodeB64(t, v.MediaSecondEncryptedB64)
	cases := []struct {
		encrypted    []byte
		event        string
		keys         map[string][]byte
		mediaHashKey string
		want         string
	}{
		{first, v.EventMessageKeyB64, v.conversationKeys(t), v.MediaFirstHashKey, "no key for version '" + v.MessageKeyConversationKeyVersion + "'"},
		{first, v.EventMessageKeyB64, mkKeys, "not-a-hash-key", "is not in the message"},
		{first, v.EventKeyChangeB64, mkKeys, v.MediaFirstHashKey, "the event is not a message"},
		{first, v.EventMessageB64, v.conversationKeys(t), v.MediaFirstHashKey, "the message has no media"},
		{second, v.EventMessageKeyB64, mkKeys, v.MediaFirstHashKey, "encrypted file of media_hash_key '" + v.MediaFirstHashKey + "'"},
		{first[:len(first)/2], v.EventMessageKeyB64, mkKeys, v.MediaFirstHashKey, "truncated"},
		{first, v.EventUnencryptedB64, mkKeys, v.MediaUnencryptedHashKey, "the message is not encrypted"},
		{first, v.EventMessageKeyB64, map[string][]byte{v.MessageKeyConversationKeyVersion: {1, 2, 3}}, v.MediaFirstHashKey, "is not 32 bytes"},
		{first, v.EventReplyNamedB64, v.conversationKeys(t), v.MediaFirstHashKey, "under any key the reply gives for it"},
	}
	for _, c := range cases {
		_, err := chat.DecryptFile(DecryptFileParams{
			Encrypted: c.encrypted, EventB64: c.event, ConversationKeys: c.keys, MediaHashKey: c.mediaHashKey,
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want an error containing %q, got %v", c.want, err)
		}
	}
	if _, err := chat.FileDecryptor(FileDecryptorParams{
		EventB64: v.EventMessageKeyB64, ConversationKeys: v.conversationKeys(t), MediaHashKey: v.MediaFirstHashKey,
	}); err == nil || !strings.Contains(err.Error(), "no key for version") {
		t.Errorf("want FileDecryptor to name the missing key version, got %v", err)
	}
}

func TestMessageKeyEventDecryptsInABatchWithItsKeyChange(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventRecipientKeyVersion}); err != nil {
		t.Fatalf("ImportKeys with a signing-key version: %v", err)
	}
	result, err := chat.DecryptEvents(DecryptEventsParams{
		Events:      []string{v.EventKeyChangeMessageKeyB64, v.EventMessageKeyB64},
		SigningKeys: v.signingKeysFor(v.EventSenderID, v.MessageKeySenderID),
	})
	if err != nil {
		t.Fatalf("DecryptEvents: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	key := result.ConversationKeys.Keys[v.MessageKeyConversationKeyVersion]
	if !bytes.Equal(key, mustDecodeHex(t, v.MessageKeyConversationKeyHex)) {
		t.Fatal("conversation key not adopted from the key change")
	}
	var texts []string
	for _, m := range result.Events {
		if msg := m.Event.AsMessage(); msg != nil {
			texts = append(texts, msg.Text())
		}
	}
	if len(texts) != 1 || texts[0] != v.EventMessageKeyText {
		t.Fatalf("unexpected messages: %q", texts)
	}
	got := openMedia(t, v.EventMessageKeyB64, result.ConversationKeys.Keys, v.MediaSecondHashKey, v.MediaSecondEncryptedB64)
	if !bytes.Equal(got, mustDecodeB64(t, v.MediaSecondPlaintextB64)) {
		t.Fatal("second media decrypted to the wrong bytes")
	}
}

func TestShortSenderMessageKeyEventVerifiesAtV11(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64: v.EventMessageKeyShortB64,
		ConversationKeys: map[string][]byte{
			v.MessageKeyShortConversationKeyVersion: mustDecodeHex(t, v.MessageKeyShortConversationKeyHex),
		},
		SigningKeys: v.signingKeysFor(v.MessageKeyShortSenderID),
	})
	msg := mustMessage(t, event, err)
	if !msg.Verified || msg.Text() != v.EventMessageKeyShortText {
		t.Fatalf("unexpected message: verified=%v text=%q", msg.Verified, msg.Text())
	}
}

func TestReplyCarryingAMessageKeyValidatesAndOpensTheQuotedMedia(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	key := v.conversationKey(t)
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventReplyMessageKeyB64,
		ConversationKeys: map[string][]byte{v.EventConversationKeyVersion: key},
		SigningKeys:      v.signingKeysFor(v.EventSenderID, v.MessageKeySenderID),
	})
	msg := mustMessage(t, event, err)
	if msg.Text() != v.EventReplyMessageKeyText || msg.ReplyPreviewValidation != "Valid" {
		t.Fatalf("unexpected reply: text=%q validation=%q", msg.Text(), msg.ReplyPreviewValidation)
	}
	got := openMedia(t, v.EventReplyMessageKeyB64, v.conversationKeys(t), v.MediaFirstHashKey, v.MediaFirstEncryptedB64)
	if !bytes.Equal(got, mustDecodeB64(t, v.MediaFirstPlaintextB64)) {
		t.Fatal("quoted media decrypted to the wrong bytes")
	}
}

func TestReplyNamingAMessageOpensTheQuotedMediaAndStaysUnvalidated(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	keys := v.conversationKeys(t)
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         v.EventReplyNamedB64,
		ConversationKeys: keys,
		SigningKeys:      v.signingKeysFor(v.EventSenderID),
	})
	msg := mustMessage(t, event, err)
	if !msg.Verified || msg.Text() != v.EventReplyNamedText || msg.ReplyPreviewValidation != "" {
		t.Fatalf("unexpected reply: verified=%v text=%q validation=%q", msg.Verified, msg.Text(), msg.ReplyPreviewValidation)
	}
	// The quoted message is under another key version than the reply's.
	for version, key := range v.messageKeyConversationKeys(t) {
		keys[version] = key
	}
	media := []struct{ hashKey, encryptedB64, plaintextB64 string }{
		{v.MediaFirstHashKey, v.MediaFirstEncryptedB64, v.MediaFirstPlaintextB64},
		{v.MediaSecondHashKey, v.MediaSecondEncryptedB64, v.MediaSecondPlaintextB64},
	}
	for _, m := range media {
		got := openMedia(t, v.EventReplyNamedB64, keys, m.hashKey, m.encryptedB64)
		if !bytes.Equal(got, mustDecodeB64(t, m.plaintextB64)) {
			t.Fatalf("quoted media %s decrypted to the wrong bytes", m.hashKey)
		}
	}
}

func TestKnownSignatureCoversTheContentsEncryptionVersion(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	signature := mustDecodeB64(t, v.SignatureV10Cev1B64)
	signed, err := chat.Verify(v.SignatureV10Cev1PublicKeyB64, signature, []byte(v.PayloadMessageV10Cev1))
	if err != nil || !signed {
		t.Fatalf("known signature did not verify: err=%v", err)
	}
	stripped, err := chat.Verify(v.SignatureV10Cev1PublicKeyB64, signature, []byte(v.PayloadMessageV10))
	if err != nil || stripped {
		t.Fatalf("known signature verified without its contents encryption version: err=%v", err)
	}
}

func TestUserIDsAreDigitStrings(t *testing.T) {
	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	err := chat.SetIdentity(SetIdentityParams{UserID: "user-1", SigningKeyVersion: "1"})
	if err == nil || !strings.Contains(err.Error(), "Invalid user_id 'user-1'") {
		t.Fatalf("SetIdentity with a non-numeric id: got %v", err)
	}
	err = chat.SetIdentity(SetIdentityParams{UserID: "1001", SigningKeyVersion: "v1"})
	if err == nil || !strings.Contains(err.Error(), "Invalid signing_key_version 'v1'") {
		t.Fatalf("SetIdentity with a non-integer key version: got %v", err)
	}
	_, err = chat.EncryptReply(EncryptReplyParams{
		ConversationID:         "conv-1",
		Text:                   "reply",
		SenderID:               "1001",
		SigningKeyVersion:      "1",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: "1",
		ReplyToSequenceID:      "seq-42",
		ReplyToSenderID:        "12x",
	})
	if err == nil || !strings.Contains(err.Error(), "Invalid reply_to_sender_id '12x'") {
		t.Fatalf("EncryptReply with a non-numeric reply sender: got %v", err)
	}
}

// TestEncryptForwardCarriesTheOriginalAndTheComment sends a forward and
// decrypts it: the original's text and entities travel as the forwarded
// message, the comment as the message text, sent from the forward sheet.
func TestEncryptForwardCarriesTheOriginalAndTheComment(t *testing.T) {
	v := loadVectors(t)

	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	params := EncryptForwardParams{
		ConversationID:         "conv-1",
		ForwardedText:          "see https://x.com",
		ForwardedEntities:      []EntityTuple{NewEntity(4, 17, "url")},
		Text:                   "look",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	}
	payload, err := chat.EncryptForward(params)
	if err != nil {
		t.Fatalf("EncryptForward: %v", err)
	}
	event, err := chat.DecryptEvent(DecryptEventParams{
		EventB64:         payload.EventB64,
		ConversationKeys: v.conversationKeys(t),
		SigningKeys:      v.eventSigningKeys(),
	})
	if err != nil {
		t.Fatalf("DecryptEvent: %v", err)
	}
	msg := event.AsMessage()
	if msg == nil || !msg.Verified {
		t.Fatalf("expected a verified message, got %s", event.Raw())
	}
	text := msg.Content.TextContent
	if text == nil || text.Text != "look" {
		t.Fatalf("expected the comment as the text, got %s", event.Raw())
	}
	var forwarded struct {
		MessageText string            `json:"message_text"`
		Entities    []json.RawMessage `json:"entities"`
	}
	if err := json.Unmarshal(text.ForwardedMessage, &forwarded); err != nil {
		t.Fatalf("forwarded_message: %v", err)
	}
	if forwarded.MessageText != "see https://x.com" || len(forwarded.Entities) != 1 {
		t.Fatalf("unexpected forwarded_message %s", text.ForwardedMessage)
	}
	if string(text.SentFrom) != `"MESSAGE_FORWARD_SHEET"` {
		t.Fatalf("expected sent_from MESSAGE_FORWARD_SHEET, got %s", text.SentFrom)
	}

	params.ForwardedText = ""
	params.ForwardedEntities = nil
	_, err = chat.EncryptForward(params)
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput ||
		!strings.Contains(chatErr.Message, "nothing to forward") {
		t.Fatalf("expected an invalid-input error for an empty forward, got %v", err)
	}
}

func TestExtractEntitiesAutoEntitiesReplyToEventsAndEditContent(t *testing.T) {
	entities, err := ExtractEntities("😂 @alice see https://x.com #news $AAPL bob@x.com")
	if err != nil {
		t.Fatalf("ExtractEntities: %v", err)
	}
	want := []EntityTuple{
		NewEntity(3, 9, "mention"),
		NewEntity(14, 27, "url"),
		NewEntity(28, 33, "hashtag"),
		NewEntity(34, 39, "cashtag"),
		NewEntity(40, 49, "email"),
	}
	if len(entities) != len(want) {
		t.Fatalf("ExtractEntities len=%d want=%d: %#v", len(entities), len(want), entities)
	}
	for i := range want {
		if entities[i] != want[i] {
			t.Fatalf("ExtractEntities[%d]=%#v want=%#v", i, entities[i], want[i])
		}
	}

	v := loadVectors(t)
	chat := New()
	defer chat.Close()
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t), SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("ImportKeys: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity: %v", err)
	}
	ckey := v.conversationKey(t)

	decEvent := func(eventB64 string) *Message {
		t.Helper()
		ev, err := chat.DecryptEvent(DecryptEventParams{
			EventB64:         eventB64,
			ConversationKeys: v.conversationKeys(t),
			SigningKeys:      v.eventSigningKeys(),
		})
		if err != nil {
			t.Fatalf("DecryptEvent: %v", err)
		}
		m := ev.AsMessage()
		if m == nil || !m.Verified {
			t.Fatalf("expected verified message, got %s", ev.Raw())
		}
		return m
	}

	// 1. Auto-entities on EncryptMessage when Entities is nil; none when Entities is []EntityTuple{}.
	autoPayload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "hi @bob visit https://x.com",
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage (auto): %v", err)
	}
	autoMsg := decEvent(autoPayload.EventB64)
	var ents []json.RawMessage
	if err := json.Unmarshal(autoMsg.Content.TextContent.Entities, &ents); err != nil || len(ents) != 2 {
		t.Fatalf("expected 2 auto entities, got %s (err=%v)", autoMsg.Content.TextContent.Entities, err)
	}

	emptyPayload, err := chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         v.EventConversationID,
		Text:                   "hi @bob visit https://x.com",
		Entities:               []EntityTuple{},
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage (empty): %v", err)
	}
	emptyMsg := decEvent(emptyPayload.EventB64)
	if len(emptyMsg.Content.TextContent.Entities) != 0 {
		t.Fatalf("expected no entities for explicit empty slice, got %s", emptyMsg.Content.TextContent.Entities)
	}

	// 2. Auto-entities and explicit empty on EncryptEdit + typed EditContent decode.
	prependSeq := func(eventB64, seq string) string {
		raw, err := base64.StdEncoding.DecodeString(eventB64)
		if err != nil {
			t.Fatalf("base64 decode: %v", err)
		}
		out := []byte{11, 0, 1, byte(len(seq) >> 24), byte(len(seq) >> 16), byte(len(seq) >> 8), byte(len(seq))}
		out = append(out, []byte(seq)...)
		out = append(out, raw...)
		return base64.StdEncoding.EncodeToString(out)
	}
	origWithSeq := prependSeq(autoPayload.EventB64, "100")

	edit1Payload, err := chat.EncryptEdit(EncryptEditParams{
		TargetEvent:            origWithSeq,
		UpdatedText:            "first edit",
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptEdit 1: %v", err)
	}
	edit2Payload, err := chat.EncryptEdit(EncryptEditParams{
		TargetEvent:            origWithSeq,
		UpdatedText:            "final @alice https://x.com",
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptEdit 2: %v", err)
	}
	editMsg := decEvent(edit2Payload.EventB64)
	if editMsg.Content.ContentType != "Edit" || editMsg.Content.EditContent == nil {
		t.Fatalf("expected typed EditContent, got %#v", editMsg.Content)
	}
	if editMsg.Content.EditContent.UpdatedText != "final @alice https://x.com" ||
		editMsg.Content.EditContent.TargetMessageSequenceID != "100" {
		t.Fatalf("unexpected EditContent: %#v", editMsg.Content.EditContent)
	}
	var editEnts []json.RawMessage
	if err := json.Unmarshal(editMsg.Content.EditContent.Entities, &editEnts); err != nil || len(editEnts) != 2 {
		t.Fatalf("expected 2 auto entities on edit, got %s", editMsg.Content.EditContent.Entities)
	}

	clearEditPayload, err := chat.EncryptEdit(EncryptEditParams{
		TargetEvent:            origWithSeq,
		UpdatedText:            "cleared @alice",
		Entities:               []EntityTuple{},
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptEdit (clear): %v", err)
	}
	clearEditMsg := decEvent(clearEditPayload.EventB64)
	if clearEditMsg.Content.EditContent == nil || len(clearEditMsg.Content.EditContent.Entities) != 0 {
		t.Fatalf("expected cleared entities on edit, got %#v", clearEditMsg.Content.EditContent)
	}

	// 3. ReplyToEvents picks original + latest edit (numeric seq "102" > "101") in any order.
	edit1WithSeq := prependSeq(edit1Payload.EventB64, "101")
	edit2WithSeq := prependSeq(edit2Payload.EventB64, "102")
	replyPayload, err := chat.EncryptReply(EncryptReplyParams{
		ConversationID:         v.EventConversationID,
		Text:                   "replying to @alice",
		ReplyToEvents:          []string{edit2WithSeq, origWithSeq, edit1WithSeq},
		ConversationKey:        ckey,
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptReply (ReplyToEvents): %v", err)
	}
	replyMsg := decEvent(replyPayload.EventB64)
	if replyMsg.ReplyPreviewValidation != "Valid" {
		t.Fatalf("expected valid reply preview, got %q", replyMsg.ReplyPreviewValidation)
	}
	var preview struct {
		MessageText string            `json:"message_text"`
		Entities    []json.RawMessage `json:"entities"`
	}
	if err := json.Unmarshal(replyMsg.Content.TextContent.ReplyingToPreview, &preview); err != nil {
		t.Fatalf("unmarshal preview: %v", err)
	}
	if preview.MessageText != "final @alice https://x.com" || len(preview.Entities) != 2 {
		t.Fatalf("unexpected reply preview: %+v", preview)
	}
}
