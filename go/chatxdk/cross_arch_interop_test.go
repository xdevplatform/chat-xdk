package chatxdk

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	envInteropWrite    = "CHAT_XDK_INTEROP_WRITE"
	envInteropRead     = "CHAT_XDK_INTEROP_READ"
	envInteropProducer = "CHAT_XDK_INTEROP_PRODUCER"
)

type crossInteropBundle struct {
	Producer                    string          `json:"producer"`
	AliceUserID                 string          `json:"alice_user_id"`
	BobUserID                   string          `json:"bob_user_id"`
	KeyVersion                  string          `json:"key_version"`
	ConversationID              string          `json:"conversation_id"`
	BobPrivateKeysB64           string          `json:"bob_private_keys_b64"`
	AlicePublicKeyRecord        PublicKeyRecord `json:"alice_public_key_record"`
	KeyChangeEventB64           string          `json:"key_change_event_b64"`
	EncryptedConversationKeyBob string          `json:"encrypted_conversation_key_for_bob"`
	ConversationKeyVersion      string          `json:"conversation_key_version"`
	MessageEventB64             string          `json:"message_event_b64"`
	MessageText                 string          `json:"message_text"`
	ReplyEventB64               string          `json:"reply_event_b64"`
	ReplyText                   string          `json:"reply_text"`
	MediaHashKey                string          `json:"media_hash_key"`
	MediaPlaintextB64           string          `json:"media_plaintext_b64"`
	MediaEncryptedWholeB64      string          `json:"media_encrypted_whole_b64"`
	MediaEncryptedChunkedB64    string          `json:"media_encrypted_chunked_b64"`
	StandaloneFileKeyB64        string          `json:"standalone_file_key_b64"`
	StandaloneFileEncryptedB64  string          `json:"standalone_file_encrypted_b64"`
	SignedDataB64               string          `json:"signed_data_b64"`
	SignatureB64                string          `json:"signature_b64"`
}

func currentInteropProducer() string {
	if v := strings.TrimSpace(os.Getenv(envInteropProducer)); v != "" {
		return v
	}
	return fmt.Sprintf("go-%s-%s", runtime.GOOS, runtime.GOARCH)
}

func deliverMessageEvent(t *testing.T, eventB64, sequenceID string) string {
	t.Helper()
	raw := mustDecodeB64(t, eventB64)
	delivered := append(thriftStringField(1, sequenceID), raw...)
	return base64.StdEncoding.EncodeToString(delivered)
}

func produceInteropBundle(t *testing.T) crossInteropBundle {
	t.Helper()

	const (
		aliceID      = "7101"
		bobID        = "7102"
		keyVersion   = "1"
		mediaHashKey = "cross-arch-media-1"
		messageText  = "Hello across architectures — café 🔐"
		replyText    = "Threaded reply across architectures"
	)

	alice := New()
	defer alice.Close()
	alicePayload, err := alice.GenerateKeypairs()
	if err != nil {
		t.Fatalf("alice GenerateKeypairs: %v", err)
	}
	aliceReg := alicePayload.PublicKey
	if err := alice.SetIdentity(SetIdentityParams{UserID: aliceID, SigningKeyVersion: keyVersion}); err != nil {
		t.Fatalf("alice SetIdentity: %v", err)
	}
	alice.SetCacheKeys(true)

	bob := New()
	defer bob.Close()
	bobPayload, err := bob.GenerateKeypairs()
	if err != nil {
		t.Fatalf("bob GenerateKeypairs: %v", err)
	}
	bobReg := bobPayload.PublicKey
	bobExported, err := bob.ExportKeys()
	if err != nil {
		t.Fatalf("bob ExportKeys: %v", err)
	}
	if len(bobExported) != 64 {
		t.Fatalf("expected 64-byte exported key blob, got %d", len(bobExported))
	}

	prepared, err := alice.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{
			{UserID: aliceID, IdentityPublicKey: aliceReg.PublicKey, PublicKeyVersion: keyVersion},
			{UserID: bobID, IdentityPublicKey: bobReg.PublicKey, PublicKeyVersion: keyVersion},
		},
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange: %v", err)
	}
	var bobEncKey string
	for _, entry := range prepared.ConversationParticipantKeys {
		if entry.UserID == bobID {
			bobEncKey = entry.EncryptedConversationKey
			break
		}
	}
	if bobEncKey == "" {
		t.Fatal("missing encrypted conversation key for bob")
	}
	keyChangeEvent := deliveredAction(t, prepared.ActionSignatures[0], aliceID, prepared.ConversationID, signerEnforcedSequence)

	mediaPlaintext := make([]byte, 4096)
	for i := range mediaPlaintext {
		mediaPlaintext[i] = byte((i*37 + 13) & 0xff)
	}
	encSize, err := EncryptedFileSize(uint64(len(mediaPlaintext)))
	if err != nil {
		t.Fatalf("EncryptedFileSize: %v", err)
	}
	mediaSum := sha256.Sum256(mediaPlaintext)
	mediaShaB64 := base64.StdEncoding.EncodeToString(mediaSum[:])
	mediaType := int32(5)

	msgPayload, err := alice.EncryptMessage(EncryptMessageParams{
		ConversationID: prepared.ConversationID,
		Text:           messageText,
		Attachments: []AttachmentDescriptor{{
			AttachmentType:  "media",
			MediaHashKey:    mediaHashKey,
			Width:           640,
			Height:          480,
			FilesizeBytes:   int64(encSize),
			Filename:        "sample.bin",
			MediaType:       &mediaType,
			PlaintextSHA256: &mediaShaB64,
		}},
	})
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	msgEvent := deliverMessageEvent(t, msgPayload.EventB64, "2100000000000000002")

	mediaEncryptedWhole, err := alice.EncryptFile(EncryptFileParams{
		File:         mediaPlaintext,
		EventB64:     msgPayload.EventB64,
		MediaHashKey: mediaHashKey,
	})
	if err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}

	enc, err := alice.FileEncryptor(FileEncryptorParams{
		EventB64:     msgPayload.EventB64,
		MediaHashKey: mediaHashKey,
	})
	if err != nil {
		t.Fatalf("FileEncryptor: %v", err)
	}
	var mediaEncryptedChunked []byte
	for i := 0; i < len(mediaPlaintext); i += 777 {
		end := i + 777
		if end > len(mediaPlaintext) {
			end = len(mediaPlaintext)
		}
		chunk, err := enc.Push(mediaPlaintext[i:end])
		if err != nil {
			enc.Close()
			t.Fatalf("FileEncryptor.Push: %v", err)
		}
		mediaEncryptedChunked = append(mediaEncryptedChunked, chunk...)
	}
	finalChunk, err := enc.Finish()
	enc.Close()
	if err != nil {
		t.Fatalf("FileEncryptor.Finish: %v", err)
	}
	mediaEncryptedChunked = append(mediaEncryptedChunked, finalChunk...)

	standaloneKey := make([]byte, 32)
	for i := range standaloneKey {
		standaloneKey[i] = byte(0xa0 + i)
	}
	standaloneEncrypted, err := alice.EncryptFileWithKey(EncryptFileWithKeyParams{
		File: mediaPlaintext,
		Key:  standaloneKey,
	})
	if err != nil {
		t.Fatalf("EncryptFileWithKey: %v", err)
	}

	replyPayload, err := alice.EncryptReply(EncryptReplyParams{
		ConversationID: prepared.ConversationID,
		Text:           replyText,
		ReplyToEvent:   msgEvent,
	})
	if err != nil {
		t.Fatalf("EncryptReply: %v", err)
	}
	replyEvent := deliverMessageEvent(t, replyPayload.EventB64, "2100000000000000003")

	signedData := []byte("cross-arch-signature-payload-v1")
	signature, err := alice.Sign(signedData)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	return crossInteropBundle{
		Producer:          currentInteropProducer(),
		AliceUserID:       aliceID,
		BobUserID:         bobID,
		KeyVersion:        keyVersion,
		ConversationID:    prepared.ConversationID,
		BobPrivateKeysB64: base64.StdEncoding.EncodeToString(bobExported),
		AlicePublicKeyRecord: PublicKeyRecord{
			PublicKeyVersion:           keyVersion,
			PublicKey:                  aliceReg.PublicKey,
			SigningPublicKey:           aliceReg.SigningPublicKey,
			IdentityPublicKeySignature: aliceReg.IdentityPublicKeySignature,
		},
		KeyChangeEventB64:           keyChangeEvent,
		EncryptedConversationKeyBob: bobEncKey,
		ConversationKeyVersion:      prepared.ConversationKeyVersion,
		MessageEventB64:             msgEvent,
		MessageText:                 messageText,
		ReplyEventB64:               replyEvent,
		ReplyText:                   replyText,
		MediaHashKey:                mediaHashKey,
		MediaPlaintextB64:           base64.StdEncoding.EncodeToString(mediaPlaintext),
		MediaEncryptedWholeB64:      base64.StdEncoding.EncodeToString(mediaEncryptedWhole),
		MediaEncryptedChunkedB64:    base64.StdEncoding.EncodeToString(mediaEncryptedChunked),
		StandaloneFileKeyB64:        base64.StdEncoding.EncodeToString(standaloneKey),
		StandaloneFileEncryptedB64:  base64.StdEncoding.EncodeToString(standaloneEncrypted),
		SignedDataB64:               base64.StdEncoding.EncodeToString(signedData),
		SignatureB64:                base64.StdEncoding.EncodeToString(signature),
	}
}

func verifyInteropBundle(t *testing.T, b crossInteropBundle) {
	t.Helper()

	bob := New()
	defer bob.Close()

	bobKeys := mustDecodeB64(t, b.BobPrivateKeysB64)
	defer func() {
		for i := range bobKeys {
			bobKeys[i] = 0
		}
	}()
	if err := bob.ImportKeys(ImportKeysParams{Keys: bobKeys, SigningKeyVersion: b.KeyVersion}); err != nil {
		t.Fatalf("[%s] ImportKeys: %v", b.Producer, err)
	}
	exportedAgain, err := bob.ExportKeys()
	if err != nil {
		t.Fatalf("[%s] ExportKeys: %v", b.Producer, err)
	}
	if !bytes.Equal(exportedAgain, bobKeys) {
		t.Fatalf("[%s] re-exported key blob does not match imported bytes", b.Producer)
	}
	if err := bob.SetIdentity(SetIdentityParams{UserID: b.BobUserID, SigningKeyVersion: b.KeyVersion}); err != nil {
		t.Fatalf("[%s] SetIdentity: %v", b.Producer, err)
	}
	bob.SetCacheKeys(true)

	ok, err := bob.VerifyKeyBinding(
		b.AlicePublicKeyRecord.PublicKey,
		b.AlicePublicKeyRecord.SigningPublicKey,
		b.AlicePublicKeyRecord.IdentityPublicKeySignature,
	)
	if err != nil || !ok {
		t.Fatalf("[%s] VerifyKeyBinding: ok=%v err=%v", b.Producer, ok, err)
	}
	ok, err = bob.Verify(
		b.AlicePublicKeyRecord.SigningPublicKey,
		mustDecodeB64(t, b.SignatureB64),
		mustDecodeB64(t, b.SignedDataB64),
	)
	if err != nil || !ok {
		t.Fatalf("[%s] Verify: ok=%v err=%v", b.Producer, ok, err)
	}

	unwrappedKey, err := bob.DecryptConversationKey(b.EncryptedConversationKeyBob)
	if err != nil {
		t.Fatalf("[%s] DecryptConversationKey: %v", b.Producer, err)
	}
	if len(unwrappedKey) != 32 {
		t.Fatalf("[%s] expected 32-byte unwrapped conversation key, got %d", b.Producer, len(unwrappedKey))
	}

	if err := bob.AddPublicKeys(map[string][]PublicKeyRecord{
		b.AliceUserID: {b.AlicePublicKeyRecord},
	}); err != nil {
		t.Fatalf("[%s] AddPublicKeys: %v", b.Producer, err)
	}

	batch, err := bob.DecryptEvents(DecryptEventsParams{
		Events: []string{
			b.KeyChangeEventB64,
			b.MessageEventB64,
			b.ReplyEventB64,
		},
	})
	if err != nil {
		t.Fatalf("[%s] DecryptEvents: %v", b.Producer, err)
	}
	if len(batch.Errors) != 0 {
		t.Fatalf("[%s] unexpected DecryptEvents errors: %v", b.Producer, batch.Errors)
	}
	if len(batch.UnverifiedKeyChanges) != 0 || len(batch.UndecryptableKeyChanges) != 0 || len(batch.MissingSigningKeys) != 0 {
		t.Fatalf("[%s] unexpected key diagnostics: unverified=%v undecryptable=%v missing=%v",
			b.Producer, batch.UnverifiedKeyChanges, batch.UndecryptableKeyChanges, batch.MissingSigningKeys)
	}
	if batch.ConversationKeys.LatestVersion == nil || *batch.ConversationKeys.LatestVersion != b.ConversationKeyVersion {
		t.Fatalf("[%s] LatestVersion = %v, want %q", b.Producer, batch.ConversationKeys.LatestVersion, b.ConversationKeyVersion)
	}
	if !bytes.Equal(batch.ConversationKeys.Keys[b.ConversationKeyVersion], unwrappedKey) {
		t.Fatalf("[%s] batch key does not match ECIES-unwrapped key", b.Producer)
	}

	var texts []string
	for _, row := range batch.Events {
		if msg := row.Event.AsMessage(); msg != nil {
			if !msg.Verified {
				t.Fatalf("[%s] message %v not verified", b.Producer, msg.ID)
			}
			texts = append(texts, msg.Text())
		}
	}
	if len(texts) != 2 || texts[0] != b.MessageText || texts[1] != b.ReplyText {
		t.Fatalf("[%s] decrypted texts = %q, want [%q %q]", b.Producer, texts, b.MessageText, b.ReplyText)
	}

	single, err := bob.DecryptEvent(DecryptEventParams{EventB64: b.MessageEventB64})
	if err != nil {
		t.Fatalf("[%s] DecryptEvent (cached key): %v", b.Producer, err)
	}
	if msg := single.AsMessage(); msg == nil || !msg.Verified || msg.Text() != b.MessageText {
		t.Fatalf("[%s] unexpected single-event result: %+v", b.Producer, msg)
	}

	expectedMedia := mustDecodeB64(t, b.MediaPlaintextB64)
	wholeDecrypted, err := bob.DecryptFile(DecryptFileParams{
		Encrypted:    mustDecodeB64(t, b.MediaEncryptedWholeB64),
		EventB64:     b.MessageEventB64,
		MediaHashKey: b.MediaHashKey,
	})
	if err != nil {
		t.Fatalf("[%s] DecryptFile: %v", b.Producer, err)
	}
	if !bytes.Equal(wholeDecrypted, expectedMedia) {
		t.Fatalf("[%s] whole decrypted media mismatch", b.Producer)
	}

	if b.MediaEncryptedChunkedB64 != "" {
		chunkedCipher := mustDecodeB64(t, b.MediaEncryptedChunkedB64)
		dec, err := bob.FileDecryptor(FileDecryptorParams{
			EventB64:     b.MessageEventB64,
			MediaHashKey: b.MediaHashKey,
		})
		if err != nil {
			t.Fatalf("[%s] FileDecryptor: %v", b.Producer, err)
		}
		var out []byte
		for i := 0; i < len(chunkedCipher); i += 512 {
			end := i + 512
			if end > len(chunkedCipher) {
				end = len(chunkedCipher)
			}
			part, err := dec.Push(chunkedCipher[i:end])
			if err != nil {
				dec.Close()
				t.Fatalf("[%s] FileDecryptor.Push: %v", b.Producer, err)
			}
			out = append(out, part...)
		}
		tail, err := dec.Finish()
		dec.Close()
		if err != nil {
			t.Fatalf("[%s] FileDecryptor.Finish: %v", b.Producer, err)
		}
		if !bytes.Equal(append(out, tail...), expectedMedia) {
			t.Fatalf("[%s] chunked decrypted media mismatch", b.Producer)
		}
	}

	standaloneDecrypted, err := bob.DecryptFileWithKey(DecryptFileWithKeyParams{
		Encrypted: mustDecodeB64(t, b.StandaloneFileEncryptedB64),
		Key:       mustDecodeB64(t, b.StandaloneFileKeyB64),
	})
	if err != nil {
		t.Fatalf("[%s] DecryptFileWithKey: %v", b.Producer, err)
	}
	if !bytes.Equal(standaloneDecrypted, expectedMedia) {
		t.Fatalf("[%s] standalone decrypted media mismatch", b.Producer)
	}
}

func TestCrossArchAndEditionInterop(t *testing.T) {
	produced := produceInteropBundle(t)
	verifyInteropBundle(t, produced)

	if writePath := strings.TrimSpace(os.Getenv(envInteropWrite)); writePath != "" {
		if dir := filepath.Dir(writePath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
		}
		raw, err := json.MarshalIndent(produced, "", "  ")
		if err != nil {
			t.Fatalf("marshal bundle: %v", err)
		}
		if err := os.WriteFile(writePath, raw, 0o644); err != nil {
			t.Fatalf("write bundle %s: %v", writePath, err)
		}
	}

	if readPaths := strings.TrimSpace(os.Getenv(envInteropRead)); readPaths != "" {
		for _, p := range strings.Split(readPaths, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read foreign bundle %s: %v", p, err)
			}
			var foreign crossInteropBundle
			if err := json.Unmarshal(raw, &foreign); err != nil {
				t.Fatalf("parse foreign bundle %s: %v", p, err)
			}
			if foreign.Producer == "" {
				t.Fatalf("foreign bundle %s missing producer tag", p)
			}
			if foreign.Producer == produced.Producer {
				t.Fatalf("expected foreign producer distinct from %q, got %q", produced.Producer, foreign.Producer)
			}
			verifyInteropBundle(t, foreign)
		}
	}
}

func TestPinUnlockContractsAndZeroing(t *testing.T) {
	pin := []byte("0000")
	defer func() {
		for i := range pin {
			pin[i] = 0
		}
	}()

	unconfigured := New()
	defer unconfigured.Close()
	err := unconfigured.Unlock(pin)
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidState {
		t.Fatalf("Unlock without config: got %v, want ErrorKindInvalidState", err)
	}

	xApiJuiceboxConfig := `{
		"key_store_token_map_json": "{\"realms\":[{\"id\":\"aa11\",\"address\":\"https://realm-b.example/\"},{\"id\":\"bb22\",\"address\":\"https://realm-east.example/\",\"public_key\":\"e8b2\"}],\"register_threshold\":2,\"recover_threshold\":2,\"pin_hashing_mode\":\"Standard2019\"}",
		"max_guess_count": 20,
		"token_map": [
			{"key": "aa11", "value": {"address": "https://realm-b.example/", "token": "t1"}},
			{"key": "bb22", "value": {"address": "https://realm-east.example/", "token": "t2"}}
		]
	}`
	configured, err := NewWithJuiceboxConfig(xApiJuiceboxConfig)
	if err != nil {
		t.Fatalf("NewWithJuiceboxConfig: %v", err)
	}
	defer configured.Close()
	if configured.IsUnlocked() {
		t.Fatal("newly configured chat should start locked")
	}

	parsed := errorFromDocument(`{"kind":"invalid_pin","message":"Juicebox error: Invalid PIN: guesses_remaining=19","guesses_remaining":19}`)
	if parsed.Kind != ErrorKindInvalidPin || parsed.GuessesRemaining == nil || *parsed.GuessesRemaining != 19 {
		t.Fatalf("unexpected parsed invalid_pin error: %+v", parsed)
	}
}
