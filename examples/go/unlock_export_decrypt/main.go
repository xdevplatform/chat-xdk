// Command unlock_export_decrypt demonstrates the server-side key custody flow:
// unlock with a Juicebox PIN, export a private-key blob, re-import it into a
// worker Chat instance, and decrypt a message.
//
// Modes:
//
//	go run ./unlock_export_decrypt --self-test
//	    Runs fully offline with synthetic keys generated at runtime: checks
//	    the Juicebox PIN-unlock contract, exports a key blob, re-imports it
//	    into a fresh worker, unwraps a conversation key, and decrypts a test
//	    message. Never logs PINs or private key material.
//
//	CHAT_JUICEBOX_CONFIG_JSON='...' CHAT_PIN='...' go run ./unlock_export_decrypt
//	    Unlocks real keys from Juicebox using the PIN, exports the blob,
//	    re-imports it into a worker Chat, and decrypts either CHAT_EVENT_B64
//	    (with CHAT_CONVERSATION_KEY_B64 / CHAT_CONVERSATION_KEY_VERSION) or a
//	    freshly encrypted self-addressed test message.
package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/xdevplatform/chat-xdk/go/chatxdk"
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// runSelfTest exercises the unlock -> export -> re-import -> decrypt flow
// offline using synthetic keys generated at runtime. Neither the PIN buffer
// nor any private key bytes are ever written to out.
func runSelfTest(out io.Writer) error {
	const (
		archiverID = "8001"
		senderID   = "8002"
		keyVersion = "1"
		testText   = "Compliance archive test message — verified on re-imported worker"
	)

	// 1. Validate the Juicebox PIN-unlock entry point with a synthetic PIN buffer.
	pin := []byte("0000")
	defer zeroBytes(pin)
	unconfigured := chatxdk.New()
	if err := unconfigured.Unlock(pin); err != nil {
		var chatErr *chatxdk.Error
		if !errors.As(err, &chatErr) || chatErr.Kind != chatxdk.ErrorKindInvalidState {
			unconfigured.Close()
			return fmt.Errorf("unexpected unlock error without config: %w", err)
		}
	} else {
		unconfigured.Close()
		return errors.New("expected Unlock without Juicebox config to fail")
	}
	unconfigured.Close()

	// 2. Provision a synthetic archiver identity and export its 64-byte key blob
	//    (equivalent to exporting once after Unlock(pin) so workers avoid per-request
	//    Juicebox calls).
	unlocked := chatxdk.New()
	archiverRegPayload, err := unlocked.GenerateKeypairs()
	if err != nil {
		unlocked.Close()
		return fmt.Errorf("generate archiver keypairs: %w", err)
	}
	archiverReg := archiverRegPayload.PublicKey
	blob, err := unlocked.ExportKeys()
	unlocked.Close()
	if err != nil {
		return fmt.Errorf("export keys: %w", err)
	}
	defer zeroBytes(blob)

	// 3. Re-import the blob into a fresh worker Chat instance.
	worker := chatxdk.New()
	defer worker.Close()
	if err := worker.ImportKeys(chatxdk.ImportKeysParams{
		Keys:              blob,
		SigningKeyVersion: keyVersion,
	}); err != nil {
		return fmt.Errorf("import keys into worker: %w", err)
	}
	if err := worker.SetIdentity(chatxdk.SetIdentityParams{
		UserID:            archiverID,
		SigningKeyVersion: keyVersion,
	}); err != nil {
		return fmt.Errorf("worker set identity: %w", err)
	}
	worker.SetCacheKeys(true)

	// 4. Synthetic sender wraps a conversation key to the archiver and encrypts a message.
	sender := chatxdk.New()
	defer sender.Close()
	senderRegPayload, err := sender.GenerateKeypairs()
	if err != nil {
		return fmt.Errorf("generate sender keypairs: %w", err)
	}
	senderReg := senderRegPayload.PublicKey
	if err := sender.SetIdentity(chatxdk.SetIdentityParams{
		UserID:            senderID,
		SigningKeyVersion: keyVersion,
	}); err != nil {
		return fmt.Errorf("sender set identity: %w", err)
	}
	sender.SetCacheKeys(true)

	prepared, err := sender.PrepareConversationKeyChange(chatxdk.ConversationKeyChangeParams{
		PublicKeys: []chatxdk.PublicKeyInput{
			{UserID: senderID, IdentityPublicKey: senderReg.PublicKey, PublicKeyVersion: keyVersion},
			{UserID: archiverID, IdentityPublicKey: archiverReg.PublicKey, PublicKeyVersion: keyVersion},
		},
	})
	if err != nil {
		return fmt.Errorf("prepare conversation key change: %w", err)
	}
	var encKeyForArchiver string
	for _, entry := range prepared.ConversationParticipantKeys {
		if entry.UserID == archiverID {
			encKeyForArchiver = entry.EncryptedConversationKey
			break
		}
	}
	if encKeyForArchiver == "" {
		return errors.New("missing wrapped conversation key for archiver")
	}

	payload, err := sender.EncryptMessage(chatxdk.EncryptMessageParams{
		ConversationID: prepared.ConversationID,
		Text:           testText,
	})
	if err != nil {
		return fmt.Errorf("encrypt test message: %w", err)
	}

	// 5. Worker unwraps the conversation key, adds sender's public key, and decrypts.
	unwrappedKey, err := worker.DecryptConversationKey(encKeyForArchiver)
	if err != nil {
		return fmt.Errorf("decrypt conversation key: %w", err)
	}
	defer zeroBytes(unwrappedKey)
	if !bytes.Equal(unwrappedKey, prepared.ConversationKey) {
		return errors.New("unwrapped conversation key mismatch")
	}

	if err := worker.AddPublicKeys(map[string][]chatxdk.PublicKeyRecord{
		senderID: {{
			PublicKeyVersion:           keyVersion,
			PublicKey:                  senderReg.PublicKey,
			SigningPublicKey:           senderReg.SigningPublicKey,
			IdentityPublicKeySignature: senderReg.IdentityPublicKeySignature,
		}},
	}); err != nil {
		return fmt.Errorf("add sender public key: %w", err)
	}

	event, err := worker.DecryptEvent(chatxdk.DecryptEventParams{
		EventB64: payload.EventB64,
		ConversationKeys: map[string][]byte{
			prepared.ConversationKeyVersion: unwrappedKey,
		},
	})
	if err != nil {
		return fmt.Errorf("decrypt test message: %w", err)
	}
	msg := event.AsMessage()
	if msg == nil || !msg.Verified || msg.Text() != testText {
		return fmt.Errorf("decrypted message mismatch: got %+v", msg)
	}

	_, err = fmt.Fprintf(
		out,
		"self-test passed (%s/%s): exported %d-byte blob, re-imported, verified and decrypted message %s\n",
		runtime.GOOS,
		runtime.GOARCH,
		len(blob),
		payload.MessageID,
	)
	return err
}

// runLive unlocks keys from Juicebox with a PIN, exports the blob, re-imports
// it into a worker Chat, and decrypts either CHAT_EVENT_B64 or a synthetic
// self-addressed test message. Never prints the PIN or private key bytes.
func runLive(out io.Writer) error {
	configJSON := os.Getenv("CHAT_JUICEBOX_CONFIG_JSON")
	pinEnv := os.Getenv("CHAT_PIN")
	if configJSON == "" || pinEnv == "" {
		return errors.New("set CHAT_JUICEBOX_CONFIG_JSON and CHAT_PIN (or pass --self-test)")
	}
	userID := os.Getenv("CHAT_USER_ID")
	if userID == "" {
		userID = "8001"
	}
	signingKeyVersion := os.Getenv("CHAT_SIGNING_KEY_VERSION")
	if signingKeyVersion == "" {
		signingKeyVersion = "1"
	}

	pin := []byte(pinEnv)
	defer zeroBytes(pin)

	unlocked, err := chatxdk.NewWithJuiceboxConfig(configJSON)
	if err != nil {
		return fmt.Errorf("init Juicebox chat: %w", err)
	}
	if err := unlocked.Unlock(pin); err != nil {
		unlocked.Close()
		var chatErr *chatxdk.Error
		if errors.As(err, &chatErr) && chatErr.Kind == chatxdk.ErrorKindInvalidPin && chatErr.GuessesRemaining != nil {
			return fmt.Errorf("invalid PIN (%d guesses remaining)", *chatErr.GuessesRemaining)
		}
		return fmt.Errorf("unlock with PIN: %w", err)
	}
	blob, err := unlocked.ExportKeys()
	unlocked.Close()
	if err != nil {
		return fmt.Errorf("export keys after unlock: %w", err)
	}
	defer zeroBytes(blob)

	worker := chatxdk.New()
	defer worker.Close()
	if err := worker.ImportKeys(chatxdk.ImportKeysParams{
		Keys:              blob,
		SigningKeyVersion: signingKeyVersion,
	}); err != nil {
		return fmt.Errorf("re-import blob: %w", err)
	}
	if err := worker.SetIdentity(chatxdk.SetIdentityParams{
		UserID:            userID,
		SigningKeyVersion: signingKeyVersion,
	}); err != nil {
		return fmt.Errorf("set identity: %w", err)
	}

	if eventB64 := os.Getenv("CHAT_EVENT_B64"); eventB64 != "" {
		convKeyB64 := os.Getenv("CHAT_CONVERSATION_KEY_B64")
		convKeyVer := os.Getenv("CHAT_CONVERSATION_KEY_VERSION")
		if convKeyB64 == "" || convKeyVer == "" {
			return errors.New("set CHAT_CONVERSATION_KEY_B64 and CHAT_CONVERSATION_KEY_VERSION alongside CHAT_EVENT_B64")
		}
		convKey, err := base64.StdEncoding.DecodeString(convKeyB64)
		if err != nil {
			return fmt.Errorf("decode conversation key: %w", err)
		}
		defer zeroBytes(convKey)
		worker.SetRejectUnverified(false)
		event, err := worker.DecryptEvent(chatxdk.DecryptEventParams{
			EventB64:         eventB64,
			ConversationKeys: map[string][]byte{convKeyVer: convKey},
		})
		if err != nil {
			return fmt.Errorf("decrypt event: %w", err)
		}
		msg := event.AsMessage()
		if msg == nil {
			return fmt.Errorf("event is %q, not Message", event.Type)
		}
		_, err = fmt.Fprintf(out, "decrypted message (%s/%s): %q\n", runtime.GOOS, runtime.GOARCH, msg.Text())
		return err
	}

	// No external event provided: verify the re-imported worker by encrypting
	// and decrypting a synthetic test message to itself.
	pubKeys, err := worker.GetPublicKeys()
	if err != nil {
		return fmt.Errorf("get public keys: %w", err)
	}
	prepared, err := worker.PrepareConversationKeyChange(chatxdk.ConversationKeyChangeParams{
		ConversationID: fmt.Sprintf("%s:%s", userID, userID),
		PublicKeys: []chatxdk.PublicKeyInput{{
			UserID:            userID,
			IdentityPublicKey: pubKeys.Identity,
			PublicKeyVersion:  signingKeyVersion,
		}},
	})
	if err != nil {
		return fmt.Errorf("prepare self key change: %w", err)
	}
	const probeText = "re-imported worker probe"
	payload, err := worker.EncryptMessage(chatxdk.EncryptMessageParams{
		ConversationID:         prepared.ConversationID,
		Text:                   probeText,
		ConversationKey:        prepared.ConversationKey,
		ConversationKeyVersion: prepared.ConversationKeyVersion,
	})
	if err != nil {
		return fmt.Errorf("encrypt probe message: %w", err)
	}
	worker.SetRejectUnverified(false)
	event, err := worker.DecryptEvent(chatxdk.DecryptEventParams{
		EventB64: payload.EventB64,
		ConversationKeys: map[string][]byte{
			prepared.ConversationKeyVersion: prepared.ConversationKey,
		},
	})
	if err != nil {
		return fmt.Errorf("decrypt probe message: %w", err)
	}
	if msg := event.AsMessage(); msg == nil || msg.Text() != probeText {
		return fmt.Errorf("unexpected probe message: %+v", msg)
	}
	_, err = fmt.Fprintf(
		out,
		"live unlock + export + re-import + decrypt passed (%s/%s): exported %d-byte blob\n",
		runtime.GOOS,
		runtime.GOARCH,
		len(blob),
	)
	return err
}

func main() {
	selfTest := flag.Bool("self-test", false, "run offline synthetic unlock/export/re-import/decrypt check")
	flag.Parse()

	var err error
	if *selfTest || (os.Getenv("CHAT_JUICEBOX_CONFIG_JSON") == "" && os.Getenv("CHAT_PIN") == "") {
		err = runSelfTest(os.Stdout)
	} else {
		err = runLive(os.Stdout)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
