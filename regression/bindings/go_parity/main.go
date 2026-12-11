package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/xdevplatform/chat-xdk/go/chatxdk"
)

const clientAppID = "900001"

type interopBundle struct {
	Producer                 string                  `json:"producer"`
	V1Send                   bool                    `json:"v1_send"`
	AliceID                  string                  `json:"alice_id"`
	BobID                    string                  `json:"bob_id"`
	AppOwnerID               string                  `json:"app_owner_id"`
	ClientAppID              string                  `json:"client_app_id"`
	KeyVersion               string                  `json:"key_version"`
	AlicePrivateKeysB64      string                  `json:"alice_private_keys_b64"`
	BobPrivateKeysB64        string                  `json:"bob_private_keys_b64"`
	AppOwnerPrivateKeysB64   string                  `json:"app_owner_private_keys_b64"`
	AlicePublicKeyRecord     chatxdk.PublicKeyRecord `json:"alice_public_key_record"`
	BobPublicKeyRecord       chatxdk.PublicKeyRecord `json:"bob_public_key_record"`
	AppOwnerPublicKeyRecord  chatxdk.PublicKeyRecord `json:"app_owner_public_key_record"`
	ConversationID           string                  `json:"conversation_id"`
	ConversationKeyVersion   string                  `json:"conversation_key_version"`
	ConversationKeyB64       string                  `json:"conversation_key_b64"`
	CKCEEventB64             string                  `json:"ckce_event_b64"`
	DirectEvents             []string                `json:"direct_events"`
	DirectExpectedText       string                  `json:"direct_expected_text"`
	ConnectedAppEvents       []string                `json:"connected_app_events"`
	ConnectedAppExpectedText string                  `json:"connected_app_expected_text"`
	MediaEventB64            string                  `json:"media_event_b64"`
	MediaHashKey             string                  `json:"media_hash_key"`
	MediaPlaintextB64        string                  `json:"media_plaintext_b64"`
	MediaEncryptedB64        string                  `json:"media_encrypted_b64"`
	StandaloneKeyB64         string                  `json:"standalone_key_b64"`
	StandaloneEncryptedB64   string                  `json:"standalone_encrypted_b64"`
	GroupID                  string                  `json:"group_id"`
	GroupEvents              []string                `json:"group_events"`
	GroupExpectedText        string                  `json:"group_expected_text"`
	ECIESPlaintextB64        string                  `json:"ecies_plaintext_b64"`
	ECIESCiphertextForBobB64 string                  `json:"ecies_ciphertext_for_bob_b64"`
	SecretboxPlaintextB64    string                  `json:"secretbox_plaintext_b64"`
	SecretboxCiphertextB64   string                  `json:"secretbox_ciphertext_b64"`
	SignedPayloadUTF8        string                  `json:"signed_payload_utf8"`
	AliceSignatureB64        string                  `json:"alice_signature_b64"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func thriftString(fieldID uint16, value string) []byte {
	raw := []byte(value)
	out := make([]byte, 7+len(raw))
	out[0] = 0x0b
	binary.BigEndian.PutUint16(out[1:3], fieldID)
	binary.BigEndian.PutUint32(out[3:7], uint32(len(raw)))
	copy(out[7:], raw)
	return out
}

func thriftStruct(fieldID uint16, body []byte) []byte {
	out := make([]byte, 3+len(body))
	out[0] = 0x0c
	binary.BigEndian.PutUint16(out[1:3], fieldID)
	copy(out[3:], body)
	return out
}

func deliverSend(eventB64, seq string) string {
	raw, err := base64.StdEncoding.DecodeString(eventB64)
	must(err)
	return base64.StdEncoding.EncodeToString(append(thriftString(1, seq), raw...))
}

func encodeSig(sig chatxdk.MessageEventSignature) []byte {
	var buf bytes.Buffer
	if sig.Signature != "" {
		buf.Write(thriftString(1, sig.Signature))
	}
	if sig.PublicKeyVersion != "" {
		buf.Write(thriftString(2, sig.PublicKeyVersion))
	}
	if sig.SignatureVersion != "" {
		buf.Write(thriftString(3, sig.SignatureVersion))
	}
	if sig.ThirdPartyAppSignature != nil {
		a := sig.ThirdPartyAppSignature
		var inner bytes.Buffer
		if a.ClientApplicationID != "" {
			inner.Write(thriftString(1, a.ClientApplicationID))
		}
		if a.OwnerUserID != "" {
			inner.Write(thriftString(2, a.OwnerUserID))
		}
		inner.Write(thriftString(3, a.Signature))
		inner.Write(thriftString(4, a.PublicKeyVersion))
		inner.Write(thriftString(5, a.SignatureVersion))
		inner.WriteByte(0x00)
		buf.Write(thriftStruct(6, inner.Bytes()))
	}
	buf.WriteByte(0x00)
	return buf.Bytes()
}

func deliverAction(act chatxdk.ActionSignature, senderID, convID, seq string) string {
	detail, err := base64.StdEncoding.DecodeString(act.EncodedMessageEventDetail)
	must(err)
	var buf bytes.Buffer
	buf.Write(thriftString(1, seq))
	buf.Write(thriftString(2, act.MessageID))
	buf.Write(thriftString(3, senderID))
	buf.Write(thriftString(4, convID))
	buf.Write(thriftString(6, "1700000000000"))
	buf.Write(thriftStruct(7, detail))
	buf.Write(thriftStruct(9, encodeSig(act.MessageEventSignature)))
	buf.WriteByte(0x00)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func writeBundle(outPath string) {
	alice := chatxdk.New()
	defer alice.Close()
	aliceReg, err := alice.GenerateKeypairs()
	must(err)
	must(alice.SetIdentity(chatxdk.SetIdentityParams{UserID: "1111", SigningKeyVersion: "1"}))
	alice.SetCacheKeys(true)

	bob := chatxdk.New()
	defer bob.Close()
	bobReg, err := bob.GenerateKeypairs()
	must(err)
	must(bob.SetIdentity(chatxdk.SetIdentityParams{UserID: "2222", SigningKeyVersion: "1"}))
	bob.SetCacheKeys(true)

	appOwner := chatxdk.New()
	defer appOwner.Close()
	appReg, err := appOwner.GenerateKeypairs()
	must(err)
	must(appOwner.SetIdentity(chatxdk.SetIdentityParams{
		UserID:            "9999",
		SigningKeyVersion: "1",
		ClientAppID:       clientAppID,
	}))
	appOwner.SetCacheKeys(true)

	appEntry := chatxdk.ConnectedApp{
		ClientAppID:                clientAppID,
		OwnerID:                    "9999",
		PublicKey:                  appReg.PublicKey.PublicKey,
		PublicKeyVersion:           "1",
		SigningPublicKey:           appReg.PublicKey.SigningPublicKey,
		IdentityPublicKeySignature: appReg.PublicKey.IdentityPublicKeySignature,
	}
	aliceRec := chatxdk.PublicKeyRecord{
		PublicKeyVersion:           "1",
		PublicKey:                  aliceReg.PublicKey.PublicKey,
		SigningPublicKey:           aliceReg.PublicKey.SigningPublicKey,
		IdentityPublicKeySignature: aliceReg.PublicKey.IdentityPublicKeySignature,
		ConnectedApps:              []chatxdk.ConnectedApp{appEntry},
	}
	bobRec := chatxdk.PublicKeyRecord{
		PublicKeyVersion:           "1",
		PublicKey:                  bobReg.PublicKey.PublicKey,
		SigningPublicKey:           bobReg.PublicKey.SigningPublicKey,
		IdentityPublicKeySignature: bobReg.PublicKey.IdentityPublicKeySignature,
	}
	appRec := chatxdk.PublicKeyRecord{
		PublicKeyVersion:           "1",
		PublicKey:                  appReg.PublicKey.PublicKey,
		SigningPublicKey:           appReg.PublicKey.SigningPublicKey,
		IdentityPublicKeySignature: appReg.PublicKey.IdentityPublicKeySignature,
	}
	roster := map[string][]chatxdk.PublicKeyRecord{
		"1111": {aliceRec},
		"2222": {bobRec},
		"9999": {appRec},
	}
	must(alice.AddPublicKeys(roster))
	must(bob.AddPublicKeys(roster))
	must(appOwner.AddPublicKeys(roster))

	ck, err := alice.PrepareConversationKeyChange(chatxdk.ConversationKeyChangeParams{
		PublicKeys: []chatxdk.PublicKeyInput{
			{
				UserID:            "1111",
				IdentityPublicKey: aliceReg.PublicKey.PublicKey,
				PublicKeyVersion:  "1",
				ConnectedApps:     []chatxdk.ConnectedApp{appEntry},
			},
			{
				UserID:            "2222",
				IdentityPublicKey: bobReg.PublicKey.PublicKey,
				PublicKeyVersion:  "1",
			},
		},
	})
	must(err)
	ckEv := deliverAction(ck.ActionSignatures[0], "1111", "1111:2222", "90010")
	appInit, err := appOwner.DecryptEvents(chatxdk.DecryptEventsParams{Events: []string{ckEv}})
	must(err)
	if len(appInit.Errors) != 0 {
		must(fmt.Errorf("appInit errors: %v", appInit.Errors))
	}

	directText := "Direct hello from go-cgo café"
	m1, err := alice.EncryptMessage(chatxdk.EncryptMessageParams{
		ConversationID: "1111:2222",
		Text:           directText,
		CTAs:           []chatxdk.CallToAction{{Label: "Open", URL: "https://x.com"}},
	})
	must(err)
	m1Ev := deliverSend(m1.EventB64, "90011")
	r1, err := alice.EncryptReply(chatxdk.EncryptReplyParams{
		ConversationID: "1111:2222",
		Text:           "Go reply",
		ReplyToEvent:   m1Ev,
	})
	must(err)
	r1Ev := deliverSend(r1.EventB64, "90012")
	rx1, err := alice.EncryptAddReaction(chatxdk.EncryptReactionParams{TargetEvent: m1Ev, Emoji: "🔥"})
	must(err)
	rx1Ev := deliverSend(rx1.EventB64, "90013")
	ed1, err := alice.EncryptEdit(chatxdk.EncryptEditParams{TargetEvent: m1Ev, UpdatedText: "Edited from Go"})
	must(err)
	ed1Ev := deliverSend(ed1.EventB64, "90014")
	fw1, err := alice.EncryptForward(chatxdk.EncryptForwardParams{ConversationID: "1111:2222", ForwardedText: "Forwarded from Go"})
	must(err)
	fw1Ev := deliverSend(fw1.EventB64, "90015")
	seenAt := int64(1700000001000)
	rd1, err := alice.PrepareMarkConversationRead(chatxdk.MarkConversationReadParams{
		ConversationID:      "1111:2222",
		SeenUntilSequenceID: "90011",
		SeenAtMsec:          &seenAt,
	})
	must(err)
	rd1Ev := deliverAction(rd1.ActionSignatures[0], "1111", "1111:2222", "90016")
	ar1, err := alice.PrepareConversationArchive(chatxdk.ConversationArchiveParams{ConversationID: "1111:2222", Archived: true})
	must(err)
	ar1Ev := deliverAction(ar1.ActionSignatures[0], "1111", "1111:2222", "90017")
	mu1, err := alice.PrepareConversationMute(chatxdk.ConversationMuteParams{ConversationID: "1111:2222", Muted: true})
	must(err)
	mu1Ev := deliverAction(mu1.ActionSignatures[0], "1111", "1111:1111", "90018")
	tt1, err := alice.PrepareMessageTtlChange(chatxdk.MessageTtlChangeParams{ConversationID: "1111:2222", TTLMsec: 60000})
	must(err)
	tt1Ev := deliverAction(tt1.ActionSignatures[0], "1111", "1111:2222", "90019")
	sc1, err := alice.PrepareScreenCapture(chatxdk.ScreenCaptureParams{
		ConversationID: "1111:2222",
		Change:         chatxdk.BlockingEnabled,
	})
	must(err)
	sc1Ev := deliverAction(sc1.ActionSignatures[0], "1111", "1111:2222", "90020")
	dl1, err := alice.PrepareMessageDelete(chatxdk.MessageDeleteParams{
		ConversationID: "1111:2222",
		SequenceIDs:    []string{"90011"},
		DeleteForAll:   false,
	})
	must(err)
	dl1Ev := deliverAction(dl1.ActionSignatures[0], "1111", "1111:2222", "90021")

	appText := "Connected-app hello from go-cgo"
	am1, err := appOwner.EncryptMessage(chatxdk.EncryptMessageParams{ConversationID: "1111:2222", Text: appText})
	must(err)
	am1Ev := deliverSend(am1.EventB64, "90030")
	arApp, err := appOwner.EncryptReply(chatxdk.EncryptReplyParams{
		ConversationID: "1111:2222",
		Text:           "Connected-app Go reply",
		ReplyToEvent:   am1Ev,
	})
	must(err)
	arAppEv := deliverSend(arApp.EventB64, "90031")
	seenAt2 := int64(1700000002000)
	ard, err := appOwner.PrepareMarkConversationRead(chatxdk.MarkConversationReadParams{
		ConversationID:      "1111:2222",
		SeenUntilSequenceID: "90030",
		SeenAtMsec:          &seenAt2,
	})
	must(err)
	ardEv := deliverAction(ard.ActionSignatures[0], "1111", "1111:2222", "90032")

	mediaPt := make([]byte, 2048)
	for i := range mediaPt {
		mediaPt[i] = byte((i*17 + 9) & 0xff)
	}
	mediaSum := sha256.Sum256(mediaPt)
	mediaSumB64 := base64.StdEncoding.EncodeToString(mediaSum[:])
	encSize, err := chatxdk.EncryptedFileSize(uint64(len(mediaPt)))
	must(err)
	mediaType := int32(5)
	mhk := "go-interop-media-1"
	mm, err := alice.EncryptMessage(chatxdk.EncryptMessageParams{
		ConversationID: "1111:2222",
		Text:           "go media",
		Attachments: []chatxdk.AttachmentDescriptor{
			{
				AttachmentType:  "media",
				MediaHashKey:    mhk,
				Width:           100,
				Height:          100,
				FilesizeBytes:   int64(encSize),
				Filename:        "go.bin",
				MediaType:       &mediaType,
				PlaintextSHA256: &mediaSumB64,
			},
		},
	})
	must(err)
	mmEv := deliverSend(mm.EventB64, "90040")
	mediaEnc, err := alice.EncryptFile(chatxdk.EncryptFileParams{File: mediaPt, EventB64: mm.EventB64, MediaHashKey: mhk})
	must(err)
	standaloneKey := bytes.Repeat([]byte{0x44}, 32)
	standaloneEnc, err := alice.EncryptFileWithKey(chatxdk.EncryptFileWithKeyParams{File: mediaPt, Key: standaloneKey})
	must(err)

	gid := "g66666"
	gc, err := alice.PrepareGroupCreate(chatxdk.GroupCreateParams{
		PublicKeys: []chatxdk.PublicKeyInput{
			{UserID: "1111", IdentityPublicKey: aliceReg.PublicKey.PublicKey, PublicKeyVersion: "1"},
			{UserID: "2222", IdentityPublicKey: bobReg.PublicKey.PublicKey, PublicKeyVersion: "1"},
		},
		ConversationID: gid,
		MemberIDs:      []string{"1111", "2222"},
		AdminIDs:       []string{"1111"},
		Title:          "Go Group",
	})
	must(err)
	var gEvents []string
	for i, a := range gc.ActionSignatures {
		gEvents = append(gEvents, deliverAction(a, "1111", gid, fmt.Sprintf("%d", 91000+i)))
	}
	gText := "Group hello from go-cgo"
	gm, err := alice.EncryptMessage(chatxdk.EncryptMessageParams{ConversationID: gid, Text: gText})
	must(err)
	gEvents = append(gEvents, deliverSend(gm.EventB64, "91010"))

	var bobEncKey string
	for _, k := range ck.ConversationParticipantKeys {
		if k.UserID == "2222" {
			bobEncKey = k.EncryptedConversationKey
		}
	}
	ckeyRaw, err := bob.DecryptConversationKey(bobEncKey)
	must(err)
	signedPayload := "chat-xdk-go-parity-payload-v1"
	sig, err := alice.Sign([]byte(signedPayload))
	must(err)

	aliceKeys, err := alice.ExportKeys()
	must(err)
	bobKeys, err := bob.ExportKeys()
	must(err)
	appKeys, err := appOwner.ExportKeys()
	must(err)

	b := interopBundle{
		Producer:                 "go-cgo",
		V1Send:                   true,
		AliceID:                  "1111",
		BobID:                    "2222",
		AppOwnerID:               "9999",
		ClientAppID:              clientAppID,
		KeyVersion:               "1",
		AlicePrivateKeysB64:      base64.StdEncoding.EncodeToString(aliceKeys),
		BobPrivateKeysB64:        base64.StdEncoding.EncodeToString(bobKeys),
		AppOwnerPrivateKeysB64:   base64.StdEncoding.EncodeToString(appKeys),
		AlicePublicKeyRecord:     aliceRec,
		BobPublicKeyRecord:       bobRec,
		AppOwnerPublicKeyRecord:  appRec,
		ConversationID:           "1111:2222",
		ConversationKeyVersion:   ck.ConversationKeyVersion,
		ConversationKeyB64:       base64.StdEncoding.EncodeToString(ckeyRaw),
		CKCEEventB64:             ckEv,
		DirectEvents:             []string{m1Ev, r1Ev, rx1Ev, ed1Ev, fw1Ev, rd1Ev, ar1Ev, mu1Ev, tt1Ev, sc1Ev, dl1Ev},
		DirectExpectedText:       directText,
		ConnectedAppEvents:       []string{am1Ev, arAppEv, ardEv},
		ConnectedAppExpectedText: appText,
		MediaEventB64:            mmEv,
		MediaHashKey:             mhk,
		MediaPlaintextB64:        base64.StdEncoding.EncodeToString(mediaPt),
		MediaEncryptedB64:        base64.StdEncoding.EncodeToString(mediaEnc),
		StandaloneKeyB64:         base64.StdEncoding.EncodeToString(standaloneKey),
		StandaloneEncryptedB64:   base64.StdEncoding.EncodeToString(standaloneEnc),
		GroupID:                  gid,
		GroupEvents:              gEvents,
		GroupExpectedText:        gText,
		ECIESPlaintextB64:        base64.StdEncoding.EncodeToString(ckeyRaw),
		ECIESCiphertextForBobB64: bobEncKey,
		SecretboxPlaintextB64:    base64.StdEncoding.EncodeToString([]byte("go-placeholder")),
		SecretboxCiphertextB64:   "",
		SignedPayloadUTF8:        signedPayload,
		AliceSignatureB64:        base64.StdEncoding.EncodeToString(sig),
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	must(err)
	must(os.WriteFile(outPath, raw, 0o644))
	fmt.Printf("Go wrote parity bundle to %s\n", outPath)
}

func verifyBundle(inPath string) {
	raw, err := os.ReadFile(inPath)
	must(err)
	var b interopBundle
	must(json.Unmarshal(raw, &b))

	roster := map[string][]chatxdk.PublicKeyRecord{
		b.AliceID:    {b.AlicePublicKeyRecord},
		b.BobID:      {b.BobPublicKeyRecord},
		b.AppOwnerID: {b.AppOwnerPublicKeyRecord},
	}

	bob := chatxdk.New()
	defer bob.Close()
	bobKeys, err := base64.StdEncoding.DecodeString(b.BobPrivateKeysB64)
	must(err)
	must(bob.ImportKeys(chatxdk.ImportKeysParams{Keys: bobKeys, SigningKeyVersion: b.KeyVersion}))
	must(bob.SetIdentity(chatxdk.SetIdentityParams{UserID: b.BobID, SigningKeyVersion: b.KeyVersion}))
	bob.SetCacheKeys(true)
	must(bob.AddPublicKeys(roster))

	events := append([]string{b.CKCEEventB64}, b.DirectEvents...)
	events = append(events, b.ConnectedAppEvents...)
	events = append(events, b.MediaEventB64)
	res, err := bob.DecryptEvents(chatxdk.DecryptEventsParams{Events: events})
	must(err)
	if len(res.Errors) != 0 {
		must(fmt.Errorf("Go Bob decrypt errors for %s: %v", b.Producer, res.Errors))
	}

	expectedKey, err := base64.StdEncoding.DecodeString(b.ConversationKeyB64)
	must(err)
	if !bytes.Equal(res.ConversationKeys.Keys[b.ConversationKeyVersion], expectedKey) {
		must(fmt.Errorf("conversation key mismatch"))
	}

	foundDirect := false
	foundApp := false
	for _, ev := range res.Events {
		if msg := ev.Event.AsMessage(); msg != nil && msg.Verified {
			txt := msg.Text()
			if txt == b.DirectExpectedText {
				foundDirect = true
			}
			if txt == b.ConnectedAppExpectedText {
				foundApp = true
			}
		}
	}
	if !foundDirect || !foundApp {
		must(fmt.Errorf("missing expected texts from %s (direct=%v app=%v)", b.Producer, foundDirect, foundApp))
	}

	mediaPt, err := base64.StdEncoding.DecodeString(b.MediaPlaintextB64)
	must(err)
	mediaEnc, err := base64.StdEncoding.DecodeString(b.MediaEncryptedB64)
	must(err)
	mediaDec, err := bob.DecryptFile(chatxdk.DecryptFileParams{
		Encrypted:        mediaEnc,
		EventB64:         b.MediaEventB64,
		ConversationKeys: res.ConversationKeys.Keys,
		MediaHashKey:     b.MediaHashKey,
	})
	must(err)
	if !bytes.Equal(mediaDec, mediaPt) {
		must(fmt.Errorf("media plaintext mismatch"))
	}

	stKey, err := base64.StdEncoding.DecodeString(b.StandaloneKeyB64)
	must(err)
	stEnc, err := base64.StdEncoding.DecodeString(b.StandaloneEncryptedB64)
	must(err)
	stDec, err := bob.DecryptFileWithKey(chatxdk.DecryptFileWithKeyParams{Encrypted: stEnc, Key: stKey})
	must(err)
	if !bytes.Equal(stDec, mediaPt) {
		must(fmt.Errorf("standalone media mismatch"))
	}

	gres, err := bob.DecryptEvents(chatxdk.DecryptEventsParams{Events: b.GroupEvents})
	must(err)
	if len(gres.Errors) != 0 {
		must(fmt.Errorf("Go group errors: %v", gres.Errors))
	}

	app := chatxdk.New()
	defer app.Close()
	appKeys, err := base64.StdEncoding.DecodeString(b.AppOwnerPrivateKeysB64)
	must(err)
	must(app.ImportKeys(chatxdk.ImportKeysParams{Keys: appKeys, SigningKeyVersion: b.KeyVersion}))
	must(app.SetIdentity(chatxdk.SetIdentityParams{
		UserID:            b.AppOwnerID,
		SigningKeyVersion: b.KeyVersion,
		ClientAppID:       b.ClientAppID,
	}))
	app.SetCacheKeys(true)
	must(app.AddPublicKeys(roster))
	appRes, err := app.DecryptEvents(chatxdk.DecryptEventsParams{Events: []string{b.CKCEEventB64, b.DirectEvents[0]}})
	must(err)
	if len(appRes.Errors) != 0 {
		must(fmt.Errorf("Go connected-app errors: %v", appRes.Errors))
	}

	sigBytes, err := base64.StdEncoding.DecodeString(b.AliceSignatureB64)
	must(err)
	ok, err := bob.Verify(b.AlicePublicKeyRecord.SigningPublicKey, sigBytes, []byte(b.SignedPayloadUTF8))
	must(err)
	if !ok {
		must(fmt.Errorf("signature verify failed"))
	}
	fmt.Printf("Go verified bundle from '%s' cleanly\n", b.Producer)
}

func decodeB64(s string) ([]byte, error) {
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}

func runLiveWorker() {
	chats := map[string]*chatxdk.Chat{}
	defer func() {
		for _, c := range chats {
			c.Close()
		}
	}()
	nextID := 1
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	type rpcResp struct {
		OK     bool `json:"ok"`
		Result any  `json:"result,omitempty"`
		Error  string `json:"error,omitempty"`
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResp{OK: false, Error: err.Error()})
			continue
		}
		strField := func(k string) string {
			raw, ok := req[k]
			if !ok || string(raw) == "null" {
				return ""
			}
			var s string
			_ = json.Unmarshal(raw, &s)
			return s
		}
		boolField := func(k string, def bool) bool {
			raw, ok := req[k]
			if !ok || string(raw) == "null" {
				return def
			}
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				return def
			}
			return v
		}
		int64Field := func(k string) int64 {
			raw, ok := req[k]
			if !ok || string(raw) == "null" {
				return 0
			}
			var v int64
			_ = json.Unmarshal(raw, &v)
			return v
		}
		strSlice := func(k string) []string {
			raw, ok := req[k]
			if !ok || string(raw) == "null" {
				return nil
			}
			var out []string
			_ = json.Unmarshal(raw, &out)
			return out
		}

		op := strField("op")
		handle := func() (any, error) {
			switch op {
			case "create_chat":
				cid := fmt.Sprintf("c%d", nextID)
				nextID++
				chat := chatxdk.New()
				chat.SetRejectUnverified(boolField("reject_unverified", true))
				chat.SetCacheKeys(true)
				kv := strField("key_version")
				var genPk map[string]string
				if priv := strField("private_keys_b64"); priv != "" {
					rawKeys, err := decodeB64(priv)
					if err != nil {
						chat.Close()
						return nil, err
					}
					if err := chat.ImportKeys(chatxdk.ImportKeysParams{Keys: rawKeys, SigningKeyVersion: kv}); err != nil {
						chat.Close()
						return nil, err
					}
				} else {
					reg, err := chat.GenerateKeypairs()
					if err != nil {
						chat.Close()
						return nil, err
					}
					genPk = map[string]string{
						"public_key":                    reg.PublicKey.PublicKey,
						"signing_public_key":            reg.PublicKey.SigningPublicKey,
						"identity_public_key_signature": reg.PublicKey.IdentityPublicKeySignature,
					}
				}
				if err := chat.SetIdentity(chatxdk.SetIdentityParams{
					UserID:            strField("user_id"),
					SigningKeyVersion: kv,
					ClientAppID:       strField("client_app_id"),
				}); err != nil {
					chat.Close()
					return nil, err
				}
				if rawPks, ok := req["public_keys"]; ok && string(rawPks) != "null" && string(rawPks) != "{}" {
					var roster map[string][]chatxdk.PublicKeyRecord
					if err := json.Unmarshal(rawPks, &roster); err != nil {
						chat.Close()
						return nil, err
					}
					if err := chat.AddPublicKeys(roster); err != nil {
						chat.Close()
						return nil, err
					}
				}
				chats[cid] = chat
				return map[string]any{"chat_id": cid, "generated_public_key": genPk}, nil
			case "close_chat":
				cid := strField("chat_id")
				if c, ok := chats[cid]; ok {
					c.Close()
					delete(chats, cid)
				}
				return map[string]any{}, nil
			case "add_public_keys":
				var roster map[string][]chatxdk.PublicKeyRecord
				if err := json.Unmarshal(req["public_keys"], &roster); err != nil {
					return nil, err
				}
				if err := chats[strField("chat_id")].AddPublicKeys(roster); err != nil {
					return nil, err
				}
				return map[string]any{}, nil
			case "encrypted_file_size":
				sz, err := chatxdk.EncryptedFileSize(uint64(int64Field("plaintext_size")))
				if err != nil {
					return nil, err
				}
				return map[string]any{"encrypted_size": sz}, nil
			case "prepare_conversation_key_change":
				p, err := chats[strField("chat_id")].PrepareConversationKeyChange(chatxdk.ConversationKeyChangeParams{
					ConversationID: strField("conversation_id"),
					MemberIDs:      strSlice("member_ids"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"request_body":             p.RequestBody,
					"conversation_key_b64":     base64.StdEncoding.EncodeToString(p.ConversationKey),
					"conversation_key_version": p.ConversationKeyVersion,
				}, nil
			case "encrypt_message":
				params := chatxdk.EncryptMessageParams{
					ConversationID:         strField("conversation_id"),
					Text:                   strField("text"),
					SenderID:               strField("sender_id"),
					ConversationKeyVersion: strField("conversation_key_version"),
				}
				if ckb64 := strField("conversation_key_b64"); ckb64 != "" {
					ck, err := decodeB64(ckb64)
					if err != nil {
						return nil, err
					}
					params.ConversationKey = ck
				}
				if rawAtt, ok := req["attachments"]; ok && string(rawAtt) != "null" {
					var atts []chatxdk.AttachmentDescriptor
					if err := json.Unmarshal(rawAtt, &atts); err != nil {
						return nil, err
					}
					params.Attachments = atts
				}
				p, err := chats[strField("chat_id")].EncryptMessage(params)
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody, "event_b64": p.EventB64}, nil
			case "encrypt_file":
				pt, err := decodeB64(strField("plaintext_b64"))
				if err != nil {
					return nil, err
				}
				ct, err := chats[strField("chat_id")].EncryptFile(chatxdk.EncryptFileParams{
					File:         pt,
					EventB64:     strField("event_b64"),
					MediaHashKey: strField("media_hash_key"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"ciphertext_b64": base64.StdEncoding.EncodeToString(ct)}, nil
			case "decrypt_file":
				ct, err := decodeB64(strField("ciphertext_b64"))
				if err != nil {
					return nil, err
				}
				var rawKeys map[string]string
				_ = json.Unmarshal(req["conversation_keys"], &rawKeys)
				ckm := make(map[string][]byte, len(rawKeys))
				for k, v := range rawKeys {
					b, err := decodeB64(v)
					if err != nil {
						return nil, err
					}
					ckm[k] = b
				}
				pt, err := chats[strField("chat_id")].DecryptFile(chatxdk.DecryptFileParams{
					Encrypted:        ct,
					EventB64:         strField("event_b64"),
					ConversationKeys: ckm,
					MediaHashKey:     strField("media_hash_key"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"plaintext_b64": base64.StdEncoding.EncodeToString(pt)}, nil
			case "encrypt_reply":
				p, err := chats[strField("chat_id")].EncryptReply(chatxdk.EncryptReplyParams{
					ConversationID: strField("conversation_id"),
					Text:           strField("text"),
					ReplyToEvent:   strField("reply_to_event"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "encrypt_reaction":
				c := chats[strField("chat_id")]
				rp := chatxdk.EncryptReactionParams{TargetEvent: strField("target_event"), Emoji: strField("emoji")}
				var (
					p   *chatxdk.SendPayload
					err error
				)
				if boolField("add", true) {
					p, err = c.EncryptAddReaction(rp)
				} else {
					p, err = c.EncryptRemoveReaction(rp)
				}
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "encrypt_edit":
				p, err := chats[strField("chat_id")].EncryptEdit(chatxdk.EncryptEditParams{
					TargetEvent: strField("target_event"),
					UpdatedText: strField("text"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_message_delete":
				p, err := chats[strField("chat_id")].PrepareMessageDelete(chatxdk.MessageDeleteParams{
					ConversationID: strField("conversation_id"),
					SequenceIDs:    strSlice("sequence_ids"),
					DeleteForAll:   boolField("delete_for_all", false),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_conversation_archive":
				p, err := chats[strField("chat_id")].PrepareConversationArchive(chatxdk.ConversationArchiveParams{
					ConversationID: strField("conversation_id"),
					Archived:       boolField("archived", true),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_message_ttl_change":
				p, err := chats[strField("chat_id")].PrepareMessageTtlChange(chatxdk.MessageTtlChangeParams{
					ConversationID: strField("conversation_id"),
					TTLMsec:        int64Field("ttl_msec"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_message_ttl_remove":
				p, err := chats[strField("chat_id")].PrepareMessageTtlRemove(chatxdk.MessageTtlRemoveParams{
					ConversationID: strField("conversation_id"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_screen_capture":
				p, err := chats[strField("chat_id")].PrepareScreenCapture(chatxdk.ScreenCaptureParams{
					ConversationID: strField("conversation_id"),
					Change:         chatxdk.ScreenCaptureChange(strField("change")),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_conversation_mute":
				p, err := chats[strField("chat_id")].PrepareConversationMute(chatxdk.ConversationMuteParams{
					ConversationID: strField("conversation_id"),
					Muted:          boolField("muted", true),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_mark_conversation_read":
				p, err := chats[strField("chat_id")].PrepareMarkConversationRead(chatxdk.MarkConversationReadParams{
					ConversationID:      strField("conversation_id"),
					SeenUntilSequenceID: strField("seen_until_sequence_id"),
					SenderID:            strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_conversation_delete":
				p, err := chats[strField("chat_id")].PrepareConversationDelete(chatxdk.ConversationDeleteParams{
					ConversationID: strField("conversation_id"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_create":
				p, err := chats[strField("chat_id")].PrepareGroupCreate(chatxdk.GroupCreateParams{
					ConversationID: strField("conversation_id"),
					MemberIDs:      strSlice("member_ids"),
					AdminIDs:       strSlice("admin_ids"),
					Title:          strField("title"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"request_body":             p.RequestBody,
					"conversation_key_b64":     base64.StdEncoding.EncodeToString(p.ConversationKey),
					"conversation_key_version": p.ConversationKeyVersion,
				}, nil
			case "prepare_group_title_change":
				params := chatxdk.GroupTitleChangeParams{
					ConversationID:         strField("conversation_id"),
					NewTitle:               strField("new_title"),
					SenderID:               strField("sender_id"),
					ConversationKeyVersion: strField("conversation_key_version"),
				}
				if ckb64 := strField("conversation_key_b64"); ckb64 != "" {
					ck, err := decodeB64(ckb64)
					if err != nil {
						return nil, err
					}
					params.ConversationKey = ck
				}
				p, err := chats[strField("chat_id")].PrepareGroupTitleChange(params)
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_description_change":
				params := chatxdk.GroupDescriptionChangeParams{
					ConversationID:         strField("conversation_id"),
					NewDescription:         strField("new_description"),
					SenderID:               strField("sender_id"),
					ConversationKeyVersion: strField("conversation_key_version"),
				}
				if ckb64 := strField("conversation_key_b64"); ckb64 != "" {
					ck, err := decodeB64(ckb64)
					if err != nil {
						return nil, err
					}
					params.ConversationKey = ck
				}
				p, err := chats[strField("chat_id")].PrepareGroupDescriptionChange(params)
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_admins_add":
				p, err := chats[strField("chat_id")].PrepareGroupAdminsAdd(chatxdk.GroupAdminsAddParams{
					ConversationID: strField("conversation_id"),
					UserIDs:        strSlice("user_ids"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_admins_remove":
				p, err := chats[strField("chat_id")].PrepareGroupAdminsRemove(chatxdk.GroupAdminsRemoveParams{
					ConversationID: strField("conversation_id"),
					UserIDs:        strSlice("user_ids"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_invite_enable":
				p, err := chats[strField("chat_id")].PrepareGroupInviteEnable(chatxdk.GroupInviteEnableParams{
					ConversationID: strField("conversation_id"),
					InviteURL:      strField("invite_url"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_invite_disable":
				p, err := chats[strField("chat_id")].PrepareGroupInviteDisable(chatxdk.GroupInviteDisableParams{
					ConversationID: strField("conversation_id"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "prepare_group_members_remove":
				p, err := chats[strField("chat_id")].PrepareGroupMembersRemove(chatxdk.GroupMembersRemoveParams{
					ConversationID:     strField("conversation_id"),
					UserIDs:            strSlice("user_ids"),
					RemainingMemberIDs: strSlice("remaining_member_ids"),
					Title:              strField("title"),
					Description:        strField("description"),
					SenderID:           strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"request_body":             p.RequestBody,
					"conversation_key_b64":     base64.StdEncoding.EncodeToString(p.ConversationKey),
					"conversation_key_version": p.ConversationKeyVersion,
				}, nil
			case "prepare_group_members_change":
				p, err := chats[strField("chat_id")].PrepareGroupMembersChange(chatxdk.GroupMembersChangeParams{
					ConversationID:          strField("conversation_id"),
					NewMemberIDs:            strSlice("new_member_ids"),
					CurrentMemberIDs:        strSlice("current_member_ids"),
					CurrentAdminIDs:         strSlice("current_admin_ids"),
					CurrentPendingMemberIDs: strSlice("current_pending_member_ids"),
					CurrentTitle:            strField("current_title"),
					CurrentDescription:      strField("current_description"),
					SenderID:                strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"request_body":             p.RequestBody,
					"conversation_key_b64":     base64.StdEncoding.EncodeToString(p.ConversationKey),
					"conversation_key_version": p.ConversationKeyVersion,
				}, nil
			case "prepare_group_leave":
				p, err := chats[strField("chat_id")].PrepareGroupLeave(chatxdk.GroupLeaveParams{
					ConversationID: strField("conversation_id"),
					SenderID:       strField("sender_id"),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"request_body": p.RequestBody}, nil
			case "decrypt_events":
				res, err := chats[strField("chat_id")].DecryptEvents(chatxdk.DecryptEventsParams{Events: strSlice("events")})
				if err != nil {
					return nil, err
				}
				keysB64 := make(map[string]string, len(res.ConversationKeys.Keys))
				for k, v := range res.ConversationKeys.Keys {
					keysB64[k] = base64.StdEncoding.EncodeToString(v)
				}
				evs := make([]map[string]any, 0, len(res.Events))
				for _, item := range res.Events {
					evs = append(evs, map[string]any{"event": item.Event.Raw(), "original_b64": item.OriginalB64})
				}
				return map[string]any{
					"events":                    evs,
					"conversation_keys":         map[string]any{"keys": keysB64},
					"unverified_key_changes":    res.UnverifiedKeyChanges,
					"undecryptable_key_changes": res.UndecryptableKeyChanges,
					"errors":                    res.Errors,
				}, nil
			case "decrypt_event_strict":
				fresh := chatxdk.New()
				defer fresh.Close()
				fresh.SetRejectUnverified(true)
				var rawKeys map[string]string
				_ = json.Unmarshal(req["conversation_keys"], &rawKeys)
				ckm := make(map[string][]byte, len(rawKeys))
				for k, v := range rawKeys {
					b, err := decodeB64(v)
					if err != nil {
						return nil, err
					}
					ckm[k] = b
				}
				_, err := fresh.DecryptEvent(chatxdk.DecryptEventParams{
					EventB64:         strField("event_b64"),
					ConversationKeys: ckm,
				})
				rejected := false
				errMsg := ""
				if err != nil {
					var xerr *chatxdk.Error
					if errors.As(err, &xerr) && xerr.Kind == chatxdk.ErrorKindVerification {
						rejected = true
						errMsg = xerr.Message
					} else {
						return nil, err
					}
				}
				return map[string]any{"rejected": rejected, "error": errMsg}, nil
			default:
				return nil, fmt.Errorf("unknown op: %s", op)
			}
		}

		res, err := handle()
		if err != nil {
			_ = enc.Encode(rpcResp{OK: false, Error: err.Error()})
		} else {
			_ = enc.Encode(rpcResp{OK: true, Result: res})
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "live-worker" {
		runLiveWorker()
		return
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "Usage: go_parity <write|verify> <path> | live-worker")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "write":
		writeBundle(os.Args[2])
	case "verify":
		verifyBundle(os.Args[2])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
