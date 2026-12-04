package chatxdk

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func newIdentityParty(t *testing.T, userID, keyVersion string) *signerParty {
	t.Helper()
	p := newSignerParty(t, userID)
	p.signingKey.PublicKeyVersion = keyVersion
	p.publicKey.PublicKeyVersion = keyVersion
	if err := p.chat.SetIdentity(SetIdentityParams{
		UserID:            userID,
		SigningKeyVersion: keyVersion,
	}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	return p
}

func keyRecordFrom(t *testing.T, signer *signerParty, members []*signerParty, conversationID string) (ConversationKeyRecord, string) {
	t.Helper()
	publicKeys := make([]PublicKeyInput, len(members))
	for i, m := range members {
		publicKeys[i] = m.publicKey
	}
	prepared, err := signer.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		ConversationID:    conversationID,
		PublicKeys:        publicKeys,
		SenderID:          signer.userID,
		SigningKeyVersion: signer.signingKey.PublicKeyVersion,
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	eventB64 := deliveredAction(t, prepared.ActionSignatures[0], signer.userID, conversationID, signerEnforcedSequence)
	return ConversationKeyRecord{
		KeyVersion:     prepared.ConversationKeyVersion,
		ConversationID: conversationID,
		EncodedEvent:   eventB64,
	}, prepared.ConversationKeyVersion
}

func publicKeyMapFor(parties ...*signerParty) map[string][]PublicKeyRecord {
	out := make(map[string][]PublicKeyRecord, len(parties))
	for _, p := range parties {
		out[p.userID] = []PublicKeyRecord{{
			PublicKeyVersion:           p.signingKey.PublicKeyVersion,
			PublicKey:                  p.signingKey.IdentityPublicKey,
			SigningPublicKey:           p.signingKey.PublicKey,
			IdentityPublicKeySignature: p.signingKey.IdentityPublicKeySignature,
		}}
	}
	return out
}

func TestConversationKeysColdCacheHookAndCanonicalID(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	bob.chat.SetCacheKeys(true)

	rec, kv := keyRecordFrom(t, alice, []*signerParty{alice, bob}, "100:200")
	if err := bob.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if err := bob.chat.AddConversationKeys([]ConversationKeyRecord{rec}); err != nil {
		t.Fatalf("AddConversationKeys failed: %v", err)
	}

	var calls [][2]string
	alice.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		return publicKeyMapFor(alice, bob), nil
	})
	alice.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		calls = append(calls, [2]string{conversationID, strings.Join(keyVersions, ",")})
		return []ConversationKeyRecord{rec}, nil
	})

	enc, err := alice.chat.EncryptMessage(EncryptMessageParams{
		Text:           "hello from cold cache",
		ConversationID: "100:200",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if enc.ConversationKeyVersion != kv {
		t.Fatalf("expected version %q, got %q", kv, enc.ConversationKeyVersion)
	}
	if len(calls) != 1 || calls[0][0] != "100:200" || calls[0][1] != "" {
		t.Fatalf("expected canonical id call [100:200, ''], got %#v", calls)
	}

	if _, err := alice.chat.EncryptMessage(EncryptMessageParams{
		Text:           "second message hits cache",
		ConversationID: "100:200",
	}); err != nil {
		t.Fatalf("second EncryptMessage failed: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected second send to hit cache, got %d calls", len(calls))
	}

	dec, err := bob.chat.DecryptEvents(DecryptEventsParams{
		Events: []string{enc.EventB64},
	})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(dec.Events) != 1 || dec.Events[0].Event.AsMessage() == nil || dec.Events[0].Event.AsMessage().Text() != "hello from cold cache" {
		t.Fatalf("unexpected decrypted result %#v", dec)
	}
}

func TestDecryptEventsAutoFetchesMissingConversationKeys(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")

	rec, kv := keyRecordFrom(t, alice, []*signerParty{alice, bob}, "100:200")
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if err := alice.chat.AddConversationKeys([]ConversationKeyRecord{rec}); err != nil {
		t.Fatalf("AddConversationKeys failed: %v", err)
	}
	enc, err := alice.chat.EncryptMessage(EncryptMessageParams{
		Text:           "need key for decrypt",
		ConversationID: "100:200",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}

	var calls [][2]string
	bob.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		return publicKeyMapFor(alice, bob), nil
	})
	bob.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		calls = append(calls, [2]string{conversationID, strings.Join(keyVersions, ",")})
		return []ConversationKeyRecord{rec}, nil
	})

	res, err := bob.chat.DecryptEvents(DecryptEventsParams{Events: []string{enc.EventB64}})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Event.AsMessage() == nil || res.Events[0].Event.AsMessage().Text() != "need key for decrypt" {
		t.Fatalf("unexpected decrypt result: %#v", res)
	}
	if len(calls) != 1 || calls[0][0] != "100:200" || calls[0][1] != kv {
		t.Fatalf("expected hook call [100:200, %s], got %#v", kv, calls)
	}
}

func TestConversationKeysRejectsTamperedEvent(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	bob.chat.SetCacheKeys(true)
	if err := bob.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	rec, kv := keyRecordFrom(t, alice, []*signerParty{alice, bob}, "100:200")
	raw, err := base64.StdEncoding.DecodeString(rec.EncodedEvent)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	tampered := ConversationKeyRecord{
		KeyVersion:     kv,
		ConversationID: "100:200",
		EncodedEvent:   base64.StdEncoding.EncodeToString(raw),
	}

	if err := bob.chat.AddConversationKeys([]ConversationKeyRecord{tampered}); err == nil {
		t.Fatalf("expected AddConversationKeys to reject tampered event")
	}
	if _, err := bob.chat.EncryptMessage(EncryptMessageParams{
		Text:           "should not use tampered key",
		ConversationID: "100:200",
	}); err == nil {
		t.Fatalf("expected tampered key not to be cached")
	}
}

func TestRecoverSendConversationKeyOutOfDateAndDowngradeRejected(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	alice.chat.SetCacheKeys(true)

	rec1, kv1 := keyRecordFrom(t, alice, []*signerParty{alice, bob}, "100:200")
	time.Sleep(2 * time.Millisecond)
	rec2, kv2 := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "100:200")
	if kv1 == kv2 {
		t.Fatalf("expected distinct versions, got %q", kv1)
	}
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(alice, bob)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if err := alice.chat.AddConversationKeys([]ConversationKeyRecord{rec1}); err != nil {
		t.Fatalf("AddConversationKeys(rec1) failed: %v", err)
	}

	latest := rec1
	alice.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		return []ConversationKeyRecord{latest}, nil
	})

	if _, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100:200",
		Problem:        SendProblemConversationKeyOutOfDate,
	}); err == nil {
		t.Fatalf("expected stale replay to fail RecoverSend")
	}

	latest = rec2
	rec, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100:200",
		Problem:        SendProblemConversationKeyOutOfDate,
	})
	if err != nil {
		t.Fatalf("RecoverSend failed: %v", err)
	}
	if rec.Action != SendRecoveryActionReencrypt || rec.ConversationKeyVersion != kv2 || rec.KeyChange != nil {
		t.Fatalf("unexpected recovery: %#v", rec)
	}
	enc, err := alice.chat.EncryptMessage(EncryptMessageParams{
		Text:           "re-encrypted with latest",
		ConversationID: "100:200",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if enc.ConversationKeyVersion != kv2 {
		t.Fatalf("expected version %q, got %q", kv2, enc.ConversationKeyVersion)
	}
}

func TestRecoverSendRecipientKeyChanged(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bobV1 := newIdentityParty(t, "200", "1")
	bobV2 := newIdentityParty(t, "200", "2")
	alice.chat.SetCacheKeys(true)

	rec1, _ := keyRecordFrom(t, alice, []*signerParty{alice, bobV1}, "100:200")
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(alice, bobV1)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if err := alice.chat.AddConversationKeys([]ConversationKeyRecord{rec1}); err != nil {
		t.Fatalf("AddConversationKeys failed: %v", err)
	}

	pkCalls := 0
	alice.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		pkCalls++
		return publicKeyMapFor(alice, bobV2), nil
	})

	rec, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100:200",
		Problem:        SendProblemRecipientKeyChanged,
		MemberIDs:      []string{"100", "200"},
	})
	if err != nil {
		t.Fatalf("RecoverSend(recipient_key_changed) failed: %v", err)
	}
	if rec.Action != SendRecoveryActionRotateKey || rec.KeyChange == nil {
		t.Fatalf("expected rotate_key with KeyChange, got %#v", rec)
	}
	if pkCalls != 1 {
		t.Fatalf("expected 1 public-key hook call, got %d", pkCalls)
	}
	enc, err := alice.chat.EncryptMessage(EncryptMessageParams{
		Text:           "after rotation",
		ConversationID: "100:200",
	})
	if err != nil {
		t.Fatalf("EncryptMessage after rotation failed: %v", err)
	}
	if enc.ConversationKeyVersion != rec.ConversationKeyVersion {
		t.Fatalf("expected rotated version %q, got %q", rec.ConversationKeyVersion, enc.ConversationKeyVersion)
	}

	bobV2.chat.SetCacheKeys(true)
	if err := bobV2.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("bobV2 AddPublicKeys failed: %v", err)
	}
	changeEvent := deliveredAction(t, rec.KeyChange.ActionSignatures[0], alice.userID, "100:200", signerEnforcedSequence)
	res, err := bobV2.chat.DecryptEvents(DecryptEventsParams{Events: []string{changeEvent, enc.EventB64}})
	if err != nil {
		t.Fatalf("bobV2 DecryptEvents failed: %v", err)
	}
	if len(res.Events) != 2 || res.Events[1].Event.AsMessage() == nil || res.Events[1].Event.AsMessage().Text() != "after rotation" {
		t.Fatalf("unexpected bobV2 decrypt result: %#v", res)
	}

	// Hook error propagates on cold cache.
	charlie := newIdentityParty(t, "300", "1")
	boom := errors.New("network boom")
	charlie.chat.SetResolveConversationKeys(func(string, []string) ([]ConversationKeyRecord, error) {
		return nil, boom
	})
	if _, err := charlie.chat.EncryptMessage(EncryptMessageParams{
		Text:           "fail",
		ConversationID: "100:300",
	}); !errors.Is(err, boom) {
		t.Fatalf("expected hook error %v, got %v", boom, err)
	}
}
