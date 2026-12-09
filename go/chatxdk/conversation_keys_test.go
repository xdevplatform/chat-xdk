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

func TestConversationKeysColdCacheHookAndRestID(t *testing.T) {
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
	if len(calls) != 1 || calls[0][0] != "100-200" || calls[0][1] != "" {
		t.Fatalf("expected REST id call [100-200, ''], got %#v", calls)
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
	if dec.Events[0].Event.AsMessage().ConversationID == nil || *dec.Events[0].Event.AsMessage().ConversationID != "100:200" {
		t.Fatalf("expected canonical conversation_id 100:200, got %v", dec.Events[0].Event.AsMessage().ConversationID)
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
	if len(calls) != 1 || calls[0][0] != "100-200" || calls[0][1] != kv {
		t.Fatalf("expected hook call [100-200, %s], got %#v", kv, calls)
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
	var recoveryCalls [][2]string
	alice.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		recoveryCalls = append(recoveryCalls, [2]string{conversationID, strings.Join(keyVersions, ",")})
		return []ConversationKeyRecord{latest}, nil
	})

	if _, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100:200",
		Problem:        SendProblemConversationKeyOutOfDate,
	}); err == nil {
		t.Fatalf("expected stale replay to fail RecoverSend")
	}

	recoveryCalls = nil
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
	if len(recoveryCalls) != 1 || recoveryCalls[0][0] != "100-200" || recoveryCalls[0][1] != "" {
		t.Fatalf("expected REST id call [100-200, ''] during recovery, got %#v", recoveryCalls)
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

	// Recover from connected_app_keys_changed refreshes the same public_key_version with a newly added connected app.
	appOwner := newIdentityParty(t, "9200", "1")
	bobWithApp := publicKeyMapFor(alice, bobV2)
	bobWithApp[bobV2.userID][0].ConnectedApps = []ConnectedApp{{
		ClientAppID:                "app-recover",
		OwnerID:                    appOwner.userID,
		PublicKeyVersion:           appOwner.signingKey.PublicKeyVersion,
		PublicKey:                  appOwner.signingKey.IdentityPublicKey,
		SigningPublicKey:           appOwner.signingKey.PublicKey,
		IdentityPublicKeySignature: appOwner.signingKey.IdentityPublicKeySignature,
	}}
	alice.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		return bobWithApp, nil
	})
	appRec, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100:200",
		Problem:        SendProblemConnectedAppKeysChanged,
	})
	if err != nil {
		t.Fatalf("RecoverSend(connected_app_keys_changed) failed: %v", err)
	}
	if appRec.Action != SendRecoveryActionRotateKey || appRec.KeyChange == nil {
		t.Fatalf("expected rotate_key with KeyChange, got %#v", appRec)
	}
	if len(appRec.KeyChange.ConnectedAppConversationKeys) != 1 || appRec.KeyChange.ConnectedAppConversationKeys[0].UserID != appOwner.userID {
		t.Fatalf("expected connected app copy for %s, got %#v", appOwner.userID, appRec.KeyChange.ConnectedAppConversationKeys)
	}
	unwrapped, err := appOwner.chat.DecryptConversationKey(appRec.KeyChange.ConnectedAppConversationKeys[0].EncryptedConversationKey)
	if err != nil {
		t.Fatalf("appOwner DecryptConversationKey failed: %v", err)
	}
	if string(unwrapped) != string(appRec.KeyChange.ConversationKey) {
		t.Fatalf("connected app unwrapped key did not match rotated key")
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

func TestConversationKeysGroupIDUnchangedInHook(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	groupRec, groupKv := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "g900")
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(bob)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	var calls [][2]string
	alice.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		calls = append(calls, [2]string{conversationID, strings.Join(keyVersions, ",")})
		return []ConversationKeyRecord{groupRec}, nil
	})

	// Cold-cache group reply passes "g900" unchanged to the hook.
	reply, err := alice.chat.EncryptReply(EncryptReplyParams{
		ConversationID:    "g900",
		Text:              "group reply",
		ReplyToSequenceID: "seq-1",
	})
	if err != nil {
		t.Fatalf("EncryptReply failed: %v", err)
	}
	if reply.ConversationKeyVersion != groupKv {
		t.Fatalf("expected version %q, got %q", groupKv, reply.ConversationKeyVersion)
	}
	if len(calls) != 1 || calls[0][0] != "g900" || calls[0][1] != "" {
		t.Fatalf("expected group id call [g900, ''], got %#v", calls)
	}

	// Cold-cache group metadata change passes "g900" unchanged.
	calls = nil
	alice.chat.SetCacheKeys(false)
	alice.chat.SetCacheKeys(true)
	title, err := alice.chat.PrepareGroupTitleChange(GroupTitleChangeParams{
		ConversationID: "g900",
		NewTitle:       "New Group Title",
	})
	if err != nil {
		t.Fatalf("PrepareGroupTitleChange failed: %v", err)
	}
	if title.EncryptedValue == "" {
		t.Fatalf("expected encrypted group title")
	}
	if len(calls) != 1 || calls[0][0] != "g900" || calls[0][1] != "" {
		t.Fatalf("expected group id call [g900, ''], got %#v", calls)
	}

	// Bob's cold decrypt of the group reply passes "g900" + groupKv unchanged.
	var bobCalls [][2]string
	if err := bob.chat.AddPublicKeys(publicKeyMapFor(alice, bob)); err != nil {
		t.Fatalf("bob AddPublicKeys failed: %v", err)
	}
	bob.chat.SetResolveConversationKeys(func(conversationID string, keyVersions []string) ([]ConversationKeyRecord, error) {
		bobCalls = append(bobCalls, [2]string{conversationID, strings.Join(keyVersions, ",")})
		return []ConversationKeyRecord{groupRec}, nil
	})
	dec, err := bob.chat.DecryptEvents(DecryptEventsParams{Events: []string{reply.EventB64}})
	if err != nil {
		t.Fatalf("bob DecryptEvents failed: %v", err)
	}
	if len(dec.Events) != 1 || dec.Events[0].Event.AsMessage() == nil || dec.Events[0].Event.AsMessage().ConversationID == nil || *dec.Events[0].Event.AsMessage().ConversationID != "g900" {
		t.Fatalf("unexpected group decrypt result: %#v", dec)
	}
	if len(bobCalls) != 1 || bobCalls[0][0] != "g900" || bobCalls[0][1] != groupKv {
		t.Fatalf("expected bob hook call [g900, %s], got %#v", groupKv, bobCalls)
	}
}

func TestConversationKeysSenderOverrideTargetEventAndIsolation(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	dmRec, dmKv := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "100:200")
	grpRec, _ := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "g900")

	// 1. Bare recipient id + explicit SenderID override (without SetIdentity) passes "100-200".
	exported, err := alice.chat.ExportKeys()
	if err != nil {
		t.Fatalf("ExportKeys failed: %v", err)
	}
	anon := New()
	defer anon.Close()
	if err := anon.ImportKeys(ImportKeysParams{Keys: exported, SigningKeyVersion: "1"}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := anon.AddPublicKeys(publicKeyMapFor(alice, bob)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	var anonCalls []string
	anon.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		anonCalls = append(anonCalls, convID)
		if convID == "100-200" {
			return []ConversationKeyRecord{dmRec}, nil
		}
		return nil, nil
	})
	sentOverride, err := anon.EncryptMessage(EncryptMessageParams{
		ConversationID: "200",
		Text:           "sender override",
		SenderID:       "100",
	})
	if err != nil {
		t.Fatalf("EncryptMessage with SenderID override failed: %v", err)
	}
	if sentOverride.ConversationKeyVersion != dmKv {
		t.Fatalf("expected version %q, got %q", dmKv, sentOverride.ConversationKeyVersion)
	}
	if len(anonCalls) != 1 || anonCalls[0] != "100-200" {
		t.Fatalf("expected [100-200], got %#v", anonCalls)
	}

	// 2. TargetEvent-only reaction & edit trigger cold-cache hook without ConversationID.
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(alice, bob)); err != nil {
		t.Fatalf("alice AddPublicKeys failed: %v", err)
	}
	var aliceCalls []string
	alice.chat.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		aliceCalls = append(aliceCalls, convID)
		if convID == "100-200" {
			return []ConversationKeyRecord{dmRec}, nil
		}
		if convID == "g900" {
			return []ConversationKeyRecord{grpRec}, nil
		}
		return nil, nil
	})
	grpMsg, err := alice.chat.EncryptMessage(EncryptMessageParams{ConversationID: "g900", Text: "group"})
	if err != nil {
		t.Fatalf("group EncryptMessage failed: %v", err)
	}

	deliveredTarget := delivered(t, sentOverride.EventB64, "2100000000000000001")

	aliceCalls = nil
	alice.chat.SetCacheKeys(false)
	alice.chat.SetCacheKeys(true)
	react, err := alice.chat.EncryptAddReaction(EncryptReactionParams{
		TargetEvent: deliveredTarget,
		Emoji:       "👍",
	})
	if err != nil {
		t.Fatalf("EncryptAddReaction by TargetEvent failed: %v", err)
	}
	if react.ConversationKeyVersion != dmKv || len(aliceCalls) != 1 || aliceCalls[0] != "100-200" {
		t.Fatalf("unexpected reaction result ver=%q calls=%#v", react.ConversationKeyVersion, aliceCalls)
	}

	aliceCalls = nil
	alice.chat.SetCacheKeys(false)
	alice.chat.SetCacheKeys(true)
	edit, err := alice.chat.EncryptEdit(EncryptEditParams{
		TargetEvent: deliveredTarget,
		UpdatedText: "edited",
	})
	if err != nil {
		t.Fatalf("EncryptEdit by TargetEvent failed: %v", err)
	}
	if edit.ConversationKeyVersion != dmKv || len(aliceCalls) != 1 || aliceCalls[0] != "100-200" {
		t.Fatalf("unexpected edit result ver=%q calls=%#v", edit.ConversationKeyVersion, aliceCalls)
	}

	// 3. Multi-conversation isolation: tampered g900 record must not poison 100-200.
	badGrp := grpRec
	badGrp.EncodedEvent = "AAAA"
	if err := bob.chat.AddPublicKeys(publicKeyMapFor(alice, bob)); err != nil {
		t.Fatalf("bob AddPublicKeys failed: %v", err)
	}
	bob.chat.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		if convID == "100-200" {
			return []ConversationKeyRecord{dmRec}, nil
		}
		if convID == "g900" {
			return []ConversationKeyRecord{badGrp}, nil
		}
		return nil, nil
	})
	dec, err := bob.chat.DecryptEvents(DecryptEventsParams{Events: []string{sentOverride.EventB64, grpMsg.EventB64}})
	if err != nil {
		t.Fatalf("bob DecryptEvents failed: %v", err)
	}
	if len(dec.Events) != 1 || dec.Events[0].Event.AsMessage() == nil || dec.Events[0].Event.AsMessage().ConversationID == nil || *dec.Events[0].Event.AsMessage().ConversationID != "100:200" {
		t.Fatalf("expected 100:200 message to decrypt despite bad g900 key: %#v", dec)
	}
	if _, ok := dec.Errors["1"]; !ok {
		t.Fatalf("expected error for index 1 (g900), got %#v", dec.Errors)
	}
}
