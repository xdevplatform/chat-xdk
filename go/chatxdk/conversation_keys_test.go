package chatxdk

import (
	"encoding/base64"
	"errors"
	"fmt"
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
		ConversationID: strings.ReplaceAll(conversationID, ":", "-"),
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

func TestConversationKeysHappyPathAndColdCacheHook(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	bob.chat.SetCacheKeys(true)
	rec, ver := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "100:200")

	alice.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		return publicKeyMapFor(bob), nil
	})
	var calls [][2]string
	alice.chat.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		calls = append(calls, [2]string{convID, strings.Join(versions, ",")})
		return []ConversationKeyRecord{rec}, nil
	})

	sent1, err := alice.chat.EncryptMessage(EncryptMessageParams{
		ConversationID: "100:200",
		Text:           "hello from go",
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	if sent1.ConversationKeyVersion != ver {
		t.Fatalf("got version %q, want %q", sent1.ConversationKeyVersion, ver)
	}
	if len(calls) != 1 || calls[0][0] != "100-200" || calls[0][1] != "" {
		t.Fatalf("unexpected hook calls: %#v", calls)
	}

	sent2, err := alice.chat.EncryptMessage(EncryptMessageParams{
		ConversationID: "100-200",
		Text:           "cached",
	})
	if err != nil {
		t.Fatalf("second EncryptMessage failed: %v", err)
	}
	if sent2.ConversationKeyVersion != ver || len(calls) != 1 {
		t.Fatalf("expected cache hit; calls=%d", len(calls))
	}

	if err := bob.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	dec, err := bob.chat.DecryptEvents(DecryptEventsParams{Events: []string{sent1.EventB64}})
	if err != nil {
		t.Fatalf("DecryptEvents failed: %v", err)
	}
	if len(dec.Errors) != 0 || len(dec.Events) != 1 {
		t.Fatalf("unexpected decrypt result: errors=%v events=%d", dec.Errors, len(dec.Events))
	}
}

func TestConversationKeysChunkingAnd200WithErrors(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	var batches [][]string
	alice.chat.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		if convID != "100-200" {
			t.Fatalf("expected REST id 100-200, got %q", convID)
		}
		batches = append(batches, append([]string(nil), versions...))
		return nil, nil
	})

	versions := make([]string, 22)
	for i := range versions {
		versions[i] = fmt.Sprintf("%d", 1001+i)
	}
	res, err := alice.chat.RefreshConversationKeys("100:200", versions)
	if err != nil {
		t.Fatalf("RefreshConversationKeys failed: %v", err)
	}
	if len(res.Errors) != 0 || res.ConversationKeys.LatestVersion != nil {
		t.Fatalf("expected empty result, got %#v", res)
	}
	if len(batches) != 2 || len(batches[0]) != 20 || len(batches[1]) != 2 {
		t.Fatalf("expected 20 + 2 chunks, got %#v", batches)
	}

	if _, err := alice.chat.RefreshConversationKeys("100-200", []string{"0"}); err == nil {
		t.Fatalf("expected invalid version error")
	}

	// Raw 200-with-errors envelope omitting data.
	emptyRes, err := alice.chat.AddConversationKeysJSON([]byte(`{"errors":[{"type":"https://api.x.com/2/problems/resource-not-found"}]}`))
	if err != nil {
		t.Fatalf("AddConversationKeysJSON failed: %v", err)
	}
	if len(emptyRes.Errors) != 0 || emptyRes.ConversationKeys.LatestVersion != nil {
		t.Fatalf("expected empty 200-with-errors result, got %#v", emptyRes)
	}
}

func TestConversationKeysRejectsTamperedOrMismatchedEvent(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bob := newIdentityParty(t, "200", "1")
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(bob)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	rec, _ := keyRecordFrom(t, bob, []*signerParty{alice, bob}, "100:200")

	raw, err := base64.StdEncoding.DecodeString(rec.EncodedEvent)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	raw[len(raw)-5] ^= 0xff
	tampered := rec
	tampered.EncodedEvent = base64.StdEncoding.EncodeToString(raw)

	wrongVer := rec
	wrongVer.KeyVersion = "999999"

	wrongConv := rec
	wrongConv.ConversationID = "100-300"

	added, err := alice.chat.AddConversationKeys([]ConversationKeyRecord{tampered, wrongVer, wrongConv})
	if err != nil {
		t.Fatalf("AddConversationKeys failed: %v", err)
	}
	if len(added.Errors) != 3 || added.ConversationKeys.LatestVersion != nil {
		t.Fatalf("expected 3 rejected records and no stored key, got %#v", added)
	}
	_, err = alice.chat.EncryptMessage(EncryptMessageParams{ConversationID: "100-200", Text: "blocked"})
	var sdkErr *Error
	if !errors.As(err, &sdkErr) || sdkErr.Kind != ErrorKindInvalidState {
		t.Fatalf("expected InvalidState error, got %v", err)
	}
}

func TestRecoverSendBothProblemsAndDecryptMissingKeyHook(t *testing.T) {
	alice := newIdentityParty(t, "100", "1")
	bobV1 := newIdentityParty(t, "200", "1")
	bobV2 := newIdentityParty(t, "200", "2")
	if err := alice.chat.AddPublicKeys(publicKeyMapFor(bobV1)); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	rec1, _ := keyRecordFrom(t, bobV1, []*signerParty{alice, bobV1}, "100:200")
	time.Sleep(5 * time.Millisecond)
	rec2, ver2 := keyRecordFrom(t, bobV1, []*signerParty{alice, bobV1}, "100:200")

	if _, err := alice.chat.AddConversationKeys([]ConversationKeyRecord{rec1}); err != nil {
		t.Fatalf("AddConversationKeys failed: %v", err)
	}
	alice.chat.SetResolveConversationKeys(func(_ string, _ []string) ([]ConversationKeyRecord, error) {
		return []ConversationKeyRecord{rec2}, nil
	})

	recov1, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID: "100-200",
		Problem:        "https://api.x.com/2/problems/conversation-key-out-of-date",
	})
	if err != nil {
		t.Fatalf("RecoverSend out-of-date failed: %v", err)
	}
	if recov1.Action != SendRecoveryActionReencrypt || recov1.ConversationKeyVersion != ver2 {
		t.Fatalf("unexpected recovery1: %#v", recov1)
	}

	retried, err := alice.chat.EncryptMessage(EncryptMessageParams{ConversationID: "100-200", Text: "retried"})
	if err != nil || retried.ConversationKeyVersion != ver2 {
		t.Fatalf("expected retried send on %s, got %v / %v", ver2, retried, err)
	}

	// Recipient rotated to v2 -> recipient-key-changed.
	alice.chat.SetResolvePublicKeys(func(_ []string) (map[string][]PublicKeyRecord, error) {
		return publicKeyMapFor(alice, bobV2), nil
	})
	recov2, err := alice.chat.RecoverSend(RecoverSendParams{
		ConversationID:         "100-200",
		Problem:                "https://api.x.com/2/problems/recipient-key-changed",
		ConversationKeyVersion: "9000000000002",
	})
	if err != nil {
		t.Fatalf("RecoverSend recipient-key-changed failed: %v", err)
	}
	if recov2.Action != SendRecoveryActionRotateKey || recov2.KeyChange == nil || len(recov2.KeyChange.ConversationKey) != 32 {
		t.Fatalf("unexpected recovery2: %#v", recov2)
	}

	after, err := alice.chat.EncryptMessage(EncryptMessageParams{ConversationID: "100-200", Text: "after rotate"})
	if err != nil || after.ConversationKeyVersion != "9000000000002" {
		t.Fatalf("expected send under rotated key, got %v / %v", after, err)
	}

	// Bob v2 decrypts via DecryptEvents + resolveConversationKeys hook.
	if err := bobV2.chat.AddPublicKeys(publicKeyMapFor(alice)); err != nil {
		t.Fatalf("bob AddPublicKeys failed: %v", err)
	}
	kcEvent := deliveredAction(t, recov2.KeyChange.ActionSignatures[0], "100", "100:200", signerEnforcedSequence)
	bobV2.chat.SetResolveConversationKeys(func(convID string, versions []string) ([]ConversationKeyRecord, error) {
		if len(versions) == 1 && versions[0] == "9000000000002" {
			return []ConversationKeyRecord{{
				KeyVersion:     "9000000000002",
				ConversationID: convID,
				EncodedEvent:   kcEvent,
			}}, nil
		}
		return nil, nil
	})
	dec, err := bobV2.chat.DecryptEvents(DecryptEventsParams{Events: []string{after.EventB64}})
	if err != nil {
		t.Fatalf("bob DecryptEvents failed: %v", err)
	}
	if len(dec.Errors) != 0 || len(dec.Events) != 1 {
		t.Fatalf("unexpected bob decrypt result: errors=%v events=%d", dec.Errors, len(dec.Events))
	}
}
