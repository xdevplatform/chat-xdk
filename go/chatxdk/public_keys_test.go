package chatxdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

// Other users' public keys: the signing keys a batch reports missing, the
// records AddPublicKeys stores, the keys prepare calls read from the store,
// and the hook that fetches what is missing.

// publicKeyRecordOf is the record the X API returns for party's keys.
func publicKeyRecordOf(party *signerParty) PublicKeyRecord {
	return PublicKeyRecord{
		PublicKeyVersion:           signerKeyVersion,
		PublicKey:                  party.signingKey.IdentityPublicKey,
		SigningPublicKey:           party.signingKey.PublicKey,
		IdentityPublicKeySignature: party.signingKey.IdentityPublicKeySignature,
	}
}

// apiPublicKeys is the data of the body GET /2/users/{id}/public_keys
// returns for party's keys, read as a caller reads it. The body writes the
// key version as version, a JSON string or number, and carries a field the
// SDK does not read.
func apiPublicKeys(t *testing.T, party *signerParty, version string) []PublicKeyRecord {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"data": []map[string]any{{
			"public_key_version":            json.RawMessage(version),
			"public_key":                    party.signingKey.IdentityPublicKey,
			"signing_public_key":            party.signingKey.PublicKey,
			"identity_public_key_signature": party.signingKey.IdentityPublicKeySignature,
			"juicebox_config":               map[string]any{"realms": []any{}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var response struct {
		Data []PublicKeyRecord `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	return response.Data
}

// publicKeyDirectory holds users' public-key records by user id. Its resolve
// method is a SetResolvePublicKeys hook that answers from them and keeps the
// user ids of each call it gets.
type publicKeyDirectory struct {
	records map[string][]PublicKeyRecord
	calls   [][]string
}

func newPublicKeyDirectory(parties ...*signerParty) *publicKeyDirectory {
	records := make(map[string][]PublicKeyRecord, len(parties))
	for _, party := range parties {
		records[party.userID] = []PublicKeyRecord{publicKeyRecordOf(party)}
	}
	return &publicKeyDirectory{records: records}
}

func (d *publicKeyDirectory) resolve(userIDs []string) (map[string][]PublicKeyRecord, error) {
	d.calls = append(d.calls, append([]string(nil), userIDs...))
	found := make(map[string][]PublicKeyRecord)
	for _, userID := range userIDs {
		if records, ok := d.records[userID]; ok {
			found[userID] = records
		}
	}
	return found, nil
}

// recipientsOf is the users a prepared change encrypted its key to, sorted.
func recipientsOf(prepared *PreparedConversationChange) []string {
	userIDs := make([]string, len(prepared.ConversationParticipantKeys))
	for i, key := range prepared.ConversationParticipantKeys {
		userIDs[i] = key.UserID
	}
	sort.Strings(userIDs)
	return userIDs
}

// keylessPrepare is a prepare call that passes no public keys, as user 5001
// makes it, with the users it encrypts its key to in the order the call
// names them.
type keylessPrepare struct {
	name       string
	recipients []string
	prepare    func(chat *Chat) (*PreparedConversationChange, error)
}

// keylessPrepares is each call that makes a conversation key, passing no
// public keys: a group of 5001 and 5002 is created, 5004 is added to it and
// removed from it, its key is rotated, and 5001 starts a one-to-one with
// 5002, named by the other user's id.
func keylessPrepares() []keylessPrepare {
	return []keylessPrepare{
		{"group create", []string{"5001", "5002"}, func(chat *Chat) (*PreparedConversationChange, error) {
			return chat.PrepareGroupCreate(GroupCreateParams{
				ConversationID: signerGroup,
				MemberIDs:      []string{"5001", "5002"},
				AdminIDs:       []string{"5001"},
			})
		}},
		{"members change", []string{"5001", "5002", "5004"}, func(chat *Chat) (*PreparedConversationChange, error) {
			return chat.PrepareGroupMembersChange(GroupMembersChangeParams{
				ConversationID:   signerGroup,
				NewMemberIDs:     []string{"5004"},
				CurrentMemberIDs: []string{"5001", "5002"},
				CurrentAdminIDs:  []string{"5001"},
			})
		}},
		{"members remove", []string{"5001", "5002"}, func(chat *Chat) (*PreparedConversationChange, error) {
			return chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
				ConversationID:     signerGroup,
				UserIDs:            []string{"5004"},
				RemainingMemberIDs: []string{"5001", "5002"},
			})
		}},
		{"key change", []string{"5001", "5002"}, func(chat *Chat) (*PreparedConversationChange, error) {
			return chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
				ConversationID: signerGroup,
				MemberIDs:      []string{"5001", "5002"},
			})
		}},
		{"one-to-one key change", []string{"5001", "5002"}, func(chat *Chat) (*PreparedConversationChange, error) {
			return chat.PrepareConversationKeyChange(ConversationKeyChangeParams{ConversationID: "5002"})
		}},
	}
}

// assertEncryptedTo checks that prepared encrypted its key to recipients
// alone, and that member, one of them, decrypts the key it holds for it.
func assertEncryptedTo(t *testing.T, what string, prepared *PreparedConversationChange, recipients []string, member *signerParty) {
	t.Helper()
	assertEqual(t, what+" recipients", recipientsOf(prepared), recipients)
	for _, key := range prepared.ConversationParticipantKeys {
		if key.UserID != member.userID {
			continue
		}
		decrypted, err := member.chat.DecryptConversationKey(key.EncryptedConversationKey)
		if err != nil {
			t.Fatalf("%s: DecryptConversationKey failed: %v", what, err)
		}
		if !bytes.Equal(decrypted, prepared.ConversationKey) {
			t.Errorf("%s: user %s decrypted another key than the call made", what, member.userID)
		}
	}
}

// groupOfTwo is the params of a create of the group for 5001 and 5002 that
// passes no public keys.
func groupOfTwo() GroupCreateParams {
	return GroupCreateParams{
		ConversationID: signerGroup,
		MemberIDs:      []string{"5001", "5002"},
		AdminIDs:       []string{"5001"},
	}
}

func TestDecryptEventsReportsTheSigningKeysItLacked(t *testing.T) {
	page := newSignerPage(t)
	bot := page.bot.chat

	// With no signing keys, the result names the key each event needed.
	result := page.decrypt(t, page.events)
	if len(result.Events) != 0 {
		t.Errorf("expected no decrypted events, got %d", len(result.Events))
	}
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{
		"0": {UserID: "5001", PublicKeyVersion: signerKeyVersion},
		"1": {UserID: "5002", PublicKeyVersion: signerKeyVersion},
	})

	// The users to fetch keys for come in batch order, and are not asked for
	// again at once.
	missing, err := bot.MissingPublicKeys(result)
	if err != nil {
		t.Fatalf("MissingPublicKeys failed: %v", err)
	}
	assertEqual(t, "missing public keys", missing, []string{"5001", "5002"})
	missing, err = bot.MissingPublicKeys(result)
	if err != nil {
		t.Fatalf("MissingPublicKeys failed: %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("expected no user to be asked for again, got %v", missing)
	}

	// With the member's keys given, only the admin's is missing.
	result = page.decrypt(t, page.events, page.member)
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{
		"0": {UserID: "5001", PublicKeyVersion: signerKeyVersion},
	})

	// A result that lacked no key names no user.
	result = page.decrypt(t, page.events, page.member, page.admin)
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{})
	missing, err = bot.MissingPublicKeys(result)
	if err != nil {
		t.Fatalf("MissingPublicKeys failed: %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("expected no missing public keys, got %v", missing)
	}
}

func TestPublicKeyRecordReadsTheAPIsJSON(t *testing.T) {
	admin := newSignerParty(t, "5001")
	want := []PublicKeyRecord{publicKeyRecordOf(admin)}

	// The key version is read whether the body writes it as a string or as
	// a number, and a field the SDK does not read is ignored.
	assertEqual(t, "record", apiPublicKeys(t, admin, `"1"`), want)
	assertEqual(t, "record with a numeric key version", apiPublicKeys(t, admin, `1`), want)

	// A field that is null or absent is empty.
	var record PublicKeyRecord
	if err := json.Unmarshal([]byte(`{"public_key_version":null,"public_key":"abc"}`), &record); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	assertEqual(t, "partial record", record, PublicKeyRecord{PublicKey: "abc"})

	// A key version that is neither a string nor a number is an error.
	if err := json.Unmarshal([]byte(`{"public_key_version":true}`), &record); err == nil {
		t.Error("expected a boolean key version to fail")
	}

	// A record is written under the names the API uses.
	written, err := json.Marshal(PublicKeyRecord{
		PublicKeyVersion:           "1",
		PublicKey:                  "identity",
		SigningPublicKey:           "signing",
		IdentityPublicKeySignature: "binding",
	})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	assertEqual(t, "written record", string(written),
		`{"public_key_version":"1","public_key":"identity","signing_public_key":"signing","identity_public_key_signature":"binding"}`)
}

func TestAddPublicKeysStoresTheRecordsTheAPIReturns(t *testing.T) {
	page := newSignerPage(t)
	bot := page.bot.chat

	// Nothing, and a user whose lookup found nothing, add no key.
	if err := bot.AddPublicKeys(nil); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if err := bot.AddPublicKeys(map[string][]PublicKeyRecord{"5001": nil, "5002": {}}); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	// A record without its signing key is left out.
	partial := publicKeyRecordOf(page.admin)
	partial.SigningPublicKey = ""
	if err := bot.AddPublicKeys(map[string][]PublicKeyRecord{"5001": {partial}}); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	if result := page.decrypt(t, page.events); len(result.Events) != 0 {
		t.Fatalf("expected no decrypted events, got %d", len(result.Events))
	}

	// The records as the API returns them make the page decrypt with no
	// signing keys passed.
	err := bot.AddPublicKeys(map[string][]PublicKeyRecord{
		"5001": apiPublicKeys(t, page.admin, `"1"`),
		"5002": apiPublicKeys(t, page.member, `1`),
	})
	if err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}
	result := page.decrypt(t, page.events)
	if len(result.Errors) != 0 {
		t.Fatalf("expected no errors, got %v", result.Errors)
	}
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{})
	assertEqual(t, "unverified key changes", result.UnverifiedKeyChanges, map[string]UnverifiedKeyChange{})
	if len(result.Events) != 2 || result.Events[0].Event.Type != "KeyChange" {
		t.Fatalf("expected a key change and a message, got %+v", result.Events)
	}
	assertEqual(t, "messages", messageTexts(result), []string{"hello group"})
}

func TestDecryptEventsFetchesMissingKeysThroughTheHook(t *testing.T) {
	page := newSignerPage(t)
	bot := page.bot
	if err := bot.chat.SetIdentity(SetIdentityParams{UserID: bot.userID, SigningKeyVersion: signerKeyVersion}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	directory := newPublicKeyDirectory(page.admin, page.member)
	bot.chat.SetResolvePublicKeys(directory.resolve)

	// The hook is asked once for the two users whose keys the page needs,
	// and the page then decrypts.
	result := page.decrypt(t, page.events)
	if len(result.Errors) != 0 {
		t.Fatalf("expected no errors, got %v", result.Errors)
	}
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{})
	if len(result.Events) != 2 || result.Events[0].Event.Type != "KeyChange" {
		t.Fatalf("expected a key change and a message, got %+v", result.Events)
	}
	assertEqual(t, "messages", messageTexts(result), []string{"hello group"})
	assertEqual(t, "hook calls", directory.calls, [][]string{{"5001", "5002"}})

	// Setting the hook turned the key cache on: a send that passes no key
	// finds the key of the verified key change.
	assertSendsUnder(t, bot, page.change.version)

	// The keys are stored: the next batch needs no lookup.
	result = page.decrypt(t, page.events)
	assertEqual(t, "messages", messageTexts(result), []string{"hello group"})
	if len(directory.calls) != 1 {
		t.Errorf("expected no further hook call, got %v", directory.calls)
	}

	// Removing the hook leaves the key cache on.
	bot.chat.SetResolvePublicKeys(nil)
	assertSendsUnder(t, bot, page.change.version)
}

func TestDecryptEventsDoesNotCallTheHookForKeysPassedOrNotFound(t *testing.T) {
	page := newSignerPage(t)
	// The hook knows the admin alone.
	directory := newPublicKeyDirectory(page.admin)
	page.bot.chat.SetResolvePublicKeys(directory.resolve)

	// Signing keys that are passed are what the call verifies with.
	result := page.decrypt(t, page.events, page.member)
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{
		"0": {UserID: "5001", PublicKeyVersion: signerKeyVersion},
	})
	if len(directory.calls) != 0 {
		t.Fatalf("expected no hook call, got %v", directory.calls)
	}

	// The member's keys are not found: the result says so, and the next
	// call does not ask again.
	result = page.decrypt(t, page.events)
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{
		"1": {UserID: "5002", PublicKeyVersion: signerKeyVersion},
	})
	if len(result.Events) != 1 || result.Events[0].Event.Type != "KeyChange" {
		t.Errorf("expected the key change alone, got %+v", result.Events)
	}
	assertEqual(t, "hook calls", directory.calls, [][]string{{"5001", "5002"}})
	result = page.decrypt(t, page.events)
	assertEqual(t, "missing signing keys", result.MissingSigningKeys, map[string]MissingSigningKey{
		"1": {UserID: "5002", PublicKeyVersion: signerKeyVersion},
	})
	if len(directory.calls) != 1 {
		t.Errorf("expected no further hook call, got %v", directory.calls)
	}
}

func TestDecryptEventsReturnsTheErrorOfTheHook(t *testing.T) {
	page := newSignerPage(t)
	failure := errors.New("public keys lookup failed")
	page.bot.chat.SetResolvePublicKeys(func([]string) (map[string][]PublicKeyRecord, error) {
		return nil, failure
	})

	_, err := page.bot.chat.DecryptEvents(DecryptEventsParams{Events: page.events})
	if !errors.Is(err, failure) {
		t.Fatalf("expected the hook's error, got %v", err)
	}

	// With the hook removed, the call reports the keys it lacked.
	page.bot.chat.SetResolvePublicKeys(nil)
	result := page.decrypt(t, page.events)
	if len(result.MissingSigningKeys) != 2 {
		t.Errorf("expected two missing signing keys, got %v", result.MissingSigningKeys)
	}
}

func TestPrepareCallsEncryptToStoredPublicKeys(t *testing.T) {
	admin := newSessionParty(t, "5001")
	member := newSignerParty(t, "5002")
	joiner := newSignerParty(t, "5004")
	if err := admin.chat.AddPublicKeys(newPublicKeyDirectory(admin, member, joiner).records); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	for _, call := range keylessPrepares() {
		prepared, err := call.prepare(admin.chat)
		if err != nil {
			t.Fatalf("%s failed: %v", call.name, err)
		}
		assertEncryptedTo(t, call.name, prepared, call.recipients, member)
		if call.name == "one-to-one key change" && prepared.ConversationID != "5001:5002" {
			t.Errorf("unexpected one-to-one conversation id %q", prepared.ConversationID)
		}
	}
}

func TestPrepareCallsNameTheUsersWithoutStoredPublicKeys(t *testing.T) {
	admin := newSessionParty(t, "5001")
	if err := admin.chat.AddPublicKeys(newPublicKeyDirectory(admin).records); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	_, err := admin.chat.PrepareGroupCreate(groupOfTwo())
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
		t.Fatalf("expected an invalid-input error, got %v", err)
	}
	assertContains(t, "error", chatErr.Message, "no public keys are stored for user(s) 5002")

	// The call names that user to look up, once.
	missing, err := admin.chat.missingPublicKeysFor(callGroupCreate, groupOfTwo())
	if err != nil {
		t.Fatalf("missingPublicKeysFor failed: %v", err)
	}
	assertEqual(t, "missing public keys", missing, []string{"5002"})
	missing, err = admin.chat.missingPublicKeysFor(callGroupCreate, groupOfTwo())
	if err != nil {
		t.Fatalf("missingPublicKeysFor failed: %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("expected no user to be asked for again, got %v", missing)
	}

	// A call the native side does not know is an error.
	_, err = admin.chat.missingPublicKeysFor("group_leave", groupOfTwo())
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
		t.Errorf("expected an invalid-input error, got %v", err)
	}

	// Without members to read keys for, a call reports its empty public
	// keys as it does with nothing stored.
	_, err = admin.chat.PrepareGroupMembersRemove(GroupMembersRemoveParams{
		ConversationID: signerGroup,
		UserIDs:        []string{"5004"},
	})
	if err == nil {
		t.Fatal("expected a removal with no public keys and no remaining members to fail")
	}
	assertContains(t, "error", err.Error(), "public_keys is empty: pass the public keys of the remaining members")
	_, err = admin.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{ConversationID: signerGroup})
	if err == nil {
		t.Fatal("expected a key change with no public keys and no members to fail")
	}
	assertContains(t, "error", err.Error(), "public_keys must not be empty")
}

func TestPrepareCallsFetchPublicKeysThroughTheHook(t *testing.T) {
	member := newSignerParty(t, "5002")
	joiner := newSignerParty(t, "5004")

	for _, call := range keylessPrepares() {
		// Each call is made by a chat that has no key stored.
		admin := newSessionParty(t, "5001")
		directory := newPublicKeyDirectory(admin, member, joiner)
		admin.chat.SetResolvePublicKeys(directory.resolve)

		prepared, err := call.prepare(admin.chat)
		if err != nil {
			t.Fatalf("%s failed: %v", call.name, err)
		}
		assertEncryptedTo(t, call.name, prepared, call.recipients, member)
		assertEqual(t, call.name+" hook calls", directory.calls, [][]string{call.recipients})

		// The keys are stored: the same call needs no further lookup.
		if _, err := call.prepare(admin.chat); err != nil {
			t.Fatalf("%s failed the second time: %v", call.name, err)
		}
		if len(directory.calls) != 1 {
			t.Errorf("%s: expected no further hook call, got %v", call.name, directory.calls)
		}
	}
}

func TestPrepareCallsDoNotCallTheHookForKeysPassedOrNotFound(t *testing.T) {
	admin := newSessionParty(t, "5001")
	stranger := newSignerParty(t, "5006")
	// The hook knows the admin alone.
	directory := newPublicKeyDirectory(admin)
	admin.chat.SetResolvePublicKeys(directory.resolve)

	// Public keys that are passed are used as they are.
	prepared, err := admin.chat.PrepareGroupCreate(GroupCreateParams{
		PublicKeys:     []PublicKeyInput{admin.publicKey, stranger.publicKey},
		ConversationID: signerGroup,
		MemberIDs:      []string{"5001", "5006"},
		AdminIDs:       []string{"5001"},
	})
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	assertEqual(t, "recipients", recipientsOf(prepared), []string{"5001", "5006"})
	if len(directory.calls) != 0 {
		t.Fatalf("expected no hook call, got %v", directory.calls)
	}

	// A member's keys are not found: the call fails naming that member, and
	// the next call does not ask again.
	for attempt := 0; attempt < 2; attempt++ {
		_, err = admin.chat.PrepareGroupCreate(groupOfTwo())
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
			t.Fatalf("expected an invalid-input error, got %v", err)
		}
		assertContains(t, "error", chatErr.Message, "no public keys are stored for user(s) 5002")
		assertEqual(t, "hook calls", directory.calls, [][]string{{"5001", "5002"}})
	}
}

func TestPrepareCallsReturnTheErrorOfTheHook(t *testing.T) {
	admin := newSessionParty(t, "5001")
	failure := errors.New("public keys lookup failed")
	admin.chat.SetResolvePublicKeys(func([]string) (map[string][]PublicKeyRecord, error) {
		return nil, failure
	})

	if _, err := admin.chat.PrepareGroupCreate(groupOfTwo()); !errors.Is(err, failure) {
		t.Fatalf("expected the hook's error, got %v", err)
	}
}

func TestConnectedAppsAreKeptAndEncryptedOnConversationKeyChange(t *testing.T) {
	admin := newSessionParty(t, "5001")
	member := newSignerParty(t, "5002")
	appOwner := newSignerParty(t, "9001")

	// Unmarshal the API response shape including connected_apps.
	body, err := json.Marshal(map[string]any{
		"data": []map[string]any{{
			"public_key_version":            signerKeyVersion,
			"public_key":                    member.signingKey.IdentityPublicKey,
			"signing_public_key":            member.signingKey.PublicKey,
			"identity_public_key_signature": member.signingKey.IdentityPublicKeySignature,
			"connected_apps": []map[string]any{{
				"client_app_id":                 "app-1",
				"owner_id":                      appOwner.userID,
				"public_key":                    appOwner.signingKey.IdentityPublicKey,
				"public_key_version":            signerKeyVersion,
				"signing_public_key":            appOwner.signingKey.PublicKey,
				"identity_public_key_signature": appOwner.signingKey.IdentityPublicKeySignature,
			}},
			"connected_apps_version":           "3",
			"connected_apps_binding_signature": "apps-sig",
		}},
	})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var resp struct {
		Data []PublicKeyRecord `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if len(resp.Data) != 1 || len(resp.Data[0].ConnectedApps) != 1 {
		t.Fatalf("expected connected_apps on unmarshaled PublicKeyRecord, got %+v", resp.Data)
	}

	if err := admin.chat.AddPublicKeys(map[string][]PublicKeyRecord{
		admin.userID:  {publicKeyRecordOf(admin)},
		member.userID: resp.Data,
	}); err != nil {
		t.Fatalf("AddPublicKeys failed: %v", err)
	}

	// Group create omits ConnectedAppConversationKeys (1:1 only).
	created, err := admin.chat.PrepareGroupCreate(groupOfTwo())
	if err != nil {
		t.Fatalf("PrepareGroupCreate failed: %v", err)
	}
	if len(created.ConnectedAppConversationKeys) != 0 {
		t.Fatalf("expected group create to omit ConnectedAppConversationKeys, got %+v", created.ConnectedAppConversationKeys)
	}

	// Slim PublicKeyInput (ConnectedApps == nil) in a 1:1 enriches from stored connected_apps.
	rotated, err := admin.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, member.publicKey},
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange failed: %v", err)
	}
	if len(rotated.ConnectedAppConversationKeys) != 1 || rotated.ConnectedAppConversationKeys[0].UserID != appOwner.userID {
		t.Fatalf("expected slim PublicKeyInput to enrich connected apps, got %+v", rotated.ConnectedAppConversationKeys)
	}
	ckey, err := appOwner.chat.DecryptConversationKey(rotated.ConnectedAppConversationKeys[0].EncryptedConversationKey)
	if err != nil {
		t.Fatalf("app owner DecryptConversationKey failed: %v", err)
	}
	if !bytes.Equal(ckey, rotated.ConversationKey) {
		t.Fatalf("app owner decrypted key mismatch")
	}

	// Explicit empty ConnectedApps slice overrides stored connected_apps.
	memberOptedOut := member.publicKey
	memberOptedOut.ConnectedApps = []ConnectedApp{}
	optedOut, err := admin.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, memberOptedOut},
	})
	if err != nil {
		t.Fatalf("opt-out PrepareConversationKeyChange failed: %v", err)
	}
	if len(optedOut.ConnectedAppConversationKeys) != 0 {
		t.Fatalf("expected explicit empty ConnectedApps to opt out, got %+v", optedOut.ConnectedAppConversationKeys)
	}

	// Explicit PublicKeyInput with ConnectedApps works without a store.
	fresh := newSessionParty(t, "5001")
	memberWithApps := member.publicKey
	memberWithApps.ConnectedApps = resp.Data[0].ConnectedApps
	direct, err := fresh.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, memberWithApps},
	})
	if err != nil {
		t.Fatalf("explicit PrepareConversationKeyChange failed: %v", err)
	}
	if len(direct.ConnectedAppConversationKeys) != 1 || direct.ConnectedAppConversationKeys[0].UserID != appOwner.userID {
		t.Fatalf("expected explicit ConnectedApps to encrypt, got %+v", direct.ConnectedAppConversationKeys)
	}

	if rotated.RestConversationID != "5001-5002" {
		t.Fatalf("unexpected RestConversationID %q", rotated.RestConversationID)
	}
	var kcBody map[string]any
	if err := json.Unmarshal(rotated.RequestBody, &kcBody); err != nil {
		t.Fatalf("unmarshal key change RequestBody: %v", err)
	}
	if _, hasSecret := kcBody["conversation_key"]; hasSecret {
		t.Fatalf("RequestBody must not contain conversation_key")
	}
	if _, hasApps := kcBody["connected_app_conversation_keys"]; !hasApps {
		t.Fatalf("expected connected_app_conversation_keys in RequestBody: %v", kcBody)
	}

	// Broken connected-app entry is skipped and reported in SkippedConnectedApps.
	badApp := resp.Data[0].ConnectedApps[0]
	badApp.IdentityPublicKeySignature = "AAAA"
	memberWithBadApp := member.publicKey
	memberWithBadApp.ConnectedApps = []ConnectedApp{badApp}
	skippedRes, err := fresh.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, memberWithBadApp},
	})
	if err != nil {
		t.Fatalf("expected broken app to be skipped, got error: %v", err)
	}
	if len(skippedRes.ConnectedAppConversationKeys) != 0 || len(skippedRes.SkippedConnectedApps) != 1 || skippedRes.SkippedConnectedApps[0].ClientAppID != "app-1" {
		t.Fatalf("unexpected skipped result: %+v", skippedRes.SkippedConnectedApps)
	}

	// Connected-app mode via SetIdentity(ClientAppID): missing keys errors, hook resolves.
	if err := appOwner.chat.SetIdentity(SetIdentityParams{
		UserID:            appOwner.userID,
		SigningKeyVersion: signerKeyVersion,
		ClientAppID:       "app-1",
	}); err != nil {
		t.Fatalf("appOwner SetIdentity failed: %v", err)
	}
	if _, err := appOwner.chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         rotated.ConversationID,
		Text:                   "missing keys",
		ConversationKey:        ckey,
		ConversationKeyVersion: rotated.ConversationKeyVersion,
	}); err == nil {
		t.Fatalf("expected error when participant public keys are missing")
	}

	appOwner.chat.SetResolvePublicKeys(func(userIDs []string) (map[string][]PublicKeyRecord, error) {
		out := map[string][]PublicKeyRecord{}
		for _, uid := range userIDs {
			switch uid {
			case admin.userID:
				out[uid] = []PublicKeyRecord{publicKeyRecordOf(admin)}
			case member.userID:
				out[uid] = resp.Data
			}
		}
		return out, nil
	})
	sent, err := appOwner.chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         rotated.ConversationID,
		Text:                   "hello from connected app",
		ConversationKey:        ckey,
		ConversationKeyVersion: rotated.ConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("connected-app EncryptMessage failed: %v", err)
	}
	if sent.RestConversationID != "5001-5002" {
		t.Fatalf("unexpected send RestConversationID %q", sent.RestConversationID)
	}
	decEv, err := admin.chat.DecryptEvent(DecryptEventParams{
		EventB64: sent.EventB64,
		ConversationKeys: map[string][]byte{
			rotated.ConversationKeyVersion: ckey,
		},
	})
	if err != nil {
		t.Fatalf("DecryptEvent failed: %v", err)
	}
	decMsg := decEv.AsMessage()
	if decMsg == nil || !decMsg.Verified || decMsg.SenderID == nil || *decMsg.SenderID != member.userID {
		t.Fatalf("unexpected decrypted connected-app message: %+v", decMsg)
	}
	if decMsg.Text() != "hello from connected app" {
		t.Fatalf("unexpected text %q", decMsg.Text())
	}

	readAction, err := appOwner.chat.PrepareMarkConversationRead(MarkConversationReadParams{
		ConversationID:      rotated.ConversationID,
		SeenUntilSequenceID: "2011626338877079553",
	})
	if err != nil {
		t.Fatalf("connected-app PrepareMarkConversationRead failed: %v", err)
	}
	if readAction.RestConversationID != "5001-5002" {
		t.Fatalf("unexpected read RestConversationID %q", readAction.RestConversationID)
	}
	sig := readAction.ActionSignatures[0].MessageEventSignature
	if sig.ThirdPartyAppSignature == nil || sig.ThirdPartyAppSignature.ClientApplicationID != "app-1" || sig.ThirdPartyAppSignature.OwnerUserID != appOwner.userID || sig.ThirdPartyAppSignature.Signature == "" || sig.ThirdPartyAppSignature.PublicKeyVersion == "" || sig.ThirdPartyAppSignature.SignatureVersion == "" {
		t.Fatalf("unexpected ThirdPartyAppSignature: %+v", sig.ThirdPartyAppSignature)
	}
	if sig.Signature != "" || sig.SignatureVersion != "" || sig.PublicKeyVersion != "" || sig.SigningPublicKey != "" {
		t.Fatalf("expected empty top-level signature fields in connected-app mode, got %+v", sig)
	}
	var readBody struct {
		ActionSignatures []struct {
			MessageEventSignature map[string]any `json:"message_event_signature"`
		} `json:"action_signatures"`
	}
	if err := json.Unmarshal(readAction.RequestBody, &readBody); err != nil {
		t.Fatalf("unmarshal read RequestBody: %v", err)
	}
	if len(readBody.ActionSignatures) != 1 || len(readBody.ActionSignatures[0].MessageEventSignature) != 1 {
		t.Fatalf("expected only third_party_app_signature in RequestBody, got %+v", readBody.ActionSignatures)
	}
	tpMap, ok := readBody.ActionSignatures[0].MessageEventSignature["third_party_app_signature"].(map[string]any)
	if !ok {
		t.Fatalf("missing third_party_app_signature in RequestBody: %+v", readBody.ActionSignatures[0].MessageEventSignature)
	}
	if _, hasKey := tpMap["signing_public_key"]; hasKey {
		t.Fatalf("signing_public_key must not be sent on third_party_app_signature: %+v", tpMap)
	}

	// Slim PublicKeys (without ConnectedApps) in connected-app mode fetch
	// missing connected_apps via SetResolvePublicKeys.
	slimApp := newSignerParty(t, "9001")
	if err := slimApp.chat.SetIdentity(SetIdentityParams{
		UserID:            slimApp.userID,
		SigningKeyVersion: signerKeyVersion,
		ClientAppID:       "app-1",
	}); err != nil {
		t.Fatalf("slimApp SetIdentity failed: %v", err)
	}
	slimAppEntry := ConnectedApp{
		ClientAppID:                "app-1",
		OwnerID:                    slimApp.userID,
		PublicKey:                  slimApp.signingKey.IdentityPublicKey,
		PublicKeyVersion:           signerKeyVersion,
		SigningPublicKey:           slimApp.signingKey.PublicKey,
		IdentityPublicKeySignature: slimApp.signingKey.IdentityPublicKeySignature,
	}
	var slimHookCalls [][]string
	slimApp.chat.SetResolvePublicKeys(func(ids []string) (map[string][]PublicKeyRecord, error) {
		slimHookCalls = append(slimHookCalls, append([]string(nil), ids...))
		memberRec := publicKeyRecordOf(member)
		memberRec.ConnectedApps = []ConnectedApp{slimAppEntry}
		return map[string][]PublicKeyRecord{
			admin.userID:  {publicKeyRecordOf(admin)},
			member.userID: {memberRec},
		}, nil
	})
	slimKC, err := slimApp.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, member.publicKey},
	})
	if err != nil {
		t.Fatalf("connected-app slim PrepareConversationKeyChange failed: %v", err)
	}
	if slimKC.ConversationID != "5001:5002" {
		t.Fatalf("unexpected slimKC ConversationID %q", slimKC.ConversationID)
	}
	if len(slimHookCalls) != 1 || len(slimHookCalls[0]) != 2 {
		t.Fatalf("expected one hook call for both participants, got %v", slimHookCalls)
	}
	if slimKC.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
		t.Fatalf("expected ThirdPartyAppSignature on slimKC")
	}

	// Misuse cases: non-participant, participant who doesn't list app, owner as sender,
	// group without SenderID, self-DM, wrong sender on business path.
	for _, p := range []EncryptMessageParams{
		{ConversationID: rotated.ConversationID, Text: "bad", SenderID: "8888", ConversationKey: ckey, ConversationKeyVersion: rotated.ConversationKeyVersion},
		{ConversationID: rotated.ConversationID, Text: "bad", SenderID: admin.userID, ConversationKey: ckey, ConversationKeyVersion: rotated.ConversationKeyVersion},
		{ConversationID: rotated.ConversationID, Text: "bad", SenderID: appOwner.userID, ConversationKey: ckey, ConversationKeyVersion: rotated.ConversationKeyVersion},
		{ConversationID: "g123", Text: "bad", ConversationKey: ckey, ConversationKeyVersion: rotated.ConversationKeyVersion},
		{ConversationID: "5002:5002", Text: "bad", ConversationKey: ckey, ConversationKeyVersion: rotated.ConversationKeyVersion},
	} {
		_, err = appOwner.chat.EncryptMessage(p)
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
			t.Fatalf("expected invalidInput for %+v, got %v", p, err)
		}
	}
	appKC, err := appOwner.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{admin.publicKey, member.publicKey},
	})
	if err != nil {
		t.Fatalf("PrepareConversationKeyChange in connected-app mode failed: %v", err)
	}
	if appKC.ConversationID != "5001:5002" || len(appKC.ActionSignatures) != 1 || appKC.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
		t.Fatalf("expected app-signed 1:1 key change, got %+v", appKC)
	}
	appRecov, err := appOwner.chat.RecoverSend(RecoverSendParams{
		ConversationID: rotated.ConversationID,
		Problem:        SendProblemRecipientKeyChanged,
	})
	if err != nil {
		t.Fatalf("RecoverSend(RecipientKeyChanged) on 1:1 in connected-app mode failed: %v", err)
	}
	if appRecov.Action != SendRecoveryActionRotateKey || appRecov.KeyChange == nil || appRecov.KeyChange.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
		t.Fatalf("expected app-signed RotateKey recovery, got %+v", appRecov)
	}
	// All 7 1:1 action prepares work in connected-app mode.
	for _, tc := range []struct {
		name string
		call func() (*PreparedAction, error)
	}{
		{"PrepareMessageDelete", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareMessageDelete(MessageDeleteParams{ConversationID: rotated.ConversationID, SequenceIDs: []string{"10"}, DeleteForAll: true})
		}},
		{"PrepareMessageTtlChange", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareMessageTtlChange(MessageTtlChangeParams{ConversationID: rotated.ConversationID, TTLMsec: 86_400_000})
		}},
		{"PrepareMessageTtlRemove", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareMessageTtlRemove(MessageTtlRemoveParams{ConversationID: rotated.ConversationID})
		}},
		{"PrepareConversationMute", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareConversationMute(ConversationMuteParams{ConversationID: rotated.ConversationID, Muted: true})
		}},
		{"PrepareScreenCapture", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareScreenCapture(ScreenCaptureParams{ConversationID: rotated.ConversationID, Change: BlockingEnabled})
		}},
		{"PrepareConversationArchive", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareConversationArchive(ConversationArchiveParams{ConversationID: rotated.ConversationID, Archived: true})
		}},
		{"PrepareConversationDelete", func() (*PreparedAction, error) {
			return appOwner.chat.PrepareConversationDelete(ConversationDeleteParams{ConversationID: rotated.ConversationID})
		}},
	} {
		act, err := tc.call()
		if err != nil {
			t.Fatalf("connected-app %s failed: %v", tc.name, err)
		}
		if act.RestConversationID != "5001-5002" || act.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
			t.Fatalf("unexpected connected-app %s result: %+v", tc.name, act)
		}
	}
	directConvDel, err := admin.chat.PrepareConversationDelete(ConversationDeleteParams{ConversationID: rotated.ConversationID})
	if err != nil || directConvDel.RestConversationID != "5001-5002" || directConvDel.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature != nil {
		t.Fatalf("direct PrepareConversationDelete unexpected result: %+v, err=%v", directConvDel, err)
	}

	groupCreated, err := appOwner.chat.PrepareGroupCreate(groupOfTwo())
	if err != nil {
		t.Fatalf("connected-app PrepareGroupCreate failed: %v", err)
	}
	if len(groupCreated.ConnectedAppConversationKeys) != 0 || groupCreated.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
		t.Fatalf("unexpected connected-app PrepareGroupCreate result: %+v", groupCreated)
	}
	groupLeave, err := appOwner.chat.PrepareGroupLeave(GroupLeaveParams{ConversationID: signerGroup, SenderID: member.userID})
	if err != nil || groupLeave.ActionSignatures[0].MessageEventSignature.ThirdPartyAppSignature == nil {
		t.Fatalf("connected-app PrepareGroupLeave failed: %+v, err=%v", groupLeave, err)
	}

	for _, fn := range []func() error{
		func() error {
			_, e := appOwner.chat.PrepareMessageDelete(MessageDeleteParams{ConversationID: signerGroup, SequenceIDs: []string{"10"}, DeleteForAll: true})
			return e
		},
		func() error {
			_, e := appOwner.chat.PrepareConversationArchive(ConversationArchiveParams{ConversationID: signerGroup, Archived: true})
			return e
		},
		func() error {
			_, e := appOwner.chat.PrepareConversationDelete(ConversationDeleteParams{ConversationID: signerGroup})
			return e
		},
		func() error {
			_, e := appOwner.chat.RecoverSend(RecoverSendParams{
				ConversationID: signerGroup,
				Problem:        SendProblemRecipientKeyChanged,
			})
			return e
		},
	} {
		err = fn()
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
			t.Fatalf("expected invalidInput for unsupported action in connected-app mode, got %v", err)
		}
	}
	// RecoverSend(RecipientKeyChanged) on groups must reject up front without calling the public-key hook.
	isolated := newSignerParty(t, "9009")
	if err := isolated.chat.SetIdentity(SetIdentityParams{UserID: isolated.userID, SigningKeyVersion: signerKeyVersion, ClientAppID: "app-1"}); err != nil {
		t.Fatalf("SetIdentity isolated: %v", err)
	}
	hookCalled := false
	isolated.chat.SetResolvePublicKeys(func(ids []string) (map[string][]PublicKeyRecord, error) {
		hookCalled = true
		return nil, nil
	})
	if _, err := isolated.chat.RecoverSend(RecoverSendParams{
		ConversationID: signerGroup,
		Problem:        SendProblemRecipientKeyChanged,
	}); err == nil {
		t.Fatalf("expected RecoverSend(RecipientKeyChanged) on group to fail in connected-app mode")
	} else {
		var chatErr *Error
		if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
			t.Fatalf("expected invalidInput for RecoverSend(RecipientKeyChanged) on group, got %v", err)
		}
	}
	if hookCalled {
		t.Fatalf("RecoverSend(RecipientKeyChanged) called ResolvePublicKeys before rejecting")
	}

	// Direct-mode slim PublicKeyInputs fetch connected_apps via hook, and
	// RecoverSend with partial PublicKeys omitting sender fetches sender via hook.
	directAlice := newSignerParty(t, "5401")
	directBob := newSignerParty(t, "5402")
	if err := directAlice.chat.SetIdentity(SetIdentityParams{UserID: directAlice.userID, SigningKeyVersion: signerKeyVersion}); err != nil {
		t.Fatalf("SetIdentity directAlice: %v", err)
	}
	directAliceRec := PublicKeyRecord{
		PublicKeyVersion:           directAlice.signingKey.PublicKeyVersion,
		PublicKey:                  directAlice.signingKey.IdentityPublicKey,
		SigningPublicKey:           directAlice.signingKey.PublicKey,
		IdentityPublicKeySignature: directAlice.signingKey.IdentityPublicKeySignature,
		ConnectedApps:              resp.Data[0].ConnectedApps,
	}
	directBobRec := PublicKeyRecord{
		PublicKeyVersion:           directBob.signingKey.PublicKeyVersion,
		PublicKey:                  directBob.signingKey.IdentityPublicKey,
		SigningPublicKey:           directBob.signingKey.PublicKey,
		IdentityPublicKeySignature: directBob.signingKey.IdentityPublicKeySignature,
	}
	var directCalls [][]string
	directAlice.chat.SetResolvePublicKeys(func(ids []string) (map[string][]PublicKeyRecord, error) {
		directCalls = append(directCalls, append([]string(nil), ids...))
		out := map[string][]PublicKeyRecord{}
		for _, id := range ids {
			if id == directAlice.userID {
				out[id] = []PublicKeyRecord{directAliceRec}
			} else if id == directBob.userID {
				out[id] = []PublicKeyRecord{directBobRec}
			}
		}
		return out, nil
	})
	directSlimKC, err := directAlice.chat.PrepareConversationKeyChange(ConversationKeyChangeParams{
		PublicKeys: []PublicKeyInput{directAlice.publicKey, directBob.publicKey},
	})
	if err != nil {
		t.Fatalf("direct slim PrepareConversationKeyChange: %v", err)
	}
	if len(directCalls) != 1 || len(directCalls[0]) != 2 {
		t.Fatalf("expected one hook call for both direct slim participants, got %v", directCalls)
	}
	if len(directSlimKC.ConnectedAppConversationKeys) != 1 || directSlimKC.ConnectedAppConversationKeys[0].UserID != appOwner.userID {
		t.Fatalf("expected connected app copy for %s, got %#v", appOwner.userID, directSlimKC.ConnectedAppConversationKeys)
	}

	partialAlice := newSignerParty(t, "5401")
	if err := partialAlice.chat.SetIdentity(SetIdentityParams{UserID: partialAlice.userID, SigningKeyVersion: signerKeyVersion}); err != nil {
		t.Fatalf("SetIdentity partialAlice: %v", err)
	}
	var partialCalls [][]string
	partialAlice.chat.SetResolvePublicKeys(func(ids []string) (map[string][]PublicKeyRecord, error) {
		partialCalls = append(partialCalls, append([]string(nil), ids...))
		out := map[string][]PublicKeyRecord{}
		for _, id := range ids {
			if id == partialAlice.userID {
				out[id] = []PublicKeyRecord{directAliceRec}
			}
		}
		return out, nil
	})
	partialRecov, err := partialAlice.chat.RecoverSend(RecoverSendParams{
		ConversationID: directAlice.userID + ":" + directBob.userID,
		Problem:        SendProblemRecipientKeyChanged,
		PublicKeys:     map[string][]PublicKeyRecord{directBob.userID: {directBobRec}},
	})
	if err != nil {
		t.Fatalf("direct partial RecoverSend: %v", err)
	}
	if len(partialCalls) != 1 || len(partialCalls[0]) != 1 || partialCalls[0][0] != partialAlice.userID {
		t.Fatalf("expected hook call for missing sender, got %v", partialCalls)
	}
	if len(partialRecov.KeyChange.ConnectedAppConversationKeys) != 1 || partialRecov.KeyChange.ConnectedAppConversationKeys[0].UserID != appOwner.userID {
		t.Fatalf("expected sender connected app copy for %s, got %#v", appOwner.userID, partialRecov.KeyChange.ConnectedAppConversationKeys)
	}
	joinReq, err := admin.chat.PrepareGroupJoinRequest(GroupJoinRequestParams{ConversationID: "g123", Token: "AbCdEf1234"})
	if err != nil {
		t.Fatalf("PrepareGroupJoinRequest failed: %v", err)
	}
	var joinBody map[string]any
	if err := json.Unmarshal(joinReq.RequestBody, &joinBody); err != nil {
		t.Fatalf("unmarshal join RequestBody: %v", err)
	}
	if joinBody["token"] != "AbCdEf1234" {
		t.Fatalf("expected token in join RequestBody, got %v", joinBody)
	}
	_, err = admin.chat.EncryptMessage(EncryptMessageParams{
		ConversationID:         "5002:5003",
		Text:                   "not my chat",
		ConversationKey:        ckey,
		ConversationKeyVersion: rotated.ConversationKeyVersion,
	})
	var chatErr *Error
	if !errors.As(err, &chatErr) || chatErr.Kind != ErrorKindInvalidInput {
		t.Fatalf("expected invalidInput for non-participant business send, got %v", err)
	}
}
