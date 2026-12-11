package chatxdk

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// offlineFeatures is an endpoint nothing listens on: a chat no test points at
// a server of its own reads from it, fails, and stays on default v1.
const offlineFeatures = "http://127.0.0.1:9/2/chat/features"

func TestMain(m *testing.M) {
	if err := ffiFeatureSetDefaultEndpoint(offlineFeatures); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// defaultRefresh is how long after an answer a chat reads its switches again.
const defaultRefresh = 5 * time.Minute

// newChatReading is a chat that reads its feature switches from endpoint,
// within timeout, again refresh after each answer; for tests only.
func newChatReading(t *testing.T, endpoint string, timeout, refresh time.Duration) *Chat {
	t.Helper()
	chat, err := newChat(nil)
	if err != nil {
		t.Fatalf("newChat failed: %v", err)
	}
	if err := ffiFeatureConfigure(chat.h, endpoint, timeout, refresh); err != nil {
		chat.Close()
		t.Fatalf("ffiFeatureConfigure failed: %v", err)
	}
	chat.startFeatures()
	return chat
}

var (
	v1ServerOnce sync.Once
	v1Server     *httptest.Server
)

// newV1Chat is a chat whose feature switches turn v1_send on, as the X API
// would: it reads them from a local server that answers so. waitForV1 waits
// for the answer.
func newV1Chat(t *testing.T) *Chat {
	t.Helper()
	v1ServerOnce.Do(func() {
		v1Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"features":{"v1_send":true}}`))
		}))
	})
	return newChatReading(t, v1Server.URL, 2*time.Second, defaultRefresh)
}

// waitForV1 sends from chat, which has keys, until a send is v1.
func waitForV1(t *testing.T, chat *Chat) {
	t.Helper()
	params := EncryptMessageParams{
		SenderID:               "1",
		ConversationID:         "feature-switches",
		Text:                   "wait for v1",
		ConversationKey:        make([]byte, 32),
		ConversationKeyVersion: "1",
		SigningKeyVersion:      "1",
	}
	waitFor(t, "v1_send on", func() bool {
		payload, err := chat.EncryptMessage(params)
		if err != nil {
			t.Fatalf("EncryptMessage failed: %v", err)
		}
		return payload.SignatureInfo.SignatureVersion == "10"
	})
}

// featureServer is a local GET /2/chat/features that records each request's
// query string and headers. Its redirectTarget path answers that v1_send is
// on, for the tests that check a redirect to it is not followed. A request
// for another path, such as a retried read meant for an earlier server on
// this port, gets a 404 and is not recorded.
type featureServer struct {
	*httptest.Server
	id        int64
	mu        sync.Mutex
	status    int
	body      string
	delay     time.Duration
	location  string
	setCookie string
	queries   []string
	headers   []http.Header
	followed  int
}

const redirectTarget = "/followed/2/chat/features"

func newFeatureServer(t *testing.T) *featureServer {
	t.Helper()
	s := &featureServer{id: featureServerIDs.Add(1), status: http.StatusOK, body: `{"features":{"v1_send":false}}`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == redirectTarget {
			s.mu.Lock()
			s.followed++
			s.mu.Unlock()
			_, _ = w.Write([]byte(`{"features":{"v1_send":false}}`))
			return
		}
		if r.URL.Path != s.path() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// The answer is fixed when the request is recorded, so a test that
		// sees the request can change the next answer.
		s.mu.Lock()
		s.queries = append(s.queries, r.URL.RawQuery)
		s.headers = append(s.headers, r.Header.Clone())
		status, body, delay, location, setCookie := s.status, s.body, s.delay, s.location, s.setCookie
		s.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if setCookie != "" {
			w.Header().Set("Set-Cookie", setCookie)
		}
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

// featureServerIDs give each server an endpoint of its own: chats created
// while a GET for their endpoint is in flight share it, and a server can get
// the port of one that came before it.
var featureServerIDs atomic.Int64

func (s *featureServer) path() string {
	return "/" + strconv.FormatInt(s.id, 10) + "/2/chat/features"
}

func (s *featureServer) endpoint() string {
	return s.URL + s.path()
}

func (s *featureServer) set(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

func (s *featureServer) setDelay(delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = delay
}

func (s *featureServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

func (s *featureServer) seenHeaders() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...)
}

func (s *featureServer) followedRedirects() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.followed
}

// featureChat is a keyed chat that reads its feature switches from endpoint,
// within timeout, again every defaultRefresh. It has no session identity, so
// it reads no bucket.
func featureChat(t *testing.T, v sdkVectors, endpoint string, timeout time.Duration) *Chat {
	t.Helper()
	return featureChatEvery(t, v, endpoint, timeout, defaultRefresh)
}

// featureChatEvery is featureChat, reading again refresh after each answer.
func featureChatEvery(t *testing.T, v sdkVectors, endpoint string, timeout, refresh time.Duration) *Chat {
	t.Helper()
	chat := newChatReading(t, endpoint, timeout, refresh)
	t.Cleanup(chat.Close)
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	return chat
}

// setIdentity sets chat's session identity to userID, which moves its reads
// to the sender's bucket.
func setIdentity(t *testing.T, chat *Chat, v sdkVectors, userID string) {
	t.Helper()
	if err := chat.SetIdentity(SetIdentityParams{UserID: userID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
}

// sendVersion is the signature version of a send: "7" for v0, "10" for v1.
func sendVersion(t *testing.T, chat *Chat, v sdkVectors) string {
	t.Helper()
	payload, err := chat.EncryptMessage(EncryptMessageParams{
		SenderID:               v.EventSenderID,
		SigningKeyVersion:      v.EventSigningKeyVersion,
		ConversationID:         v.EventConversationID,
		Text:                   "hello",
		ConversationKey:        v.conversationKey(t),
		ConversationKeyVersion: v.EventConversationKeyVersion,
	})
	if err != nil {
		t.Fatalf("EncryptMessage failed: %v", err)
	}
	return payload.SignatureInfo.SignatureVersion
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestFeatureSwitchesAreNotPublicAPI(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				declared = append(declared, n.Name.Name)
			case *ast.TypeSpec:
				declared = append(declared, n.Name.Name)
			case *ast.ValueSpec:
				for _, id := range n.Names {
					declared = append(declared, id.Name)
				}
			}
			return true
		})
	}
	for _, name := range declared {
		if token.IsExported(name) && strings.Contains(strings.ToLower(name), "feature") {
			t.Errorf("%s is exported", name)
		}
	}
}

func TestAChatReadsItsSendersBucketOnceItsIdentityIsSet(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	chat := featureChat(t, v, server.endpoint(), 2*time.Second)
	waitFor(t, "the request", func() bool { return len(server.seen()) == 1 })
	if got := server.seen()[0]; got != "" {
		t.Fatalf("query %q, want none: no identity, no bucket", got)
	}
	waitFor(t, "v0", func() bool { return sendVersion(t, chat, v) == "7" })
	setIdentity(t, chat, v, "1234561001")
	waitFor(t, "the bucket's request", func() bool { return len(server.seen()) == 2 })
	if got := server.seen()[1]; got != "bucket=1001" {
		t.Fatalf("query %q, want bucket=1001: the user ID's last four digits", got)
	}
	waitFor(t, "v0 for the bucket", func() bool { return sendVersion(t, chat, v) == "7" })
	setIdentity(t, chat, v, "9991001")
	for i := 0; i < 5; i++ {
		sendVersion(t, chat, v)
	}
	time.Sleep(300 * time.Millisecond)
	if got := server.seen(); len(got) != 2 {
		t.Fatalf("requests: %d, want 2: the same bucket reads nothing new", len(got))
	}
}

func TestChatsOfOneSenderShareTheirBucketsRead(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(500 * time.Millisecond)
	first := featureChat(t, v, server.endpoint(), 2*time.Second)
	second := featureChat(t, v, server.endpoint(), 2*time.Second)
	other := featureChat(t, v, server.endpoint(), 2*time.Second)
	setIdentity(t, first, v, "1001")
	setIdentity(t, second, v, "51001")
	setIdentity(t, other, v, "2002")
	waitFor(t, "v0 everywhere", func() bool {
		for _, chat := range []*Chat{first, second, other} {
			if sendVersion(t, chat, v) != "7" {
				return false
			}
		}
		return true
	})
	var bucketed []string
	for _, query := range server.seen() {
		if query != "" {
			bucketed = append(bucketed, query)
		}
	}
	sort.Strings(bucketed)
	if want := []string{"bucket=1001", "bucket=2002"}; !reflect.DeepEqual(bucketed, want) {
		t.Fatalf("bucketed requests %v, want %v", bucketed, want)
	}
}

func TestARefreshReachesARunningChat(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	chat := featureChatEvery(t, v, server.endpoint(), 2*time.Second, 300*time.Millisecond)
	waitFor(t, "v0", func() bool { return sendVersion(t, chat, v) == "7" })
	server.set(http.StatusOK, `{"features":{}}`)
	waitFor(t, "v1 after the refresh", func() bool { return sendVersion(t, chat, v) == "10" })
	server.set(http.StatusOK, `{"features":{"v1_send":false}}`)
	waitFor(t, "v0 again", func() bool { return sendVersion(t, chat, v) == "7" })
}

func TestNewReadsTheDefaultEndpoint(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	if err := ffiFeatureSetDefaultEndpoint(server.endpoint()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ffiFeatureSetDefaultEndpoint(offlineFeatures); err != nil {
			t.Fatal(err)
		}
	})
	chat := New()
	t.Cleanup(chat.Close)
	waitFor(t, "the request", func() bool { return len(server.seen()) == 1 })
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: v.EventSenderID, SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	waitFor(t, "v0", func() bool { return sendVersion(t, chat, v) == "7" })
}

func TestTheEnvironmentsAPIBaseURLNamesTheEndpoint(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	t.Setenv("CHAT_XDK_API_BASE_URL", strings.TrimSuffix(server.endpoint(), "/2/chat/features")+"/")
	// The endpoint a test sets comes before the environment's, so none is set here.
	if err := ffiFeatureSetDefaultEndpoint(""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ffiFeatureSetDefaultEndpoint(offlineFeatures); err != nil {
			t.Fatal(err)
		}
	})
	chat := New()
	t.Cleanup(chat.Close)
	if err := chat.ImportKeys(ImportKeysParams{Keys: v.privateKeys(t)}); err != nil {
		t.Fatalf("ImportKeys failed: %v", err)
	}
	if err := chat.SetIdentity(SetIdentityParams{UserID: "1234561001", SigningKeyVersion: v.EventSigningKeyVersion}); err != nil {
		t.Fatalf("SetIdentity failed: %v", err)
	}
	waitFor(t, "v0", func() bool { return sendVersion(t, chat, v) == "7" })
	if seen := strings.Join(server.seen(), ","); !strings.Contains(seen, "bucket=1001") {
		t.Fatalf("the sender's bucket was not read from the environment's base URL: %q", seen)
	}
}

func TestASendNeverWaitsForTheRequest(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(2 * time.Second)
	chat := featureChat(t, v, server.endpoint(), 3*time.Second)
	started := time.Now()
	if got := sendVersion(t, chat, v); got != "10" {
		t.Fatalf("send is %q, want 10", got)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("the send took %v", elapsed)
	}
}

func TestChatsCreatedWhileARequestIsInFlightShareIt(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(800 * time.Millisecond)
	var chats []*Chat
	for i := 0; i < 4; i++ {
		chats = append(chats, featureChat(t, v, server.endpoint(), 2*time.Second))
	}
	waitFor(t, "v0 everywhere", func() bool {
		for _, chat := range chats {
			if sendVersion(t, chat, v) != "7" {
				return false
			}
		}
		return true
	})
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}

	later := featureChat(t, v, server.endpoint(), 2*time.Second)
	if got := sendVersion(t, later, v); got != "7" {
		t.Fatalf("the later chat sends %q, want 7: it takes the latest answer at once", got)
	}
	time.Sleep(200 * time.Millisecond)
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}
}

func TestTheAnswerHoldsUntilTheNextRefresh(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	chat := featureChat(t, v, server.endpoint(), 2*time.Second)
	waitFor(t, "v0", func() bool { return sendVersion(t, chat, v) == "7" })

	server.set(http.StatusOK, `{"features":{}}`)
	other := featureChat(t, v, server.endpoint(), 2*time.Second)
	time.Sleep(300 * time.Millisecond)
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}
	if got := sendVersion(t, other, v); got != "7" {
		t.Fatalf("the later chat sends %q, want 7: it takes the latest answer", got)
	}
	if got := sendVersion(t, chat, v); got != "7" {
		t.Fatalf("the first chat sends %q, want 7: its answer holds until the refresh", got)
	}
}

func TestAnyFailureLeavesSendsOnV1(t *testing.T) {
	v := loadVectors(t)
	cases := []struct {
		status int
		body   string
		delay  time.Duration
	}{
		{404, `{"features":{"v1_send":false}}`, 0},
		{500, `{"features":{"v1_send":false}}`, 0},
		{200, "not json", 0},
		{200, `{"v1_send":false}`, 0},
		{200, `{"features":{"v1_send":"false"}}`, 0},
		{200, `{"features":{"v1_send":false}}` + strings.Repeat(" ", 64*1024), 0},
		{200, `{"features":{"v1_send":false}}`, time.Second},
	}
	for _, c := range cases {
		t.Run(strconv.Itoa(c.status)+"/"+strconv.Itoa(len(c.body))+"/"+c.delay.String(), func(t *testing.T) {
			server := newFeatureServer(t)
			server.set(c.status, c.body)
			server.setDelay(c.delay)
			chat := featureChat(t, v, server.endpoint(), 500*time.Millisecond)
			waitFor(t, "the request", func() bool { return len(server.seen()) == 1 })
			time.Sleep(c.delay + 200*time.Millisecond)
			if got := sendVersion(t, chat, v); got != "10" {
				t.Fatalf("send is %q, want 10", got)
			}
		})
	}
}

func TestAFailedReadIsRetriedAndTheRetrysAnswerApplies(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.set(http.StatusServiceUnavailable, `{"features":{"v1_send":false}}`)
	chat := featureChat(t, v, server.endpoint(), 2*time.Second)
	waitFor(t, "the first request", func() bool { return len(server.seen()) == 1 })
	server.set(http.StatusOK, `{"features":{"v1_send":false}}`)
	if got := sendVersion(t, chat, v); got != "10" {
		t.Fatalf("send is %q, want 10: the failed read keeps default v1", got)
	}
	waitFor(t, "v0 from the retry", func() bool { return sendVersion(t, chat, v) == "7" })
	if got := server.seen(); len(got) != 2 {
		t.Fatalf("requests: %d, want 2", len(got))
	}
}

func TestAnUnreachableEndpointLeavesSendsOnV1(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	endpoint := server.endpoint()
	server.Close()
	chat := featureChat(t, v, endpoint, 500*time.Millisecond)
	time.Sleep(700 * time.Millisecond)
	if got := sendVersion(t, chat, v); got != "10" {
		t.Fatalf("send is %q, want 10", got)
	}
}

func TestARequestStillOpenAtItsTimeoutFails(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(3 * time.Second)
	chat := featureChat(t, v, server.endpoint(), 300*time.Millisecond)
	time.Sleep(time.Second)
	if got := sendVersion(t, chat, v); got != "10" {
		t.Fatalf("send is %q, want 10", got)
	}
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}
}

// startUnreferencedChat leaves a chat that nothing references, with its
// request in flight.
func startUnreferencedChat(t *testing.T, endpoint string) {
	newChatReading(t, endpoint, 2*time.Second, defaultRefresh)
}

func TestARequestEndsSafelyForAClosedOrCollectedChat(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(800 * time.Millisecond)
	closed := featureChat(t, v, server.endpoint(), 2*time.Second)
	closed.Close()
	startUnreferencedChat(t, server.endpoint())
	for i := 0; i < 5; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	kept := featureChat(t, v, server.endpoint(), 2*time.Second)
	waitFor(t, "v0 for the chat still open", func() bool { return sendVersion(t, kept, v) == "7" })
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}
}

func TestAChatCreatedAfterTheLastOneIsGoneTakesItsAnswer(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(time.Second)
	first := featureChat(t, v, server.endpoint(), 2*time.Second)
	if got := sendVersion(t, first, v); got != "10" {
		t.Fatalf("sent %s before the answer, want 10", got)
	}
	first.Close()
	time.Sleep(1500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		chat := featureChat(t, v, server.endpoint(), 2*time.Second)
		if got := sendVersion(t, chat, v); got != "7" {
			t.Fatalf("the first send of a chat created after the answer is %s, want 7", got)
		}
		chat.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1", len(got))
	}
}

func TestAChatThatTakesAKeptAnswerFollowsItsRefresh(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(200 * time.Millisecond)
	featureChatEvery(t, v, server.endpoint(), 2*time.Second, 2*time.Second).Close()
	time.Sleep(600 * time.Millisecond)
	chat := featureChatEvery(t, v, server.endpoint(), 2*time.Second, 2*time.Second)
	if got := sendVersion(t, chat, v); got != "7" {
		t.Fatalf("sent %s, want 7: the kept answer", got)
	}
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1: none before the refresh is due", len(got))
	}
	server.set(http.StatusOK, `{"features":{}}`)
	waitFor(t, "v1 after the refresh", func() bool { return sendVersion(t, chat, v) == "10" })
	if got := server.seen(); len(got) != 2 {
		t.Fatalf("requests: %d, want 2", len(got))
	}
}

func TestAKeptAnswerAgesOutAtTheRefreshInterval(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.setDelay(800 * time.Millisecond)
	featureChatEvery(t, v, server.endpoint(), 2*time.Second, 500*time.Millisecond).Close()
	time.Sleep(2 * time.Second)
	if got := server.seen(); len(got) != 1 {
		t.Fatalf("requests: %d, want 1: no chat, no refresh", len(got))
	}
	late := featureChatEvery(t, v, server.endpoint(), 2*time.Second, 500*time.Millisecond)
	if got := sendVersion(t, late, v); got != "10" {
		t.Fatalf("sent %s, want 10: an answer older than the refresh interval is none", got)
	}
	waitFor(t, "v0 from its own read", func() bool { return sendVersion(t, late, v) == "7" })
	if got := server.seen(); len(got) != 2 {
		t.Fatalf("requests: %d, want 2", len(got))
	}
}

func TestTheReadSendsNoCookiesOrCredentials(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.mu.Lock()
	server.setCookie = "session=from-the-first-answer; Path=/"
	server.mu.Unlock()
	chat := featureChatEvery(t, v, server.endpoint(), 2*time.Second, 200*time.Millisecond)
	waitFor(t, "the first answer", func() bool { return sendVersion(t, chat, v) == "7" })
	waitFor(t, "a refresh after the cookie", func() bool { return len(server.seen()) >= 2 })
	for i, header := range server.seenHeaders() {
		for _, name := range []string{"Cookie", "Authorization"} {
			if got := header.Get(name); got != "" {
				t.Errorf("request %d carries %s: %q", i, name, got)
			}
		}
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	v := loadVectors(t)
	server := newFeatureServer(t)
	server.mu.Lock()
	server.status, server.location = http.StatusFound, server.URL+redirectTarget
	server.mu.Unlock()
	chat := featureChat(t, v, server.endpoint(), 500*time.Millisecond)
	waitFor(t, "the request", func() bool { return len(server.seen()) == 1 })
	time.Sleep(700 * time.Millisecond)
	if got := sendVersion(t, chat, v); got != "10" {
		t.Fatalf("send is %q, want 10: a redirect is a failed read", got)
	}
	if got := server.followedRedirects(); got != 0 {
		t.Fatalf("the redirect was followed %d times", got)
	}
}
