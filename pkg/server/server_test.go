package server_test

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/intuitivelabs/funsip/pkg/auth"
	"github.com/intuitivelabs/funsip/pkg/config"
	"github.com/intuitivelabs/funsip/pkg/dialog"
	"github.com/intuitivelabs/funsip/pkg/events"
	"github.com/intuitivelabs/funsip/pkg/media"
	"github.com/intuitivelabs/funsip/pkg/sdp"
	"github.com/intuitivelabs/funsip/pkg/server"
	"github.com/intuitivelabs/funsip/pkg/store"
)

const testScript = `
var DOMAIN = "test.local";

function onRequest(req) {
    if (req.method === "REGISTER") {
        if (!authenticate(DOMAIN)) return;
        fixContact();
        processRegister();
        return;
    }

    if (req.method === "OPTIONS") {
        sendResponse(200, "OK");
        return;
    }

    if (/^(INVITE|MESSAGE|SUBSCRIBE|CANCEL)$/.test(req.method)) {
        // CANCEL cannot be authenticated; orphan CANCELs reach this point.
        if (req.method !== "CANCEL" && req.from && req.from.host === DOMAIN) {
            if (!authenticate(DOMAIN)) return;
        }

        var contacts = lookup();
        if (contacts && contacts.length > 0) {
            log("routing " + req.method + " to " + contacts[0].contact);
            proxy(contacts[0]);
        } else {
            sendResponse(404, "Not Found");
        }
        return;
    }

    sendResponse(405, "Method Not Allowed");
}
`

type harness struct {
	t          *testing.T
	srv        *server.Server
	sipPort    int
	httpPort   int
	tmpDir     string
	clientConn *net.UDPConn
	clientAddr *net.UDPAddr
}

func setupHarness(t *testing.T) *harness {
	t.Helper()

	tmpDir, err := os.MkdirTemp("", "funsip-test-*")
	if err != nil {
		t.Fatal(err)
	}

	scriptPath := filepath.Join(tmpDir, "route.js")
	if err := os.WriteFile(scriptPath, []byte(testScript), 0644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(tmpDir, "test.db")

	sipPort := freePort(t, "udp")
	httpPort := freePort(t, "tcp")

	cfg := &config.Config{
		ListenIP:   "127.0.0.1",
		ListenPort: sipPort,
		Domain:     "test.local",
		DBPath:     dbPath,
		ScriptPath: scriptPath,
		HTTPIP:     "127.0.0.1",
		HTTPPort:   httpPort,
	}

	srv, err := server.New(cfg)
	if err != nil {
		os.RemoveAll(tmpDir)
		t.Fatal(err)
	}

	if err := srv.Start(); err != nil {
		srv.Stop()
		os.RemoveAll(tmpDir)
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)

	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
	clientConn, err := net.ListenUDP("udp4", clientAddr)
	if err != nil {
		srv.Stop()
		os.RemoveAll(tmpDir)
		t.Fatal(err)
	}

	h := &harness{
		t:          t,
		srv:        srv,
		sipPort:    sipPort,
		httpPort:   httpPort,
		tmpDir:     tmpDir,
		clientConn: clientConn,
		clientAddr: clientConn.LocalAddr().(*net.UDPAddr),
	}

	t.Cleanup(func() {
		clientConn.Close()
		srv.Stop()
		os.RemoveAll(tmpDir)
	})

	return h
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		port := l.LocalAddr().(*net.UDPAddr).Port
		l.Close()
		return port
	default:
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		return port
	}
}

func (h *harness) addSubscriber(username, domain, password string) {
	h.t.Helper()
	sub := &store.Subscriber{
		Username: username,
		Domain:   domain,
		HA1:      auth.ComputeHA1(username, domain, password),
		Password: password,
	}
	if err := h.srv.DB.UpsertSubscriber(sub); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) sendSIP(msg string) string {
	h.t.Helper()
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		h.t.Fatal(err)
	}

	h.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := h.clientConn.ReadFromUDP(buf)
	if err != nil {
		h.t.Fatalf("no SIP response: %v", err)
	}
	return string(buf[:n])
}

func (h *harness) sendSIPNoReply(msg string) {
	h.t.Helper()
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) get(path string) map[string]interface{} {
	h.t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", h.httpPort, path)
	resp, err := http.Get(url)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		h.t.Fatal(err)
	}
	return result
}

func parseStatusLine(response string) (int, string) {
	lines := strings.Split(response, "\r\n")
	if len(lines) == 0 {
		return 0, ""
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 3 {
		return 0, ""
	}
	var code int
	fmt.Sscanf(parts[1], "%d", &code)
	return code, parts[2]
}

func extractHeader(response string, name string) string {
	lower := strings.ToLower(name) + ":"
	for _, line := range strings.Split(response, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), lower) {
			return strings.TrimSpace(line[len(lower):])
		}
	}
	return ""
}

// ---------- Tests ----------

func TestOptions200(t *testing.T) {
	h := setupHarness(t)

	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "tester", "options-call-1", 1, nil, "")

	resp := h.sendSIP(msg)
	code, reason := parseStatusLine(resp)

	if code != 200 {
		t.Fatalf("expected 200, got %d %s\n%s", code, reason, resp)
	}
}

func TestRegisterUnauthorizedThenAuthorized(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")

	// Step 1: REGISTER without credentials -> 401
	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "reg-call-1", 1,
		[]string{"Contact: <sip:alice@127.0.0.1:9999>", "Expires: 3600"}, "")

	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 401 {
		t.Fatalf("expected 401, got %d\n%s", code, resp)
	}

	wwwAuth := extractHeader(resp, "WWW-Authenticate")
	if !strings.Contains(wwwAuth, `realm="test.local"`) {
		t.Fatalf("expected realm=\"test.local\" in WWW-Authenticate, got: %s", wwwAuth)
	}

	nonce := extractAuthParam(wwwAuth, "nonce")
	if nonce == "" {
		t.Fatal("no nonce in challenge")
	}

	// Step 2: REGISTER with correct credentials -> 200
	authHeader := buildDigestAuth("alice", "test.local", "secret", nonce, "REGISTER", "sip:test.local")
	msg2 := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "reg-call-2", 2,
		[]string{
			"Contact: <sip:alice@127.0.0.1:9999>",
			"Expires: 3600",
			"Authorization: " + authHeader,
		}, "")

	resp2 := h.sendSIP(msg2)
	code2, _ := parseStatusLine(resp2)
	if code2 != 200 {
		t.Fatalf("expected 200 OK after auth, got %d\n%s", code2, resp2)
	}

	// Verify binding was saved
	bindings, err := h.srv.DB.LookupBindings("sip:alice@test.local")
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) == 0 {
		t.Fatal("no bindings saved after successful REGISTER")
	}
}

func TestRegisterWrongPassword(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")

	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "reg-fail-1", 1,
		[]string{"Contact: <sip:alice@127.0.0.1:9999>", "Expires: 3600"}, "")

	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 401 {
		t.Fatalf("expected 401 first, got %d", code)
	}
	nonce := extractAuthParam(extractHeader(resp, "WWW-Authenticate"), "nonce")

	// Wrong password
	authHeader := buildDigestAuth("alice", "test.local", "wrongpass", nonce, "REGISTER", "sip:test.local")
	msg2 := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "reg-fail-2", 2,
		[]string{
			"Contact: <sip:alice@127.0.0.1:9999>",
			"Expires: 3600",
			"Authorization: " + authHeader,
		}, "")

	resp2 := h.sendSIP(msg2)
	code2, _ := parseStatusLine(resp2)
	if code2 != 401 {
		t.Fatalf("expected 401 (wrong password), got %d\n%s", code2, resp2)
	}
}

func TestInviteToUnregisteredUser(t *testing.T) {
	h := setupHarness(t)

	msg := buildRequest("INVITE", "sip:nobody@test.local", h.clientAddr.Port,
		"caller", "nobody", "invite-call-1", 1,
		[]string{"Contact: <sip:caller@127.0.0.1:9999>"}, "")

	// First response will be 100 Trying (auto-generated by IST), we need to drain
	// then read the actual response
	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)

	// Could be 100 Trying first, then 404. Or just 404 if from is not in our domain.
	// Since "caller@test.local" is from our domain, it triggers auth -> 407
	// Let's check both possibilities.
	if code == 100 {
		// drain trying, get next response
		h.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 65535)
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("expected follow-up response: %v", err)
		}
		resp = string(buf[:n])
		code, _ = parseStatusLine(resp)
	}

	// caller@test.local triggers auth challenge (407)
	if code != 407 {
		t.Fatalf("expected 407 (auth challenge for our-domain caller), got %d\n%s", code, resp)
	}
}

func TestRegisterAndInvite(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")
	h.addSubscriber("bob", "test.local", "bobpass")

	// Register alice
	registerUser(t, h, "alice", "secret", "reg-alice-1", 1)

	// Verify alice is registered
	bindings, err := h.srv.DB.LookupBindings("sip:alice@test.local")
	if err != nil || len(bindings) == 0 {
		t.Fatal("alice not registered")
	}

	// Bob INVITEs alice
	bobNonce := getNonceForUser(t, h, "bob")

	authHeader := buildDigestAuth("bob", "test.local", "bobpass", bobNonce, "INVITE", "sip:alice@test.local")
	inviteMsg := buildRequest("INVITE", "sip:alice@test.local", h.clientAddr.Port,
		"bob", "alice", "invite-bob-alice", 1,
		[]string{
			"Contact: <sip:bob@127.0.0.1:9999>",
			"Authorization: " + authHeader,
		}, "")

	// We need to receive 100 Trying
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(inviteMsg), target); err != nil {
		t.Fatal(err)
	}

	h.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := h.clientConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}

	resp := string(buf[:n])
	code, _ := parseStatusLine(resp)

	// Should be 100 Trying
	if code != 100 {
		t.Logf("got code %d (expected 100 Trying first)\n%s", code, resp)
	}

	// Verify proxy made an outbound transaction (forwarding to alice)
	stats := h.get("/stats")
	totalTx := stats["total_transactions"]
	if totalTx == nil {
		t.Fatal("no total_transactions in stats")
	}
}

func TestManagementAPI(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")

	status := h.get("/status")
	if status["version"] == nil {
		t.Error("status missing version field")
	}
	if status["uptime"] == nil {
		t.Error("status missing uptime field")
	}

	stats := h.get("/stats")
	if stats["uptime_seconds"] == nil {
		t.Error("stats missing uptime_seconds field")
	}

	// Generate some traffic
	registerUser(t, h, "alice", "secret", "mgmt-reg-1", 1)

	regs := h.getArray("/registrations")
	if len(regs) == 0 {
		t.Error("expected at least one registration")
	}

	// Seed the log ring buffer (logger isn't piped to it in tests
	// because that would mutate global log.SetOutput state).
	h.srv.Mgmt.LogBuffer().Write([]byte("test log entry\n"))

	logs := h.getArray("/logs")
	if len(logs) == 0 {
		t.Error("expected log entries in ring buffer")
	}

	// Test reload
	url := fmt.Sprintf("http://127.0.0.1:%d/reload", h.httpPort)
	resp, err := http.Post(url, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var reloadResult map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&reloadResult)
	if reloadResult["success"] != true {
		t.Errorf("reload failed: %v", reloadResult)
	}
}

func TestMetricsTracking(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")

	// Send OPTIONS (locally answered with 200)
	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "tester", "metrics-opt-1", 1, nil, "")
	h.sendSIP(msg)

	// Register alice (locally answered: 401 then 200)
	registerUser(t, h, "alice", "secret", "metrics-reg", 1)

	status := h.get("/status")
	pr, ok := status["processing"].(map[string]interface{})
	if !ok {
		t.Fatal("processing section missing from status")
	}

	if got := getInt(pr, "requests_received"); got < 3 {
		t.Errorf("requests_received: expected >=3 (OPTIONS + 2 REGISTERs), got %d", got)
	}
	if got := getInt(pr, "requests_answered_locally"); got < 3 {
		t.Errorf("requests_answered_locally: expected >=3 (200 OPTIONS + 401 + 200 REGISTER), got %d", got)
	}

	classes, ok := pr["responses_by_class"].(map[string]interface{})
	if !ok {
		t.Fatal("responses_by_class section missing")
	}
	_ = classes // values are 0 since no upstream responses came in this test

	// Verify INVITE/non-INVITE breakdown is present
	tx := status["transactions"].(map[string]interface{})
	if _, has := tx["pending_invite"]; !has {
		t.Error("pending_invite missing from transactions stats")
	}
	if _, has := tx["pending_non_invite"]; !has {
		t.Error("pending_non_invite missing from transactions stats")
	}

	// Verify build/runtime info is present
	if _, has := status["build"]; !has {
		t.Error("build info missing")
	}
	if _, has := status["runtime"]; !has {
		t.Error("runtime info missing")
	}
}

func TestDeployAndRollback(t *testing.T) {
	h := setupHarness(t)

	// Get original script
	origText := h.getText("/script")
	if !strings.Contains(origText, "onRequest") {
		t.Fatalf("unexpected initial script: %q", origText)
	}

	// Deploy a new script that always returns 480
	newScript := `function onRequest(req) { sendResponse(480, "Temporarily Unavailable"); }`
	result := h.postText("/deploy", newScript)
	if result["success"] != true {
		t.Fatalf("deploy failed: %v", result)
	}

	// Send OPTIONS — should now get 480
	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "x", "deploy-opt-1", 1, nil, "")
	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 480 {
		t.Errorf("after deploy: expected 480, got %d", code)
	}

	// Rollback
	rb := h.postText("/rollback", "")
	if rb["success"] != true {
		t.Fatalf("rollback failed: %v", rb)
	}

	// Send OPTIONS again — original script returns 200
	msg2 := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "x", "deploy-opt-2", 2, nil, "")
	resp2 := h.sendSIP(msg2)
	code2, _ := parseStatusLine(resp2)
	if code2 != 200 {
		t.Errorf("after rollback: expected 200, got %d", code2)
	}
}

func TestDeployInvalidScript(t *testing.T) {
	h := setupHarness(t)

	// Deploy a script with a syntax error
	bad := `function onRequest(req) { this is not valid javascript ====== `
	result := h.postText("/deploy", bad)
	if result["success"] == true {
		t.Fatal("expected deploy to fail for invalid script")
	}
	if result["error"] == nil {
		t.Error("expected error message in response")
	}

	// Verify the original script is still active
	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "x", "invalid-opt", 1, nil, "")
	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 200 {
		t.Errorf("original script should still work: expected 200, got %d", code)
	}
}

func TestCancelMatchedInvite(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("bob", "test.local", "bobpass")

	// Sink socket to receive what the proxy forwards upstream.
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	// Pre-register alice with binding to the sink so the proxy forwards there.
	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:alice@test.local",
		Contact:      fmt.Sprintf("sip:alice@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	bobNonce := getNonceForUser(t, h, "bob")
	authHeader := buildDigestAuth("bob", "test.local", "bobpass", bobNonce, "INVITE", "sip:alice@test.local")

	callID := "cancel-test-call"
	branch := fmt.Sprintf("z9hG4bK%d-cancel", time.Now().UnixNano())
	fromTag := "bob-cancel-tag"

	invite := buildRequestExplicit("INVITE", "sip:alice@test.local", h.clientAddr.Port,
		"bob", "alice", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:bob@127.0.0.1:%d>", h.clientAddr.Port),
			"Authorization: " + authHeader,
		}, "")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Wait for the proxy to forward the INVITE to the sink.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}
	fwd := string(buf[:n])
	if !strings.HasPrefix(fwd, "INVITE ") {
		t.Errorf("expected forwarded INVITE, got prefix: %q", firstLine(fwd))
	}

	// Bob sends CANCEL with the same branch / Call-ID / From-tag.
	cancel := buildRequestExplicit("CANCEL", "sip:alice@test.local", h.clientAddr.Port,
		"bob", "alice", callID, 1, branch, fromTag, nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(cancel), target); err != nil {
		t.Fatal(err)
	}

	var got200, got487 bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (!got200 || !got487) {
		h.clientConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		msg := string(buf[:n])
		code, _ := parseStatusLine(msg)
		cseq := extractHeader(msg, "CSeq")
		switch {
		case code == 200 && strings.Contains(cseq, "CANCEL"):
			got200 = true
		case code == 487 && strings.Contains(cseq, "INVITE"):
			got487 = true
		}
	}
	if !got200 {
		t.Error("did not receive 200 OK for CANCEL")
	}
	if !got487 {
		t.Error("did not receive 487 Request Terminated for INVITE")
	}

	// Sink should also receive the forwarded CANCEL on the same branch.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	deadline2 := time.Now().Add(2 * time.Second)
	var sawCancel bool
	for time.Now().Before(deadline2) && !sawCancel {
		sinkConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := sinkConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if strings.HasPrefix(string(buf[:n]), "CANCEL ") {
			sawCancel = true
		}
	}
	if !sawCancel {
		t.Error("sink did not receive forwarded CANCEL on the pending branch")
	}
}

func TestCancelOrphanGoesThroughScript(t *testing.T) {
	h := setupHarness(t)

	// CANCEL with no matching INVITE — the script processes it. Since
	// nobody is registered for "nobody@test.local" the script returns 404.
	cancel := buildRequest("CANCEL", "sip:nobody@test.local", h.clientAddr.Port,
		"alice", "nobody", "orphan-cancel", 1, nil, "")

	resp := h.sendSIP(cancel)
	code, _ := parseStatusLine(resp)

	if code == 401 || code == 407 {
		t.Errorf("orphan CANCEL got auth challenge %d (CANCEL must not be authenticated)", code)
	}
	if code != 404 {
		t.Errorf("expected 404 for orphan CANCEL with no destination, got %d", code)
	}
}

func TestAppendAndRemoveHeader(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:dest@test.local",
		Contact:      fmt.Sprintf("sip:dest@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `
function onRequest(req) {
    appendHeader("X-Funsip", "first");
    appendHeader("X-Funsip", "second");
    removeHeader("Subject");
    // Compact form: "v" should resolve to Via — but Via is critical so we
    // just test compact-form resolution via a non-mandatory header.
    removeHeader("s");  // also Subject in compact form
    var contacts = lookup();
    if (contacts.length > 0) proxy(contacts[0]);
    else sendResponse(404, "Not Found");
}
`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	msg := buildRequest("MESSAGE", "sip:dest@test.local", h.clientAddr.Port,
		"ext", "dest", "header-test", 1,
		[]string{"Subject: should be removed", "Content-Type: text/plain"}, "hi")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded message: %v", err)
	}
	fwd := string(buf[:n])

	if !strings.Contains(fwd, "X-Funsip: first") {
		t.Errorf("X-Funsip: first missing in forwarded request:\n%s", fwd)
	}
	if !strings.Contains(fwd, "X-Funsip: second") {
		t.Errorf("X-Funsip: second missing in forwarded request:\n%s", fwd)
	}
	for _, line := range strings.Split(fwd, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "subject:") {
			t.Errorf("Subject header was not removed:\n%s", fwd)
		}
	}
}

func TestSendResponseWithHeaders(t *testing.T) {
	h := setupHarness(t)

	script := `
function onRequest(req) {
    sendResponse(486, "Busy Here", {"Retry-After": "60", "X-Reason": "test"});
}
`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "x", "sendresp-headers", 1, nil, "")
	resp := h.sendSIP(msg)

	code, _ := parseStatusLine(resp)
	if code != 486 {
		t.Fatalf("expected 486, got %d\n%s", code, resp)
	}
	if got := extractHeader(resp, "Retry-After"); got != "60" {
		t.Errorf("Retry-After: expected 60, got %q", got)
	}
	if got := extractHeader(resp, "X-Reason"); got != "test" {
		t.Errorf("X-Reason: expected 'test', got %q", got)
	}
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\r'); idx > 0 {
		return s[:idx]
	}
	if idx := strings.IndexByte(s, '\n'); idx > 0 {
		return s[:idx]
	}
	return s
}

func TestProxyNoArgsForwardsToRequestURI(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	script := `
function onRequest(req) {
    if (req.method === "MESSAGE") {
        proxy();  // no args: forward to host:port in Request-URI
        return;
    }
    sendResponse(405, "Method Not Allowed");
}
`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	ruri := fmt.Sprintf("sip:user@127.0.0.1:%d", sinkPort)
	msg := buildRequest("MESSAGE", ruri, h.clientAddr.Port,
		"sender", "user", "argless-proxy-1", 1,
		[]string{"Content-Type: text/plain"}, "hi")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded MESSAGE: %v", err)
	}
	fwd := string(buf[:n])

	first := firstLine(fwd)
	if !strings.Contains(first, "MESSAGE ") {
		t.Errorf("expected MESSAGE request line, got: %q", first)
	}
	// proxy() with no args must keep the original Request-URI verbatim.
	if !strings.Contains(first, ruri) {
		t.Errorf("Request-URI not preserved: line=%q want substring=%q", first, ruri)
	}
}

func TestMaxForwardsAddedIfMissing(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	script := `function onRequest(req) { proxy(); }`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	// Build a request WITHOUT a Max-Forwards header.
	ruri := fmt.Sprintf("sip:x@127.0.0.1:%d", sinkPort)
	branch := fmt.Sprintf("z9hG4bK%d-mf-missing", time.Now().UnixNano())
	msg := fmt.Sprintf(
		"MESSAGE %s SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
			"From: <sip:s@test.local>;tag=mft\r\n"+
			"To: <sip:x@test.local>\r\n"+
			"Call-ID: mf-missing-1\r\n"+
			"CSeq: 1 MESSAGE\r\n"+
			"Content-Length: 0\r\n\r\n",
		ruri, h.clientAddr.Port, branch,
	)

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded MESSAGE: %v", err)
	}
	fwd := string(buf[:n])

	mf := extractHeader(fwd, "Max-Forwards")
	// Stack inserts 70 on receipt; proxy decrements to 69 before forward.
	if mf != "69" {
		t.Errorf("Max-Forwards: expected 69 (70 default - 1 hop), got %q\n%s", mf, fwd)
	}
}

func TestMaxForwardsZeroRejectsForward(t *testing.T) {
	h := setupHarness(t)

	script := `function onRequest(req) { proxyTo("127.0.0.1:9", "UDP"); }`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	branch := fmt.Sprintf("z9hG4bK%d-mf-zero", time.Now().UnixNano())
	msg := fmt.Sprintf(
		"MESSAGE sip:x@test.local SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n"+
			"Max-Forwards: 0\r\n"+
			"From: <sip:s@test.local>;tag=mfz\r\n"+
			"To: <sip:x@test.local>\r\n"+
			"Call-ID: mf-zero-1\r\n"+
			"CSeq: 1 MESSAGE\r\n"+
			"Content-Length: 0\r\n\r\n",
		h.clientAddr.Port, branch,
	)

	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 483 {
		t.Errorf("MF=0 should produce 483 Too Many Hops, got %d\n%s", code, resp)
	}
}

func TestSetRequestUri(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	script := fmt.Sprintf(`
function onRequest(req) {
    if (req.method === "MESSAGE") {
        setRequestUri("sip:rewritten@127.0.0.1:%d");
        proxy();
        return;
    }
    sendResponse(405, "Method Not Allowed");
}
`, sinkPort)
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	// Original Request-URI points elsewhere; the script rewrites it.
	msg := buildRequest("MESSAGE", "sip:original@some.where:9999", h.clientAddr.Port,
		"s", "x", "rewrite-1", 1, []string{"Content-Type: text/plain"}, "hi")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded MESSAGE: %v", err)
	}
	fwd := string(buf[:n])

	first := firstLine(fwd)
	wantRURI := fmt.Sprintf("sip:rewritten@127.0.0.1:%d", sinkPort)
	if !strings.Contains(first, wantRURI) {
		t.Errorf("setRequestUri did not take effect:\n got: %q\nwant substring: %q", first, wantRURI)
	}
}

// ---------- Media anchor tests ----------

const sdpOffer = "v=0\r\n" +
	"o=alice 1 1 IN IP4 192.0.2.10\r\n" +
	"s=-\r\n" +
	"c=IN IP4 192.0.2.10\r\n" +
	"t=0 0\r\n" +
	"m=audio 30000 RTP/AVP 0\r\n" +
	"a=rtpmap:0 PCMU/8000\r\n" +
	"a=sendrecv\r\n"

const sdpAnswer = "v=0\r\n" +
	"o=bob 1 1 IN IP4 192.0.2.20\r\n" +
	"s=-\r\n" +
	"c=IN IP4 192.0.2.20\r\n" +
	"t=0 0\r\n" +
	"m=audio 40000 RTP/AVP 0\r\n" +
	"a=rtpmap:0 PCMU/8000\r\n" +
	"a=sendrecv\r\n"

func TestAnchorMediaRewritesOfferSDP(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        anchorMedia();
        var contacts = lookup();
        if (contacts.length > 0) proxy(contacts[0]);
        else sendResponse(404, "Not Found");
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	invite := buildRequest("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", "anchor-test-1", 1,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
			"Content-Type: application/sdp",
		}, sdpOffer)

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}
	fwd := string(buf[:n])

	bodyIdx := strings.Index(fwd, "\r\n\r\n")
	if bodyIdx < 0 {
		t.Fatalf("no body separator in forwarded INVITE")
	}
	body := fwd[bodyIdx+4:]

	// The c= line must be rewritten to the relay address. The o=
	// (origin) line is left intact per RFC4566 — it just identifies
	// the session, not where to send media.
	if !strings.Contains(body, "c=IN IP4 127.0.0.1") {
		t.Errorf("forwarded SDP missing relay c= line:\n%s", body)
	}
	// Original m=audio 30000 must be replaced with the relay port.
	if strings.Contains(body, "m=audio 30000") {
		t.Errorf("forwarded SDP still contains caller's original audio port 30000:\n%s", body)
	}
	if !strings.Contains(body, "m=audio ") {
		t.Errorf("forwarded SDP missing m=audio line:\n%s", body)
	}

	if h.srv.Media.ActiveSessions() == 0 {
		t.Error("no active media session after anchorMedia()")
	}
}

func TestRTPRelaySymmetric(t *testing.T) {
	h := setupHarness(t)

	// "Alice" — receives and sends RTP from this socket
	aliceConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceConn.Close()
	aliceAddr := aliceConn.LocalAddr().(*net.UDPAddr)

	// "Bob" — analogous
	bobConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer bobConn.Close()
	bobAddr := bobConn.LocalAddr().(*net.UDPAddr)

	// Build an offer/answer pair pointing at unreachable SDP addresses
	// so we can prove symmetric mode latches onto the source addresses
	// from which Alice and Bob actually send.
	offerSDP := fmt.Sprintf("v=0\r\no=alice 1 1 IN IP4 192.0.2.99\r\ns=-\r\nc=IN IP4 192.0.2.99\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n")
	answerSDP := fmt.Sprintf("v=0\r\no=bob 1 1 IN IP4 192.0.2.99\r\ns=-\r\nc=IN IP4 192.0.2.99\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n")

	parsedOffer, _ := sdpParse(offerSDP)
	parsedAnswer, _ := sdpParse(answerSDP)

	sess := h.srv.Media.GetOrCreate("symmetric-test", media.Options{Symmetric: true})
	if err := sess.AnchorOffer(parsedOffer); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(parsedAnswer); err != nil {
		t.Fatal(err)
	}

	stream := sess.Streams[0]
	relayAddrForBob := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: stream.ARtpPort()}
	relayAddrForAlice := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: stream.BRtpPort()}

	// Bob sends to relay's A-side port → relay should forward to Alice's
	// observed source. Alice has not sent yet, so relay drops the first
	// packet (symmetric mode does not use the SDP-advertised address).
	if _, err := bobConn.WriteToUDP([]byte("from-bob-1"), relayAddrForBob); err != nil {
		t.Fatal(err)
	}
	aliceConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	tmp := make([]byte, 65535)
	if _, _, err := aliceConn.ReadFromUDP(tmp); err == nil {
		t.Error("symmetric mode should not deliver before peer source is known")
	}

	// Alice sends; her source is now learned.
	if _, err := aliceConn.WriteToUDP([]byte("from-alice-1"), relayAddrForAlice); err != nil {
		t.Fatal(err)
	}
	// Give the relay's goroutine a moment to consume Alice's packet
	// and store her source address before Bob's next packet arrives.
	time.Sleep(100 * time.Millisecond)

	// Bob's NEXT packet should now be forwarded to Alice's source.
	if _, err := bobConn.WriteToUDP([]byte("from-bob-2"), relayAddrForBob); err != nil {
		t.Fatal(err)
	}
	aliceConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, src, err := aliceConn.ReadFromUDP(tmp)
	if err != nil {
		t.Fatalf("alice did not receive RTP: %v", err)
	}
	if string(tmp[:n]) != "from-bob-2" {
		t.Errorf("unexpected payload: %q", tmp[:n])
	}
	_ = src

	// And alice's earlier packet should have been forwarded to Bob.
	bobConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := bobConn.ReadFromUDP(tmp); err != nil {
		// Alice's first packet was sent before Bob had been heard from,
		// so symmetric mode dropped it — expected. Send another.
		if _, err := aliceConn.WriteToUDP([]byte("from-alice-2"), relayAddrForAlice); err != nil {
			t.Fatal(err)
		}
		bobConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := bobConn.ReadFromUDP(tmp)
		if err != nil {
			t.Fatalf("bob did not receive alice's RTP: %v", err)
		}
		if string(tmp[:n]) != "from-alice-2" {
			t.Errorf("unexpected payload bob received: %q", tmp[:n])
		}
	}

	_, _ = aliceAddr, bobAddr
}

func TestRTPRelayAsymmetric(t *testing.T) {
	h := setupHarness(t)

	aliceConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer aliceConn.Close()
	alicePort := aliceConn.LocalAddr().(*net.UDPAddr).Port

	bobConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer bobConn.Close()
	bobPort := bobConn.LocalAddr().(*net.UDPAddr).Port

	offerSDP := fmt.Sprintf("v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", alicePort)
	answerSDP := fmt.Sprintf("v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", bobPort)

	parsedOffer, _ := sdpParse(offerSDP)
	parsedAnswer, _ := sdpParse(answerSDP)

	sess := h.srv.Media.GetOrCreate("asymmetric-test", media.Options{Symmetric: false})
	if err := sess.AnchorOffer(parsedOffer); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(parsedAnswer); err != nil {
		t.Fatal(err)
	}

	stream := sess.Streams[0]
	relayAddrForBob := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: stream.ARtpPort()}

	// Bob sends — asymmetric mode forwards to Alice's SDP-advertised
	// address even though Alice has never sent anything.
	someOtherSocket, err := net.DialUDP("udp4", nil, relayAddrForBob)
	if err != nil {
		t.Fatal(err)
	}
	defer someOtherSocket.Close()
	if _, err := someOtherSocket.Write([]byte("test-rtp")); err != nil {
		t.Fatal(err)
	}

	aliceConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 65535)
	n, _, err := aliceConn.ReadFromUDP(tmp)
	if err != nil {
		t.Fatalf("alice did not receive RTP in asymmetric mode: %v", err)
	}
	if string(tmp[:n]) != "test-rtp" {
		t.Errorf("unexpected payload: %q", tmp[:n])
	}
}

func TestRportProcessingOnReceive(t *testing.T) {
	h := setupHarness(t)

	// Use a script that just echoes the topmost Via in a header so we
	// can read it via the response.
	script := `
function onRequest(req) {
    sendResponse(200, "OK", {"X-Echo-Via": req.getHeader("Via")});
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	// Use a sent-by host that does NOT match the actual source IP, so
	// "received=" must be inserted; and an empty rport, so it must be
	// filled in with the actual source port.
	branch := fmt.Sprintf("z9hG4bK%d-rport", time.Now().UnixNano())
	msg := fmt.Sprintf(
		"OPTIONS sip:test.local SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP some.where:9999;branch=%s;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"From: <sip:t@test.local>;tag=rt\r\n"+
			"To: <sip:t@test.local>\r\n"+
			"Call-ID: rport-test-1\r\n"+
			"CSeq: 1 OPTIONS\r\n"+
			"Content-Length: 0\r\n\r\n",
		branch,
	)

	resp := h.sendSIP(msg)
	via := extractHeader(resp, "X-Echo-Via")

	if !strings.Contains(via, "received=127.0.0.1") {
		t.Errorf("Via missing received=127.0.0.1: %q", via)
	}
	expectRportPrefix := fmt.Sprintf("rport=%d", h.clientAddr.Port)
	if !strings.Contains(via, expectRportPrefix) {
		t.Errorf("Via rport not filled: want substring %q, got %q", expectRportPrefix, via)
	}
}

// sdpParse is a tiny shim so the test file can call sdp.Parse without
// importing the package directly via a long path.
func sdpParse(s string) (*sdp.SDP, error) { return sdp.Parse([]byte(s)) }

// ---------- playAudio ----------

// writeULawWav generates a tiny 8 kHz µ-law mono WAV file (160
// samples = 20 ms, value 0x00 = loud sample) so the player has
// something well-formed to send.
func writeULawWav(t *testing.T, path string, frames int) {
	t.Helper()
	const samplesPerFrame = 160
	dataBytes := frames * samplesPerFrame
	total := 44 + dataBytes

	buf := make([]byte, total)
	copy(buf[0:4], "RIFF")
	// little-endian RIFF size = total - 8
	binary.LittleEndian.PutUint32(buf[4:8], uint32(total-8))
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)   // fmt chunk size
	binary.LittleEndian.PutUint16(buf[20:22], 7)    // µ-law
	binary.LittleEndian.PutUint16(buf[22:24], 1)    // mono
	binary.LittleEndian.PutUint32(buf[24:28], 8000) // sample rate
	binary.LittleEndian.PutUint32(buf[28:32], 8000) // byte rate
	binary.LittleEndian.PutUint16(buf[32:34], 1)    // block align
	binary.LittleEndian.PutUint16(buf[34:36], 8)    // bits per sample
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataBytes))
	// data: 0x80 is a moderate µ-law sample so the bytes are non-
	// zero and recognizable.
	for i := 44; i < total; i++ {
		buf[i] = 0x80
	}
	if err := os.WriteFile(path, buf, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestPlayAudioAnswersInviteAndStreamsRTP(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	// Caller's RTP listener.
	rtpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rtpConn.Close()
	callerRtpPort := rtpConn.LocalAddr().(*net.UDPAddr).Port

	// Tiny WAV with 50 frames = 1 second of audio.
	tmpDir, err := os.MkdirTemp("", "funsip-play-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	wavPath := filepath.Join(tmpDir, "prompt.wav")
	writeULawWav(t, wavPath, 50)

	script := fmt.Sprintf(`function onRequest(req){
        if (req.method === "INVITE") {
            setupDialog({});
            playAudio(%q, {ringingTime: 0});
            return;
        }
        sendResponse(200, "OK");
    }`, wavPath)
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	callID := "play-1"
	branch := "z9hG4bK-play"
	fromTag := "alice-play"
	offer := fmt.Sprintf(
		"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
		callerRtpPort,
	)
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
			"Content-Type: application/sdp",
			fmt.Sprintf("Content-Length: %d", len(offer)),
		}, offer)

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Expect 100 Trying (auto), then 180 Ringing, then 200 OK.
	gotRinging := false
	gotOK := false
	deadline := time.Now().Add(3 * time.Second)
	var ok200Headers string
	for time.Now().Before(deadline) && (!gotRinging || !gotOK) {
		h.clientConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		msg := string(buf[:n])
		code, _ := parseStatusLine(msg)
		switch code {
		case 180:
			gotRinging = true
		case 200:
			gotOK = true
			ok200Headers = msg
		}
	}
	if !gotRinging {
		t.Error("did not receive 180 Ringing")
	}
	if !gotOK {
		t.Fatal("did not receive 200 OK")
	}

	// 200 OK must carry an SDP that points at our local relay,
	// with PCMU.
	if !strings.Contains(ok200Headers, "m=audio") || !strings.Contains(ok200Headers, "RTP/AVP 0") {
		t.Errorf("200 OK missing PCMU SDP:\n%s", ok200Headers)
	}

	// Read at least a few RTP packets on the caller's port.
	rtpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	count := 0
	rtpBuf := make([]byte, 2048)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && count < 3 {
		rtpConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := rtpConn.ReadFromUDP(rtpBuf)
		if err != nil {
			continue
		}
		if n >= 12 && rtpBuf[0]&0xc0 == 0x80 && rtpBuf[1]&0x7f == 0 {
			// RTPv2, PT=0 (PCMU)
			count++
		}
	}
	if count < 3 {
		t.Errorf("received %d RTP packets from player, want >=3", count)
	}

	// Verify call-start event carries the filename.
	startEv := waitForEvent(t, evCh, "call-start", 3*time.Second)
	if startEv["event.filename"] != wavPath {
		t.Errorf("call-start event.filename: want %q, got %v", wavPath, startEv["event.filename"])
	}

	// Extract the To-tag the 200 OK assigned us, so we can send a
	// well-formed in-dialog BYE.
	toHdr := extractHeader(ok200Headers, "To")
	toTag := extractAuthParam(toHdr, "tag")
	if toTag == "" {
		t.Fatalf("200 OK did not carry a To-tag (RFC3261 §12.1.1):\n%s", ok200Headers)
	}

	// Send BYE — locally-anchored: we expect a 200 OK back, NOT a
	// forward upstream.
	bye := buildInDialogRequest("BYE", "sip:funsip@127.0.0.1", h.clientAddr.Port,
		"alice", "funsip", callID, 2, "z9hG4bK-play-bye", fromTag, toTag,
		nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(bye), target); err != nil {
		t.Fatal(err)
	}

	// And call-end carries filename too.
	endEv := waitForEvent(t, evCh, "call-end", 3*time.Second)
	if endEv["event.filename"] != wavPath {
		t.Errorf("call-end event.filename: want %q, got %v", wavPath, endEv["event.filename"])
	}

	// After BYE, the play session should be gone.
	time.Sleep(100 * time.Millisecond)
	if got := h.srv.Play.ActiveCount(); got != 0 {
		t.Errorf("play sessions after BYE: want 0, got %d", got)
	}
}

// ---------- verifyFromDomain / DNS verification ----------

func TestVerifyFromDomainFailBlocksRelayAttack(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	// Seed the DNS cache: acme.com's "SIP footprint" is one IP that
	// is NOT the test client's address. So any request from the test
	// client with From: *@acme.com should verify as fail.
	h.srv.Verifier.Flush()
	// Inject a fake positive entry directly by issuing a Refresh
	// against a stub resolver. For end-to-end we use the live
	// resolver path with a synthetic domain: the test harness will
	// NXDOMAIN on anything we pick here, which also counts as fail.
	//
	// Simpler: use our own domain for the test in a configuration
	// where the test-client IP is NOT in the DNS footprint. Because
	// the harness binds to 127.0.0.1 and the test client's source
	// IP is also 127.0.0.1, we rely on the NXDOMAIN-as-fail path:
	// the script picks a From domain nobody has heard of and we
	// expect a fail verdict after one background lookup.

	script := `function onRequest(req){
        var v = verifyFromDomain({cacheMiss: "fail"});
        if (v === "fail") {
            sendResponse(403, "From domain not verified");
            return;
        }
        sendResponse(200, "OK");
    }`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"attacker", "x", "verify-relay-1", 1,
		[]string{"From: <sip:attacker@no-such-domain-funsip-test.invalid>;tag=t1"}, "")
	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 403 {
		t.Errorf("want 403 (relay attack blocked), got %d", code)
	}

	// The emitted event (not strictly a specific type — depends on
	// whether call-attempt / auth-failed triggers; OPTIONS alone
	// won't emit one of those). Instead, verify via the verifier's
	// stats that a lookup happened.
	_ = evCh
	waitForStats := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitForStats) {
		if h.srv.Verifier.Stats().Lookups > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("expected at least one DNS lookup to have been issued")
}

func TestVerifyFromDomainAttachesEventAttrs(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")

	evCh := attachEventCollector(t, h)

	// Script challenges auth so an auth-failed event fires, after
	// calling verifyFromDomain — which should stash its verdict as
	// an event attribute via req.SetAttr.
	script := `function onRequest(req){
        verifyFromDomain({cacheMiss: "unknown"});
        if (!authenticate("test.local")) return;
        sendResponse(200, "OK");
    }`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	// Unauthenticated REGISTER triggers 401 + auth-failed event.
	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "verify-attr-1", 1,
		[]string{"Contact: <sip:alice@127.0.0.1:9999>", "Expires: 3600"}, "")
	h.sendSIP(msg)

	ev := waitForEvent(t, evCh, "auth-failed", 2*time.Second)

	v, ok := ev["sip.from_domain.verified"].(string)
	if !ok {
		t.Fatalf("expected sip.from_domain.verified in event, got: %v", ev["sip.from_domain.verified"])
	}
	// Cold-cache first lookup → "unknown"; that's what the test
	// asserts because we configured cacheMiss: "unknown".
	if v != "unknown" {
		t.Errorf("sip.from_domain.verified: want 'unknown' on cold cache, got %q", v)
	}
	if _, ok := ev["sip.from_domain.cached"].(bool); !ok {
		t.Errorf("expected sip.from_domain.cached to be a bool, got %T", ev["sip.from_domain.cached"])
	}
}

// ---------- Rate-limit / blacklist (script `limit`) ----------

func TestLimitDeniesAfterThresholdAndBlacklistsIP(t *testing.T) {
	h := setupHarness(t)

	// Limit: max 3 OPTIONS for the same From-URI within 1 hour;
	// once tripped, deny for 1 hour AND blacklist the source IP.
	if r := h.postText("/deploy", `function onRequest(req){
        limit(req.ip + '#' + req.from.uri, {window: 3600, maxCount: 3, ttl: 3600, blacklist: true});
        sendResponse(200, "OK");
    }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	// Send 4 OPTIONS with the same From URI; first three get 200,
	// the fourth gets 403.
	for i := 1; i <= 4; i++ {
		msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
			"alice", "x", fmt.Sprintf("limit-%d", i), i, nil, "")
		resp := h.sendSIP(msg)
		code, _ := parseStatusLine(resp)
		want := 200
		if i == 4 {
			want = 403
		}
		if code != want {
			t.Errorf("hit %d: want %d, got %d\n%s", i, want, code, resp)
		}
	}

	// After the limit trips, ANY request from the same IP — even a
	// completely unrelated key (different From) — must be denied
	// because blacklist:true was set.
	other := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"different-user", "x", "limit-other", 99, nil, "")
	resp := h.sendSIP(other)
	code, _ := parseStatusLine(resp)
	if code != 403 {
		t.Errorf("blacklisted IP, unrelated key: want 403, got %d\n%s", code, resp)
	}
}

func TestLimitWithoutBlacklistDoesNotAffectOtherKeys(t *testing.T) {
	h := setupHarness(t)

	if r := h.postText("/deploy", `function onRequest(req){
        limit(req.from.uri, {window: 3600, maxCount: 2, ttl: 3600 /* no blacklist */});
        sendResponse(200, "OK");
    }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	// Trip the limit on user "alice".
	for i := 1; i <= 3; i++ {
		msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
			"alice", "x", fmt.Sprintf("nobl-%d", i), i, nil, "")
		h.sendSIP(msg)
	}

	// A request from the same IP but a different From URI must NOT
	// be denied because blacklist was not set.
	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"bob", "x", "nobl-other", 99, nil, "")
	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 200 {
		t.Errorf("non-blacklisted limit must not affect a different From URI: want 200, got %d", code)
	}
}

// ---------- Script & INVITE-transaction timeouts ----------

func TestScriptTimeoutNonInvite(t *testing.T) {
	h := setupHarness(t)
	h.srv.Script.SetTimeout(150 * time.Millisecond)

	// Infinite loop in JS — the watchdog must abort it.
	if r := h.postText("/deploy", `function onRequest(req){ while(true){} }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "tester", "script-timeout-opt", 1, nil, "")
	resp := h.sendSIPFinal(msg)
	code, _ := parseStatusLine(resp)
	if code != 408 {
		t.Errorf("script-timeout OPTIONS: want 408, got %d\n%s", code, resp)
	}
}

func TestScriptTimeoutInviteCancelsBranches(t *testing.T) {
	h := setupHarness(t)
	h.srv.Script.SetTimeout(200 * time.Millisecond)

	// Sink that swallows everything but counts received methods.
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port
	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Forward first, THEN spin — so the watchdog catches the loop
	// after a real client transaction has been created upstream.
	if r := h.postText("/deploy", `function onRequest(req){
        var c = lookup();
        if (c.length > 0) proxy(c[0]);
        while(true){}
    }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	invite := buildRequest("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", "script-timeout-invite", 1,
		[]string{fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port)}, "")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Drain whatever arrives at the sink — first the forwarded INVITE,
	// then (after the script is interrupted) the proxy-generated CANCEL.
	var sawInvite, sawCancel bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(sawInvite && sawCancel) {
		sinkConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := sinkConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		first := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
		switch {
		case strings.HasPrefix(first, "INVITE "):
			sawInvite = true
		case strings.HasPrefix(first, "CANCEL "):
			sawCancel = true
		}
	}
	if !sawInvite {
		t.Error("sink did not receive forwarded INVITE")
	}
	if !sawCancel {
		t.Error("sink did not receive CANCEL after script timeout")
	}

	// UAC must receive 408 (after the auto-100 Trying).
	got408 := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !got408 {
		h.clientConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		code, _ := parseStatusLine(string(buf[:n]))
		if code == 408 {
			got408 = true
		}
	}
	if !got408 {
		t.Error("UAC did not receive 408 after script timeout")
	}
}

func TestInviteTransactionTimeoutCancelsBranches(t *testing.T) {
	h := setupHarness(t)
	// Short INVITE-transaction timeout for the test.
	h.srv.TxLayer.SetInviteTimeout(400 * time.Millisecond)

	// Sink that ACCEPTS but never replies — this is the "stuck
	// upstream" case the cap is meant to handle.
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if r := h.postText("/deploy", `function onRequest(req){
        var c = lookup();
        if (c.length > 0) proxy(c[0]); else sendResponse(404);
    }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	invite := buildRequest("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", "tx-timeout-invite", 1,
		[]string{fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Sink should receive INVITE, then (after timeout) a CANCEL.
	var sawInvite, sawCancel bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(sawInvite && sawCancel) {
		sinkConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := sinkConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		first := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
		switch {
		case strings.HasPrefix(first, "INVITE "):
			sawInvite = true
		case strings.HasPrefix(first, "CANCEL "):
			sawCancel = true
		}
	}
	if !sawInvite {
		t.Error("sink did not receive forwarded INVITE")
	}
	if !sawCancel {
		t.Error("sink did not receive CANCEL after invite-transaction timeout")
	}

	// UAC must receive 408.
	got408 := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !got408 {
		h.clientConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		code, _ := parseStatusLine(string(buf[:n]))
		if code == 408 {
			got408 = true
		}
	}
	if !got408 {
		t.Error("UAC did not receive 408 after invite-transaction timeout")
	}
}

// ---------- RTP analyzer (PCAP + WAV + DTMF + QoS) ----------

// rtpPacket builds a minimal RTPv2 packet (12-byte header + payload)
// for use in tests.
func rtpPacket(pt uint8, seq uint16, ts uint32, ssrc uint32, payload []byte) []byte {
	pkt := make([]byte, 12+len(payload))
	pkt[0] = 0x80 // V=2, no padding/extension/CSRC
	pkt[1] = pt & 0x7f
	pkt[2] = byte(seq >> 8)
	pkt[3] = byte(seq)
	pkt[4] = byte(ts >> 24)
	pkt[5] = byte(ts >> 16)
	pkt[6] = byte(ts >> 8)
	pkt[7] = byte(ts)
	pkt[8] = byte(ssrc >> 24)
	pkt[9] = byte(ssrc >> 16)
	pkt[10] = byte(ssrc >> 8)
	pkt[11] = byte(ssrc)
	copy(pkt[12:], payload)
	return pkt
}

// dtmfPayload builds an RFC4733 telephone-event payload.
func dtmfPayload(event uint8, end bool, volume uint8, duration uint16) []byte {
	p := make([]byte, 4)
	p[0] = event
	p[1] = volume & 0x3f
	if end {
		p[1] |= 0x80
	}
	p[2] = byte(duration >> 8)
	p[3] = byte(duration)
	return p
}

func TestAnalyzerDTMFAndQoSInCallEnd(t *testing.T) {
	h := setupHarness(t)

	// Wire artifact dir into the proxy (the live server always
	// sets it; the harness leaves it empty).
	mediaDir, err := os.MkdirTemp("", "funsip-media-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(mediaDir)
	h.srv.Proxy.SetMediaDir(mediaDir)

	evCh := attachEventCollector(t, h)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `function onRequest(req){
        if (req.method === "INVITE") {
            setupDialog({});
            anchorMedia({pcap: true, wav: true, dtmf: true, qos: true});
            var c = lookup();
            if (c.length > 0) proxy(c[0]);
            else sendResponse(404);
            return;
        }
        sendResponse(405);
    }`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	callID := "rtp-analyzer-1"
	branch := "z9hG4bK-rtp-analyzer"
	fromTag := "alice-rtpa-tag"

	// Offer SDP advertises PCMU (PT 0) and telephone-event (PT 101).
	// We bind a "caller" socket whose port the proxy will rewrite.
	callerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer callerConn.Close()
	callerRtpPort := callerConn.LocalAddr().(*net.UDPAddr).Port
	offer := fmt.Sprintf("v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n", callerRtpPort)

	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
			"Content-Type: application/sdp",
			fmt.Sprintf("Content-Length: %d", len(offer)),
		}, offer)

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Read forwarded INVITE on sink to learn the relay's A-side rtp
	// port (that is the port the sink would send to to reach alice).
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}
	fwdInv := string(buf[:n])
	bodyIdx := strings.Index(fwdInv, "\r\n\r\n")
	if bodyIdx < 0 {
		t.Fatal("forwarded INVITE has no body")
	}
	relayBody := fwdInv[bodyIdx+4:]
	relayParsed, err := sdp.Parse([]byte(relayBody))
	if err != nil {
		t.Fatalf("parse relay SDP: %v", err)
	}
	relayARtpPort := relayParsed.Media[0].Port

	// Pump synthetic RTP into the relay's A-side port (so the
	// analyzer's "speaker B" tracker registers them — but that's an
	// implementation detail; what matters is that DTMF + QoS records
	// flow). Send 5 PCMU packets, then 3 DTMF packets for digit "5"
	// (end bit on last 3), then 5 more PCMU packets. Skip seq 7 to
	// induce one packet "loss".
	rtpDst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayARtpPort}

	pcmuPayload := make([]byte, 160) // 20ms at 8kHz
	for i := range pcmuPayload {
		pcmuPayload[i] = 0xFF // µ-law silence
	}

	send := func(seq uint16, ts uint32, pt uint8, payload []byte) {
		t.Helper()
		if _, err := callerConn.WriteToUDP(rtpPacket(pt, seq, ts, 0xCAFE, payload), rtpDst); err != nil {
			t.Fatal(err)
		}
	}

	// 5 audio packets, sequential
	for i := uint16(1); i <= 5; i++ {
		send(i, uint32(i)*160, 0, pcmuPayload)
	}
	// 3 DTMF packets for digit 5, all with end bit, same RTP timestamp
	dtmfTS := uint32(6) * 160
	send(6, dtmfTS, 101, dtmfPayload(5, true, 10, 320)) // 320 ts units = 40ms
	send(7, dtmfTS, 101, dtmfPayload(5, true, 10, 320))
	send(8, dtmfTS, 101, dtmfPayload(5, true, 10, 320))
	// More audio, with one gap (skip seq 10 to simulate loss)
	send(9, uint32(9)*160, 0, pcmuPayload)
	send(11, uint32(11)*160, 0, pcmuPayload)
	send(12, uint32(12)*160, 0, pcmuPayload)

	// Give the relay time to process.
	time.Sleep(200 * time.Millisecond)

	// Send BYE to close the dialog and trigger call-end emission.
	bye := buildInDialogRequest("BYE", "sip:bob@127.0.0.1", h.clientAddr.Port,
		"alice", "bob", callID, 2, "z9hG4bK-rtpa-bye", fromTag, "bob-tag-rtpa",
		nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(bye), target); err != nil {
		t.Fatal(err)
	}

	ev := waitForEvent(t, evCh, "call-end", 3*time.Second)
	mediaRaw, ok := ev["event.media"]
	if !ok {
		t.Fatalf("call-end event has no event.media field: %+v", ev)
	}
	mediaMap, ok := mediaRaw.(map[string]interface{})
	if !ok {
		t.Fatalf("event.media has unexpected type %T", mediaRaw)
	}

	// DTMF: at least one digit reported as "5".
	dtmfRaw, ok := mediaMap["dtmf"].([]interface{})
	if !ok || len(dtmfRaw) == 0 {
		t.Fatalf("call-end media.dtmf missing or empty: %#v", mediaMap["dtmf"])
	}
	first := dtmfRaw[0].(map[string]interface{})
	if first["digit"] != "5" {
		t.Errorf("DTMF digit: want \"5\", got %v", first["digit"])
	}
	if pkts, _ := first["packet_count"].(float64); pkts < 3 {
		t.Errorf("DTMF packet_count: want >=3, got %v", pkts)
	}
	if ends, _ := first["end_packets"].(float64); ends < 3 {
		t.Errorf("DTMF end_packets: want >=3, got %v", ends)
	}
	if had, _ := first["had_end"].(bool); !had {
		t.Error("DTMF had_end: want true")
	}
	// 320 ts units / 8000 Hz = 40 ms exactly — should not trigger
	// "duration_too_short" (< 40 ms = error).
	if errsRaw, ok := first["errors"].([]interface{}); ok {
		for _, e := range errsRaw {
			if e == "duration_too_short" || e == "missing_end_flag" {
				t.Errorf("DTMF unexpected error %v", e)
			}
		}
	}

	// QoS: should have packets received and a non-zero MoS.
	qosRaw, ok := mediaMap["qos"].(map[string]interface{})
	if !ok {
		t.Fatalf("call-end media.qos missing: %#v", mediaMap["qos"])
	}
	if recv, _ := qosRaw["packets_received"].(float64); recv < 5 {
		t.Errorf("QoS packets_received: want >=5, got %v", recv)
	}
	if mos, _ := qosRaw["mos"].(float64); mos <= 1.0 {
		t.Errorf("QoS mos: want >1.0, got %v", mos)
	}

	// Wav files referenced (the call-end event references them
	// before they're closed; closure happens on session cleanup).
	if wavRaw, ok := mediaMap["wav"].([]interface{}); !ok || len(wavRaw) == 0 {
		t.Errorf("call-end media.wav missing or empty: %#v", mediaMap["wav"])
	}
	// PCAP file referenced.
	if pcapPath, _ := mediaMap["pcap"].(string); pcapPath == "" {
		t.Errorf("call-end media.pcap missing")
	}

	// After cleanup, the WAV files on disk should exist with the
	// canonical RIFF header. We trigger cleanup by terminating the
	// dialog, which the BYE already did.
	time.Sleep(200 * time.Millisecond)
	entries, _ := os.ReadDir(mediaDir)
	var wavFound, pcapFound bool
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".wav") {
			f, err := os.Open(filepath.Join(mediaDir, e.Name()))
			if err == nil {
				hdr := make([]byte, 4)
				_, _ = f.Read(hdr)
				f.Close()
				if string(hdr) == "RIFF" {
					wavFound = true
				}
			}
		}
		if strings.HasSuffix(e.Name(), ".pcap") {
			pcapFound = true
		}
	}
	if !wavFound {
		t.Error("expected at least one .wav file with RIFF header in media dir")
	}
	if !pcapFound {
		t.Error("expected a .pcap file in media dir")
	}
}

// ---------- Event emission ----------

// attachEventCollector replaces the harness's events sink with one
// that POSTs to a local httptest.Server. Returned channel receives
// every event the proxy/registrar/dialog manager emits while the
// test is running.
func attachEventCollector(t *testing.T, h *harness) <-chan events.Event {
	t.Helper()
	ch := make(chan events.Event, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ev := events.Event{}
		if err := json.Unmarshal(body, &ev); err == nil {
			select {
			case ch <- ev:
			default:
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	if h.srv.Events != nil {
		h.srv.Events.Close()
	}
	sink := events.NewSink(srv.URL)
	t.Cleanup(sink.Close)
	h.srv.Events = sink
	h.srv.Proxy.SetEventSink(sink)
	h.srv.Registrar.SetEventSink(sink)
	h.srv.Dialogs.SetEventSink(sink)
	return ch
}

// waitForEvent reads from ch until an event whose "type" key matches
// `want` is seen or the deadline elapses. Other types in flight are
// silently drained.
func waitForEvent(t *testing.T, ch <-chan events.Event, want string, timeout time.Duration) events.Event {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-ch:
			if ev.Type() == want {
				return ev
			}
		case <-timer.C:
			t.Fatalf("did not receive %q event within %v", want, timeout)
			return nil
		}
	}
}

func TestEventAuthFailed(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")
	evCh := attachEventCollector(t, h)

	// REGISTER without credentials — server replies 401 — event fires.
	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		"alice", "alice", "ev-authfail-1", 1,
		[]string{"Contact: <sip:alice@127.0.0.1:9999>", "Expires: 3600"}, "")
	resp := h.sendSIP(msg)
	if code, _ := parseStatusLine(resp); code != 401 {
		t.Fatalf("want 401, got %d", code)
	}

	ev := waitForEvent(t, evCh, "auth-failed", 2*time.Second)
	if ev["sip.response.status"] != float64(401) {
		t.Errorf("auth-failed sip.response.status: want 401, got %v", ev["sip.response.status"])
	}
	if ev["sip.request.method"] != "REGISTER" {
		t.Errorf("auth-failed sip.request.method: want REGISTER, got %v", ev["sip.request.method"])
	}
	if _, ok := ev["sip.request.sig"].(string); !ok {
		t.Errorf("auth-failed event missing sip.request.sig: %v", ev["sip.request.sig"])
	}
}

// sendSIPFinal is like sendSIP but skips 1xx provisional responses.
func (h *harness) sendSIPFinal(msg string) string {
	h.t.Helper()
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		h.t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 65535)
	for time.Now().Before(deadline) {
		h.clientConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		resp := string(buf[:n])
		code, _ := parseStatusLine(resp)
		if code >= 200 {
			return resp
		}
	}
	h.t.Fatal("no final SIP response")
	return ""
}

func TestEventCallAttempt(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	if r := h.postText("/deploy", `function onRequest(req){ sendResponse(486, "Busy Here"); }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("INVITE", "sip:x@test.local", h.clientAddr.Port,
		"caller", "callee", "ev-callattempt-1", 1,
		[]string{fmt.Sprintf("Contact: <sip:caller@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	if code, _ := parseStatusLine(h.sendSIPFinal(msg)); code != 486 {
		t.Fatalf("want 486, got %d", code)
	}

	ev := waitForEvent(t, evCh, "call-attempt", 2*time.Second)
	if ev["sip.response.status"] != float64(486) {
		t.Errorf("call-attempt sip.response.status: want 486, got %v", ev["sip.response.status"])
	}
	if ev["sip.request.method"] != "INVITE" {
		t.Errorf("call-attempt sip.request.method: want INVITE, got %v", ev["sip.request.method"])
	}
}

func TestEventCallStart(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	if r := h.postText("/deploy", `function onRequest(req){ sendResponse(200, "OK"); }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("INVITE", "sip:x@test.local", h.clientAddr.Port,
		"caller", "callee", "ev-callstart-1", 1,
		[]string{fmt.Sprintf("Contact: <sip:caller@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	if code, _ := parseStatusLine(h.sendSIPFinal(msg)); code != 200 {
		t.Fatalf("want 200, got %d", code)
	}

	ev := waitForEvent(t, evCh, "call-start", 2*time.Second)
	if ev["sip.response.status"] != float64(200) {
		t.Errorf("call-start sip.response.status: want 200, got %v", ev["sip.response.status"])
	}
}

func TestEventCallEndOnBYE(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if r := h.postText("/deploy", `function onRequest(req){
        if (req.method === "INVITE") {
            setupDialog({});
            var c = lookup();
            if (c.length > 0) proxy(c[0]);
            else sendResponse(404);
            return;
        }
        sendResponse(405);
    }`); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	callID := "ev-callend-1"
	branch := "z9hG4bK-ev-callend"
	fromTag := "alice-ev-tag"
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Drain forwarded INVITE on sink.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := sinkConn.ReadFromUDP(make([]byte, 65535)); err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}

	bye := buildInDialogRequest("BYE", "sip:bob@127.0.0.1", h.clientAddr.Port,
		"alice", "bob", callID, 2, "z9hG4bK-bye", fromTag, "bob-tag",
		nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(bye), target); err != nil {
		t.Fatal(err)
	}

	ev := waitForEvent(t, evCh, "call-end", 2*time.Second)
	if ev["sip.call_id"] != callID {
		t.Errorf("call-end sip.call_id: want %q, got %v", callID, ev["sip.call_id"])
	}
	if ev["sip.originator"] != "caller-terminated" {
		t.Errorf("call-end sip.originator: want caller-terminated, got %v", ev["sip.originator"])
	}
}

func TestEventRegNew(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")
	evCh := attachEventCollector(t, h)

	registerUser(t, h, "alice", "secret", "ev-regnew", 1)

	ev := waitForEvent(t, evCh, "reg-new", 2*time.Second)
	if ev["attrs.aor"] != "sip:alice@test.local" {
		t.Errorf("reg-new attrs.aor: %v", ev["attrs.aor"])
	}
	if ev["sip.contact"] == nil || ev["sip.contact"] == "" {
		t.Errorf("reg-new sip.contact missing")
	}
}

func TestEventRegDel(t *testing.T) {
	h := setupHarness(t)
	h.addSubscriber("alice", "test.local", "secret")
	evCh := attachEventCollector(t, h)

	// First register — drain reg-new.
	registerUser(t, h, "alice", "secret", "ev-regdel", 1)
	waitForEvent(t, evCh, "reg-new", 2*time.Second)

	// Now de-register: send REGISTER with Expires: 0.
	deRegister(t, h, "alice", "secret", "ev-regdel-off", 3)

	ev := waitForEvent(t, evCh, "reg-del", 2*time.Second)
	if ev["attrs.aor"] != "sip:alice@test.local" {
		t.Errorf("reg-del attrs.aor: %v", ev["attrs.aor"])
	}
}

func TestEventRegExpired(t *testing.T) {
	h := setupHarness(t)
	evCh := attachEventCollector(t, h)

	// Insert a binding that's already expired.
	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:gone@test.local",
		Contact:      "sip:gone@1.2.3.4:5060",
		ExpiresAt:    time.Now().Add(-time.Second),
		ReceivedIP:   "1.2.3.4",
		ReceivedPort: 5060,
		Transport:    "UDP",
		CallID:       "ev-regexp-1",
	}); err != nil {
		t.Fatal(err)
	}

	h.srv.Registrar.SweepExpired()

	ev := waitForEvent(t, evCh, "reg-expired", 2*time.Second)
	if ev["attrs.aor"] != "sip:gone@test.local" {
		t.Errorf("reg-expired attrs.aor: %v", ev["attrs.aor"])
	}
}

// deRegister authenticates a REGISTER with Expires: 0 to remove a
// binding. Expects a 200 response.
func deRegister(t *testing.T, h *harness, username, password, callID string, cseq int) {
	t.Helper()
	contact := fmt.Sprintf("Contact: <sip:%s@127.0.0.1:%d>", username, h.clientAddr.Port)
	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		username, username, callID, cseq,
		[]string{contact, "Expires: 0"}, "")
	resp := h.sendSIP(msg)
	if code, _ := parseStatusLine(resp); code != 401 {
		t.Fatalf("expected 401 first, got %d", code)
	}
	nonce := extractAuthParam(extractHeader(resp, "WWW-Authenticate"), "nonce")
	authHeader := buildDigestAuth(username, "test.local", password, nonce, "REGISTER", "sip:test.local")
	msg2 := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		username, username, callID+"b", cseq+1,
		[]string{contact, "Expires: 0", "Authorization: " + authHeader}, "")
	resp2 := h.sendSIP(msg2)
	if code, _ := parseStatusLine(resp2); code != 200 {
		t.Fatalf("de-register: want 200, got %d\n%s", code, resp2)
	}
}

// ---------- TCP connection reuse / alias table ----------

func TestTCPInboundConnectionReused(t *testing.T) {
	h := setupHarness(t)

	// Open a single TCP connection to the proxy and pipeline two
	// OPTIONS requests on it. Both responses must come back on the
	// same connection, and the alias table must hold exactly one
	// entry for the duration.
	conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", h.sipPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	clientPort := conn.LocalAddr().(*net.TCPAddr).Port

	send := func(callID string) {
		t.Helper()
		req := fmt.Sprintf(
			"OPTIONS sip:test.local SIP/2.0\r\n"+
				"Via: SIP/2.0/TCP 127.0.0.1:%d;branch=z9hG4bK-tcp-%s;rport\r\n"+
				"Max-Forwards: 70\r\n"+
				"From: <sip:t@test.local>;tag=tcp-%s\r\n"+
				"To: <sip:t@test.local>\r\n"+
				"Call-ID: %s\r\n"+
				"CSeq: 1 OPTIONS\r\n"+
				"Content-Length: 0\r\n\r\n",
			clientPort, callID, callID, callID,
		)
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
	}

	send("tcp-reuse-1")
	send("tcp-reuse-2")

	// Read two responses off the SAME connection. Use a bufio.Reader
	// with the same SIP framing the server uses internally.
	reader := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		msg, err := readSIPFromTCP(reader)
		if err != nil {
			t.Fatalf("read %d: %v", i+1, err)
		}
		code, _ := parseStatusLine(msg)
		if code != 200 {
			t.Errorf("response %d: want 200, got %d", i+1, code)
		}
	}

	// Give the accept goroutine a moment to register the conn.
	time.Sleep(50 * time.Millisecond)
	if got := h.srv.Transport.GetStats().TCPConnections; got != 1 {
		t.Errorf("alias table size: want 1, got %d", got)
	}
}

func TestTCPOutboundConnectionReused(t *testing.T) {
	h := setupHarness(t)

	// A TCP "sink" with an Accept counter. Two forwards from the
	// proxy to this address must produce exactly ONE accepted
	// connection at the sink because the proxy reuses its alias
	// table entry.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sinkAddr := listener.Addr().String()
	_, sinkPortStr, _ := net.SplitHostPort(sinkAddr)
	sinkPort, _ := strconv.Atoi(sinkPortStr)

	var (
		acceptMu     sync.Mutex
		accepts      int
		messages     = make(chan string, 4)
		acceptedConn net.Conn
	)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			acceptMu.Lock()
			accepts++
			if acceptedConn == nil {
				acceptedConn = c
			}
			acceptMu.Unlock()

			go func(c net.Conn) {
				r := bufio.NewReader(c)
				for {
					m, err := readSIPFromTCP(r)
					if err != nil {
						return
					}
					messages <- m
				}
			}(c)
		}
	}()

	script := fmt.Sprintf(`
function onRequest(req) {
    proxyTo("127.0.0.1:%d", "TCP");
}`, sinkPort)
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	for i := 1; i <= 2; i++ {
		req := buildRequest("MESSAGE", "sip:t@test.local", h.clientAddr.Port,
			"a", "b", fmt.Sprintf("tcp-out-%d", i), i,
			[]string{"Content-Type: text/plain"}, "hi")
		if _, err := h.clientConn.WriteToUDP([]byte(req), target); err != nil {
			t.Fatal(err)
		}
	}

	// Wait for both forwarded messages to land at the sink.
	for got := 0; got < 2; got++ {
		select {
		case <-messages:
		case <-time.After(2 * time.Second):
			t.Fatalf("only received %d/2 forwarded messages", got)
		}
	}

	acceptMu.Lock()
	got := accepts
	acceptMu.Unlock()
	if got != 1 {
		t.Errorf("sink accepted %d connections — proxy did not reuse the cached TCP socket", got)
	}

	if got := h.srv.Transport.GetStats().TCPConnections; got != 1 {
		t.Errorf("alias table size after two forwards: want 1, got %d", got)
	}
}

func TestTCPBrokenConnectionRedialed(t *testing.T) {
	h := setupHarness(t)

	// Sink that closes the connection right after accepting it. The
	// first forward will succeed at the proxy's Write (the close races
	// with the write) but the next attempt will likely find the entry
	// broken. To make the test deterministic, we forward once, wait
	// for the sink to close, then forward again and assert that the
	// proxy redials and the second forward arrives at a fresh accept.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, sinkPortStr, _ := net.SplitHostPort(listener.Addr().String())
	sinkPort, _ := strconv.Atoi(sinkPortStr)

	var (
		acceptMu sync.Mutex
		accepts  int
		closed   = make(chan struct{}, 4)
		messages = make(chan string, 4)
	)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			acceptMu.Lock()
			accepts++
			n := accepts
			acceptMu.Unlock()

			// First connection: read one message, then close to force
			// the proxy to redial on the next forward. Subsequent
			// connections stay open.
			go func(c net.Conn, isFirst bool) {
				r := bufio.NewReader(c)
				m, err := readSIPFromTCP(r)
				if err == nil {
					messages <- m
				}
				if isFirst {
					c.Close()
					closed <- struct{}{}
					return
				}
				for {
					m, err := readSIPFromTCP(r)
					if err != nil {
						return
					}
					messages <- m
				}
			}(c, n == 1)
		}
	}()

	script := fmt.Sprintf(`
function onRequest(req) {
    proxyTo("127.0.0.1:%d", "TCP");
}`, sinkPort)
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	send := func(i int) {
		t.Helper()
		req := buildRequest("MESSAGE", "sip:t@test.local", h.clientAddr.Port,
			"a", "b", fmt.Sprintf("tcp-redial-%d", i), i,
			[]string{"Content-Type: text/plain"}, "hi")
		if _, err := h.clientConn.WriteToUDP([]byte(req), target); err != nil {
			t.Fatal(err)
		}
	}

	send(1)
	select {
	case <-messages:
	case <-time.After(2 * time.Second):
		t.Fatal("first forward did not arrive at sink")
	}
	// Wait for the sink to close its end so the proxy's cached entry
	// is now stale.
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("sink did not close first connection")
	}
	// Give the proxy's read loop time to observe the close and prune
	// the alias table.
	time.Sleep(150 * time.Millisecond)

	send(2)
	select {
	case <-messages:
	case <-time.After(2 * time.Second):
		t.Fatal("second forward did not arrive — proxy did not redial")
	}

	acceptMu.Lock()
	got := accepts
	acceptMu.Unlock()
	if got < 2 {
		t.Errorf("expected the proxy to redial after broken connection, but sink only accepted %d", got)
	}
}

// readSIPFromTCP is a tiny test helper that frames a SIP message off a
// TCP connection: read headers until blank line, then read
// Content-Length bytes of body.
func readSIPFromTCP(r *bufio.Reader) (string, error) {
	var (
		buf      bytes.Buffer
		clen     int
		clenSeen bool
	)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		buf.WriteString(line)
		trim := strings.TrimSpace(line)
		if !clenSeen && strings.HasPrefix(strings.ToLower(trim), "content-length") {
			parts := strings.SplitN(trim, ":", 2)
			if len(parts) == 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
					clen = n
					clenSeen = true
				}
			}
		}
		if trim == "" {
			break
		}
	}
	if clen > 0 {
		body := make([]byte, clen)
		if _, err := io.ReadFull(r, body); err != nil {
			return "", err
		}
		buf.Write(body)
	}
	return buf.String(), nil
}

// ---------- proxy() options: recordRoute ----------

func TestProxyRecordRouteDefaultOn(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:dst@test.local",
		Contact:      fmt.Sprintf("sip:dst@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// proxy() without an opts object — Record-Route must be present.
	script := `
function onRequest(req) {
    var c = lookup();
    if (c.length > 0) proxy(c[0]);
    else sendResponse(404);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("MESSAGE", "sip:dst@test.local", h.clientAddr.Port,
		"src", "dst", "rr-default", 1,
		[]string{"Content-Type: text/plain"}, "hi")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded message: %v", err)
	}
	fwd := string(buf[:n])
	rr := extractHeader(fwd, "Record-Route")
	if rr == "" {
		t.Errorf("expected Record-Route in forwarded request:\n%s", fwd)
	}
	if !strings.Contains(rr, ";lr") {
		t.Errorf("Record-Route must use loose-routing (;lr), got: %q", rr)
	}
}

func TestProxyRecordRouteSuppressed(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:dst@test.local",
		Contact:      fmt.Sprintf("sip:dst@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `
function onRequest(req) {
    var c = lookup();
    if (c.length > 0) proxy(c[0], {recordRoute: false});
    else sendResponse(404);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	msg := buildRequest("MESSAGE", "sip:dst@test.local", h.clientAddr.Port,
		"src", "dst", "rr-off", 1, nil, "")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded message: %v", err)
	}
	fwd := string(buf[:n])
	if rr := extractHeader(fwd, "Record-Route"); rr != "" {
		t.Errorf("Record-Route should be suppressed by recordRoute:false, got: %q\n%s", rr, fwd)
	}
}

func TestProxyRecordRouteExplicitTrue(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	// proxy() with no destination but explicit recordRoute:true.
	// The request URI points at the sink directly.
	script := `
function onRequest(req) {
    proxy({recordRoute: true});
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy: %v", r)
	}

	ruri := fmt.Sprintf("sip:dst@127.0.0.1:%d", sinkPort)
	msg := buildRequest("MESSAGE", ruri, h.clientAddr.Port,
		"src", "dst", "rr-true", 1, nil, "")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(msg), target); err != nil {
		t.Fatal(err)
	}

	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded message: %v", err)
	}
	fwd := string(buf[:n])
	rr := extractHeader(fwd, "Record-Route")
	if rr == "" {
		t.Errorf("recordRoute:true must produce Record-Route:\n%s", fwd)
	}
	if !strings.Contains(rr, ";lr") {
		t.Errorf("Record-Route must use ;lr loose-routing, got: %q", rr)
	}
}

// ---------- RTCP signaling mode tests ----------

func TestRTCPImplicitPortAllocationIsConsecutive(t *testing.T) {
	h := setupHarness(t)

	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
	answer := "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"
	po, _ := sdp.Parse([]byte(offer))
	pa, _ := sdp.Parse([]byte(answer))

	sess := h.srv.Media.GetOrCreate("rtcp-implicit", media.Options{Symmetric: true, IdleTimeout: time.Hour})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(pa); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]

	if stream.ARtcpPort() != stream.ARtpPort()+1 {
		t.Errorf("A-side: rtcp port (%d) must be rtp port + 1 (%d)", stream.ARtcpPort(), stream.ARtpPort()+1)
	}
	if stream.BRtcpPort() != stream.BRtpPort()+1 {
		t.Errorf("B-side: rtcp port (%d) must be rtp port + 1 (%d)", stream.BRtcpPort(), stream.BRtpPort()+1)
	}

	// Implicit RTCP: the rewritten SDP should not contain a=rtcp
	// (because peer's implicit rtp+1 already lands on our rtcp port).
	rendered := string(po.Bytes())
	if strings.Contains(rendered, "a=rtcp:") {
		t.Errorf("implicit-RTCP SDP should not have a=rtcp after rewrite:\n%s", rendered)
	}
	rendered = string(pa.Bytes())
	if strings.Contains(rendered, "a=rtcp:") {
		t.Errorf("implicit-RTCP answer should not have a=rtcp after rewrite:\n%s", rendered)
	}
}

func TestRTCPExplicitAttrRewritten(t *testing.T) {
	h := setupHarness(t)

	// Original SDP has a=rtcp with a non-default port (NOT rtp+1).
	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=rtcp:30005 IN IP4 127.0.0.1\r\n"
	po, _ := sdp.Parse([]byte(offer))

	sess := h.srv.Media.GetOrCreate("rtcp-explicit", media.Options{Symmetric: true, IdleTimeout: time.Hour})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]

	port, _, ok := po.Media[0].RTCPAttr()
	if !ok {
		t.Fatal("rewritten SDP missing a=rtcp attribute")
	}
	if port != stream.ARtcpPort() {
		t.Errorf("a=rtcp port = %d, want relay's a-rtcp port %d", port, stream.ARtcpPort())
	}
}

func TestRTCPMuxPreserved(t *testing.T) {
	h := setupHarness(t)

	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=rtcp-mux\r\n"
	answer := "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtcp-mux\r\n"
	po, _ := sdp.Parse([]byte(offer))
	pa, _ := sdp.Parse([]byte(answer))

	sess := h.srv.Media.GetOrCreate("rtcp-mux", media.Options{Symmetric: true, IdleTimeout: time.Hour})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(pa); err != nil {
		t.Fatal(err)
	}

	for _, parsed := range []*sdp.SDP{po, pa} {
		rendered := string(parsed.Bytes())
		if !strings.Contains(rendered, "a=rtcp-mux") {
			t.Errorf("rtcp-mux dropped from rewrite:\n%s", rendered)
		}
		// With rtcp-mux and no original explicit a=rtcp, the rewrite
		// must NOT introduce one (RFC5761: SHOULD NOT).
		if strings.Contains(rendered, "a=rtcp:") {
			t.Errorf("rtcp-mux + implicit should not produce a=rtcp:\n%s", rendered)
		}
	}
}

func TestRTCPMuxWithExplicitRtcpAttrAlignsToRtpPort(t *testing.T) {
	h := setupHarness(t)

	// RFC5761 §5.1.3: when rtcp-mux is used, an explicit a=rtcp port
	// MUST equal the rtp port. We're given a (technically invalid)
	// SDP where a=rtcp differs; the rewrite must still produce a
	// valid mux SDP (a=rtcp port == m= port).
	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=rtcp-mux\r\na=rtcp:30000\r\n"
	po, _ := sdp.Parse([]byte(offer))

	sess := h.srv.Media.GetOrCreate("rtcp-mux-explicit", media.Options{Symmetric: true, IdleTimeout: time.Hour})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]

	rendered := string(po.Bytes())
	if !strings.Contains(rendered, "a=rtcp-mux") {
		t.Errorf("rtcp-mux dropped:\n%s", rendered)
	}
	port, _, _ := po.Media[0].RTCPAttr()
	if port != stream.ARtpPort() {
		t.Errorf("with mux, a=rtcp port (%d) must equal m= rtp port (%d)", port, stream.ARtpPort())
	}
}

func TestRTCPPacketFlowAllModes(t *testing.T) {
	t.Run("implicit", func(t *testing.T) {
		h := setupHarness(t)

		// Alice listens on consecutive ports (rtp + rtp+1).
		aliceRtp, aliceRtcp := bindConsecutiveUDP(t)
		defer aliceRtp.Close()
		defer aliceRtcp.Close()
		aliceRtpPort := aliceRtp.LocalAddr().(*net.UDPAddr).Port

		offer := fmt.Sprintf("v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", aliceRtpPort)
		runRTCPFlow(t, h, "flow-implicit", offer, false /* rtcp goes to rtcp port */, aliceRtcp)
	})

	t.Run("explicit a=rtcp", func(t *testing.T) {
		h := setupHarness(t)

		// Alice's RTP and RTCP ports can be unrelated.
		aliceRtp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer aliceRtp.Close()
		aliceRtcp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer aliceRtcp.Close()
		aliceRtpPort := aliceRtp.LocalAddr().(*net.UDPAddr).Port
		aliceRtcpPort := aliceRtcp.LocalAddr().(*net.UDPAddr).Port

		offer := fmt.Sprintf("v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtcp:%d\r\n",
			aliceRtpPort, aliceRtcpPort)
		runRTCPFlow(t, h, "flow-explicit", offer, false, aliceRtcp)
	})

	t.Run("rtcp-mux", func(t *testing.T) {
		h := setupHarness(t)

		// One Alice socket — RTP and RTCP share it.
		aliceRtp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer aliceRtp.Close()
		aliceRtpPort := aliceRtp.LocalAddr().(*net.UDPAddr).Port

		offer := fmt.Sprintf("v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtcp-mux\r\n", aliceRtpPort)
		runRTCPFlow(t, h, "flow-mux", offer, true /* rtcp shares rtp port */, aliceRtp)
	})
}

// runRTCPFlow anchors a one-sided session for `offer`, sends a
// synthetic RTCP packet to the relay's A-side RTCP destination, and
// verifies the packet shows up at `expectedRx`.
func runRTCPFlow(t *testing.T, h *harness, callID, offer string, mux bool, expectedRx *net.UDPConn) {
	t.Helper()
	po, err := sdp.Parse([]byte(offer))
	if err != nil {
		t.Fatal(err)
	}

	// Asymmetric mode so we don't have to send a "priming" packet
	// from Alice to teach the relay her source address.
	sess := h.srv.Media.GetOrCreate(callID, media.Options{
		Symmetric:   false,
		IdleTimeout: time.Hour,
	})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]

	// Where would the peer send RTCP through the relay? With mux it
	// is the same port the peer uses for RTP (the relay's A-side rtp
	// port); without mux, it is the relay's A-side rtcp port.
	dstPort := stream.ARtcpPort()
	if mux {
		dstPort = stream.ARtpPort()
	}
	relayDst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: dstPort}

	tx, err := net.DialUDP("udp4", nil, relayDst)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	payload := []byte("rtcp-payload-" + callID)
	if _, err := tx.Write(payload); err != nil {
		t.Fatal(err)
	}

	expectedRx.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := expectedRx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected receiver did not get forwarded packet: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Errorf("payload mismatch: got %q, want %q", buf[:n], payload)
	}
}

// bindConsecutiveUDP binds two UDP sockets on 127.0.0.1 with the
// second port being one higher than the first. Mirrors the relay's
// own port-pair allocation so test scaffolding can simulate a peer
// that uses implicit RTCP signaling.
func bindConsecutiveUDP(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	for i := 0; i < 50; i++ {
		rtp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		rtpPort := rtp.LocalAddr().(*net.UDPAddr).Port
		rtcp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: rtpPort + 1})
		if err == nil {
			return rtp, rtcp
		}
		rtp.Close()
	}
	t.Fatal("could not bind consecutive UDP port pair")
	return nil, nil
}

// ---------- Media port lifecycle tests ----------

func TestBYEReleasesMediaPorts(t *testing.T) {
	h := setupHarness(t)

	// Build a session directly so the test does not depend on full
	// signaling round-trips.
	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
	answer := "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"
	po, _ := sdp.Parse([]byte(offer))
	pa, _ := sdp.Parse([]byte(answer))

	sess := h.srv.Media.GetOrCreate("bye-release-1", media.Options{Symmetric: true, IdleTimeout: time.Hour})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(pa); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]
	if stream.Closed() {
		t.Fatal("stream closed too early")
	}

	// Simulate the BYE-driven cleanup the request handler would run.
	h.srv.Proxy.CleanupMediaForCallID("bye-release-1")

	if !stream.Closed() {
		t.Errorf("stream should be Closed() after BYE cleanup")
	}
}

func TestRTPIdleReleasesMediaPorts(t *testing.T) {
	h := setupHarness(t)

	offer := "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=sendrecv\r\n"
	answer := "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n"
	po, _ := sdp.Parse([]byte(offer))
	pa, _ := sdp.Parse([]byte(answer))

	sess := h.srv.Media.GetOrCreate("idle-release-1", media.Options{
		Symmetric:   true,
		IdleTimeout: 100 * time.Millisecond,
	})
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(pa); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]
	if stream.IsOnHold() {
		t.Fatal("expected stream not to be on hold for sendrecv SDP")
	}

	// Wait past the idle threshold, then trigger a synchronous sweep.
	time.Sleep(200 * time.Millisecond)
	h.srv.Media.SweepNow()

	if !stream.Closed() {
		t.Errorf("idle stream should have been released by sweeper")
	}
}

func TestRTPIdleNotReleasedWhenOnHold(t *testing.T) {
	h := setupHarness(t)

	tests := []struct {
		name   string
		offer  string
		answer string
	}{
		{
			name:   "a=sendonly in offer",
			offer:  "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=sendonly\r\n",
			answer: "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n",
		},
		{
			name:   "a=inactive in answer",
			offer:  "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n",
			answer: "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=inactive\r\n",
		},
		{
			name:   "c=0.0.0.0 (deprecated hold marker)",
			offer:  "v=0\r\no=a 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n",
			answer: "v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			po, _ := sdp.Parse([]byte(tc.offer))
			pa, _ := sdp.Parse([]byte(tc.answer))

			callID := "hold-" + tc.name
			sess := h.srv.Media.GetOrCreate(callID, media.Options{
				Symmetric:   true,
				IdleTimeout: 200 * time.Millisecond,
			})
			if err := sess.AnchorOffer(po); err != nil {
				t.Fatal(err)
			}
			if err := sess.AnchorAnswer(pa); err != nil {
				t.Fatal(err)
			}
			stream := sess.Streams[0]

			if !stream.IsOnHold() {
				t.Fatalf("expected stream to be on hold for %q", tc.name)
			}

			// Wait past the idle threshold and force a sweep.
			time.Sleep(300 * time.Millisecond)
			h.srv.Media.SweepNow()

			if stream.Closed() {
				t.Errorf("on-hold stream must not be released by idle sweeper")
			}

			// Cleanup so the next subtest starts fresh.
			h.srv.Proxy.CleanupMediaForCallID(callID)
		})
	}
}

func TestDialogTimeoutReleasesMediaPorts(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Anchor media programmatically before sending the INVITE so we
	// can hold a reference to the stream and observe its closure when
	// the dialog times out.
	callID := "dlg-mt-1"
	sess := h.srv.Media.GetOrCreate(callID, media.Options{
		Symmetric:   true,
		IdleTimeout: time.Hour, // disable idle release
	})
	po, _ := sdp.Parse([]byte("v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"))
	pa, _ := sdp.Parse([]byte("v=0\r\no=b 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"))
	if err := sess.AnchorOffer(po); err != nil {
		t.Fatal(err)
	}
	if err := sess.AnchorAnswer(pa); err != nil {
		t.Fatal(err)
	}
	stream := sess.Streams[0]

	// Now drive the SIP side to create a dialog with a 1 s timeout.
	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        setupDialog({timeout: 1});
        var contacts = lookup();
        if (contacts.length > 0) proxy(contacts[0]);
        else sendResponse(404);
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	branch := "z9hG4bK-mt"
	fromTag := "alice-mt"
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}
	// Drain forwarded INVITE on sink.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	if _, _, err := sinkConn.ReadFromUDP(buf); err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}

	// Wait for dialog timeout to fire and trigger media cleanup.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !stream.Closed() {
		time.Sleep(100 * time.Millisecond)
	}

	if !stream.Closed() {
		t.Errorf("stream should be closed after dialog timeout fires")
	}
}

// ---------- Dialog tests ----------

func TestSetupDialogAndBYECleanup(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        setupDialog({});
        var contacts = lookup();
        if (contacts.length > 0) proxy(contacts[0]);
        else sendResponse(404);
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	callID := "dlg-test-1"
	branch := "z9hG4bK-dlg-1"
	fromTag := "alice-tag"
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
		}, "")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Wait for forwarded INVITE to reach the sink.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	if _, _, err := sinkConn.ReadFromUDP(buf); err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}

	// Dialog should now exist (early).
	if h.srv.Dialogs.DialogCount() != 1 {
		t.Errorf("expected 1 dialog after setupDialog, got %d", h.srv.Dialogs.DialogCount())
	}

	// Bob (sink) sends 200 OK back through the proxy. The 200 carries
	// a To-tag, which confirms the dialog.
	ok := fmt.Sprintf(
		"SIP/2.0 200 OK\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-relay-tagged;rport=%d\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport=%d\r\n"+
			"From: <sip:alice@test.local>;tag=%s\r\n"+
			"To: <sip:bob@test.local>;tag=bob-tag\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: 1 INVITE\r\n"+
			"Contact: <sip:bob@127.0.0.1:%d>\r\n"+
			"Content-Length: 0\r\n\r\n",
		h.sipPort, h.sipPort, h.clientAddr.Port, branch, h.clientAddr.Port, fromTag, callID, sinkPort,
	)
	// We don't know the proxy's branch — extract it from the forwarded INVITE.
	// Simpler: send the 200 to the proxy with the branches we saw.
	// Re-read the forwarded INVITE to get the proxy's Via.
	_ = ok

	// Simpler approach: reconstruct using the via from the forwarded INVITE.
	// We already consumed the forwarded INVITE above, but we have its branch
	// in the socket's last buffer. Re-read into another buffer:
	// (alternative — just use any branch since the proxy should accept it).
	// We send back to the proxy from the sink address.
	proxyTarget := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}

	// Build 200 from the forwarded INVITE we received.
	fwdInvite := string(buf[:0])
	_ = fwdInvite

	// Re-send INVITE so we can capture the forward properly to extract Via.
	// Actually just send a synthetic 200 OK with branches that should match;
	// the proxy uses the topmost Via to match its client tx.
	// We do not actually forward to the user — we just need the 200 to reach
	// the proxy and confirm the dialog. Use a stable scheme: read the
	// forwarded INVITE first.
	_ = proxyTarget

	// (The correct way is below — send the BYE directly to test cleanup.)

	// Send a BYE in the dialog. The request handler runs, looks up
	// the dialog by Call-ID + tags, finds the early dialog (matched
	// by from-tag since the dialog isn't confirmed yet), terminates
	// it, and forwards.
	bye := buildInDialogRequest("BYE", "sip:bob@127.0.0.1", h.clientAddr.Port,
		"alice", "bob", callID, 2, "z9hG4bK-bye-1", fromTag, "bob-tag",
		nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(bye), target); err != nil {
		t.Fatal(err)
	}

	// Give the server a moment to process.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.srv.Dialogs.DialogCount() > 0 {
		time.Sleep(50 * time.Millisecond)
	}

	if got := h.srv.Dialogs.DialogCount(); got != 0 {
		t.Errorf("expected dialog count 0 after BYE, got %d", got)
	}
}

func TestDlgGate481WhenNoDialog(t *testing.T) {
	h := setupHarness(t)

	// Step 1: trigger setupDialog with dlgGate=true once so the gate is
	// active server-wide. We send an INVITE that creates a dialog —
	// this also turns on the gate.
	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        setupDialog({dlgGate: true});
        sendResponse(486, "Busy Here");
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	// Send any INVITE just to flip the gate on. Read responses until
	// we see the 486 (proof that the script ran setupDialog and the
	// dlgGate is now active).
	gateInvite := buildRequest("INVITE", "sip:test.local", h.clientAddr.Port,
		"a", "b", "gate-flip", 1,
		[]string{fmt.Sprintf("Contact: <sip:a@127.0.0.1:%d>", h.clientAddr.Port)}, "")
	h.sendSIPNoReply(gateInvite)

	saw486 := false
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 65535)
	for time.Now().Before(deadline) && !saw486 {
		h.clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := h.clientConn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		code, _ := parseStatusLine(string(buf[:n]))
		if code == 486 {
			saw486 = true
		}
	}
	if !saw486 {
		t.Fatal("did not receive 486 from gate-flip INVITE — gate may not be active")
	}

	// Step 2: send a BOGUS in-dialog request (no matching dialog).
	// Because dlgGate is now on, the server must answer 481.
	bogus := buildInDialogRequest("MESSAGE", "sip:c@test.local", h.clientAddr.Port,
		"x", "y", "bogus-call", 1, "z9hG4bK-bogus", "x-tag", "y-tag",
		nil, "hi")
	resp := h.sendSIP(bogus)
	code, _ := parseStatusLine(resp)
	if code != 481 {
		t.Errorf("dlgGate: expected 481, got %d\n%s", code, resp)
	}
}

func TestDialogTimeoutB2BUABye(t *testing.T) {
	h := setupHarness(t)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 1-second timeout so the test can observe the B2BUA BYE quickly.
	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        setupDialog({timeout: 1});
        var contacts = lookup();
        if (contacts.length > 0) proxy(contacts[0]);
        else sendResponse(404);
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	// Drive the dialog setup and wait for confirmation via a 200.
	callID := "dlg-timeout-1"
	branch := "z9hG4bK-dlg-to-1"
	fromTag := "alice-tag-to"
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
		}, "")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Receive the forwarded INVITE on the sink.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := sinkConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}
	fwdInvite := string(buf[:n])

	// Extract proxy's Via branch from the forwarded INVITE.
	proxyVia := extractHeader(fwdInvite, "Via")
	proxyBranch := extractAuthParam(proxyVia, "branch")
	if proxyBranch == "" {
		t.Fatalf("could not extract proxy branch from forwarded INVITE: %q", proxyVia)
	}

	// Bob (sink) sends 200 OK with To-tag; this confirms the dialog
	// at the proxy and captures Bob's contact.
	ok := fmt.Sprintf(
		"SIP/2.0 200 OK\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport=%d\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport=%d\r\n"+
			"From: <sip:alice@test.local>;tag=%s\r\n"+
			"To: <sip:bob@test.local>;tag=bob-tag-to\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: 1 INVITE\r\n"+
			"Contact: <sip:bob@127.0.0.1:%d>\r\n"+
			"Content-Length: 0\r\n\r\n",
		h.sipPort, proxyBranch, h.sipPort,
		h.clientAddr.Port, branch, h.clientAddr.Port,
		fromTag, callID, sinkPort,
	)
	if _, err := sinkConn.WriteToUDP([]byte(ok), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}); err != nil {
		t.Fatal(err)
	}

	// The 200 OK is forwarded to alice (the test client). Drain it.
	h.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := h.clientConn.ReadFromUDP(buf); err != nil {
		t.Logf("no 200 forwarded to alice (acceptable): %v", err)
	}

	// Now wait for the timeout to fire. The dialog manager should send
	// a BYE to BOTH sides — alice (test client) and bob (sink).
	var aliceGotBYE, bobGotBYE bool
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && (!aliceGotBYE || !bobGotBYE) {
		h.clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, _, err := h.clientConn.ReadFromUDP(buf); err == nil {
			if strings.HasPrefix(string(buf[:n]), "BYE ") {
				aliceGotBYE = true
			}
		}
		sinkConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, _, err := sinkConn.ReadFromUDP(buf); err == nil {
			if strings.HasPrefix(string(buf[:n]), "BYE ") {
				bobGotBYE = true
			}
		}
	}

	if !aliceGotBYE {
		t.Error("alice (caller) did not receive B2BUA BYE on timeout")
	}
	if !bobGotBYE {
		t.Error("bob (callee) did not receive B2BUA BYE on timeout")
	}

	if h.srv.Metrics.DialogsTimedOut.Load() == 0 {
		t.Error("DialogsTimedOut counter not incremented")
	}
}

func TestDialogPCAPRecording(t *testing.T) {
	h := setupHarness(t)

	pcapDir, err := os.MkdirTemp("", "funsip-pcap-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(pcapDir)

	// Hot-swap the pcap dir on the manager (the harness creates the
	// server with cfg.PCAPDir = "" by default).
	h.srv.Config.PCAPDir = pcapDir
	h.srv.Dialogs = setPCAPDir(h.srv.Dialogs, pcapDir, h)

	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sinkConn.Close()
	sinkPort := sinkConn.LocalAddr().(*net.UDPAddr).Port

	if err := h.srv.DB.SaveBinding(&store.Binding{
		AOR:          "sip:bob@test.local",
		Contact:      fmt.Sprintf("sip:bob@127.0.0.1:%d", sinkPort),
		ReceivedIP:   "127.0.0.1",
		ReceivedPort: sinkPort,
		Transport:    "UDP",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	script := `
function onRequest(req) {
    if (req.method === "INVITE") {
        setupDialog({pcap: true});
        var contacts = lookup();
        if (contacts.length > 0) proxy(contacts[0]);
        else sendResponse(404);
        return;
    }
    sendResponse(405);
}`
	if r := h.postText("/deploy", script); r["success"] != true {
		t.Fatalf("deploy failed: %v", r)
	}

	callID := "dlg-pcap-1"
	branch := "z9hG4bK-dlg-pcap-1"
	fromTag := "alice-tag-pcap"
	invite := buildRequestExplicit("INVITE", "sip:bob@test.local", h.clientAddr.Port,
		"alice", "bob", callID, 1, branch, fromTag,
		[]string{
			fmt.Sprintf("Contact: <sip:alice@127.0.0.1:%d>", h.clientAddr.Port),
		}, "")

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.sipPort}
	if _, err := h.clientConn.WriteToUDP([]byte(invite), target); err != nil {
		t.Fatal(err)
	}

	// Wait for the forwarded INVITE.
	sinkConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	if _, _, err := sinkConn.ReadFromUDP(buf); err != nil {
		t.Fatalf("sink did not receive forwarded INVITE: %v", err)
	}

	// BYE to terminate (this closes the pcap file via Terminate).
	bye := buildInDialogRequest("BYE", "sip:bob@127.0.0.1", h.clientAddr.Port,
		"alice", "bob", callID, 2, "z9hG4bK-pcap-bye", fromTag, "bob-tag-pcap",
		nil, "")
	if _, err := h.clientConn.WriteToUDP([]byte(bye), target); err != nil {
		t.Fatal(err)
	}

	// Wait briefly for pcap file to flush + close.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.srv.Dialogs.DialogCount() > 0 {
		time.Sleep(100 * time.Millisecond)
	}

	// Find a *.pcap file in pcapDir.
	entries, err := os.ReadDir(pcapDir)
	if err != nil {
		t.Fatal(err)
	}
	var pcapPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pcap") {
			pcapPath = filepath.Join(pcapDir, e.Name())
			break
		}
	}
	if pcapPath == "" {
		t.Fatalf("no .pcap file in %s", pcapDir)
	}

	stat, err := os.Stat(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Size() < 24 {
		t.Errorf("pcap file too small (%d bytes), expected at least 24-byte header", stat.Size())
	}

	// Read first 4 bytes; must be the pcap magic number.
	f, err := os.Open(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hdr := make([]byte, 4)
	if _, err := f.Read(hdr); err != nil {
		t.Fatal(err)
	}
	want := []byte{0xd4, 0xc3, 0xb2, 0xa1}
	if !bytes.Equal(hdr, want) {
		t.Errorf("pcap magic mismatch: got %x, want %x", hdr, want)
	}
}

// setPCAPDir is a tiny helper that recreates the dialog manager with
// a new pcap directory. The server holds the manager reference, so
// we just patch its fields.
func setPCAPDir(_ *dialog.Manager, dir string, h *harness) *dialog.Manager {
	m := dialog.NewManager(h.srv.Transport, h.srv.Metrics, h.srv.Config.ListenIP, h.srv.Config.ListenPort, dir)
	h.srv.Dialogs = m
	h.srv.Proxy.SetDialogConfirm(m.ConfirmFromResponse)
	h.srv.Transport.SetCaptureHook(m.CapturePacket)
	h.srv.Script.SetDialogManager(m)
	return m
}

func TestTransactionRetransmissionAbsorbed(t *testing.T) {
	h := setupHarness(t)

	msg := buildRequest("OPTIONS", "sip:test.local", h.clientAddr.Port,
		"alice", "test", "retx-call-1", 1, nil, "")

	// First send - should get 200
	resp1 := h.sendSIP(msg)
	code1, _ := parseStatusLine(resp1)
	if code1 != 200 {
		t.Fatalf("first response: expected 200, got %d", code1)
	}

	// Retransmit same message - server tx should absorb and re-send same response
	resp2 := h.sendSIP(msg)
	code2, _ := parseStatusLine(resp2)
	if code2 != 200 {
		t.Fatalf("retransmit response: expected 200, got %d", code2)
	}

	// Verify only ONE transaction was created (not two)
	stats := h.get("/stats")
	totalTx, _ := stats["total_transactions"].(float64)
	if totalTx != 1 {
		t.Errorf("expected exactly 1 transaction (retransmits absorbed), got %v", totalTx)
	}
}

// ---------- Helpers ----------

func (h *harness) getArray(path string) []interface{} {
	h.t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", h.httpPort, path)
	resp, err := http.Get(url)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()

	var result []interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	return result
}

func (h *harness) getText(path string) string {
	h.t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", h.httpPort, path)
	resp, err := http.Get(url)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body := make([]byte, 0, 4096)
	buf := make([]byte, 1024)
	for {
		n, err := resp.Body.Read(buf)
		body = append(body, buf[:n]...)
		if err != nil {
			break
		}
	}
	return string(body)
}

func (h *harness) postText(path, body string) map[string]interface{} {
	h.t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", h.httpPort, path)
	resp, err := http.Post(url, "text/plain", strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	return result
}

func getInt(m map[string]interface{}, key string) int64 {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok {
			return int64(f)
		}
	}
	return 0
}

func buildRequest(method, ruri string, viaPort int, fromUser, toUser, callID string, cseq int, extra []string, body string) string {
	branch := fmt.Sprintf("z9hG4bK%d-%s", time.Now().UnixNano(), callID)
	fromTag := callID + "-tag"
	return buildRequestExplicit(method, ruri, viaPort, fromUser, toUser, callID, cseq, branch, fromTag, extra, body)
}

func buildRequestExplicit(method, ruri string, viaPort int, fromUser, toUser, callID string, cseq int, branch, fromTag string, extra []string, body string) string {
	return buildRequestFull(method, ruri, viaPort, fromUser, toUser, callID, cseq, branch, fromTag, "", extra, body)
}

func buildInDialogRequest(method, ruri string, viaPort int, fromUser, toUser, callID string, cseq int, branch, fromTag, toTag string, extra []string, body string) string {
	return buildRequestFull(method, ruri, viaPort, fromUser, toUser, callID, cseq, branch, fromTag, toTag, extra, body)
}

func buildRequestFull(method, ruri string, viaPort int, fromUser, toUser, callID string, cseq int, branch, fromTag, toTag string, extra []string, body string) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "%s %s SIP/2.0\r\n", method, ruri)
	fmt.Fprintf(&sb, "Via: SIP/2.0/UDP 127.0.0.1:%d;branch=%s;rport\r\n", viaPort, branch)
	fmt.Fprintf(&sb, "Max-Forwards: 70\r\n")
	fmt.Fprintf(&sb, "From: <sip:%s@test.local>;tag=%s\r\n", fromUser, fromTag)
	if toTag != "" {
		fmt.Fprintf(&sb, "To: <sip:%s@test.local>;tag=%s\r\n", toUser, toTag)
	} else {
		fmt.Fprintf(&sb, "To: <sip:%s@test.local>\r\n", toUser)
	}
	fmt.Fprintf(&sb, "Call-ID: %s\r\n", callID)
	fmt.Fprintf(&sb, "CSeq: %d %s\r\n", cseq, method)
	for _, h := range extra {
		fmt.Fprintf(&sb, "%s\r\n", h)
	}
	fmt.Fprintf(&sb, "Content-Length: %d\r\n\r\n", len(body))
	sb.WriteString(body)

	return sb.String()
}

func buildDigestAuth(username, realm, password, nonce, method, uri string) string {
	ha1 := auth.ComputeHA1(username, realm, password)
	ha2 := md5sum(method + ":" + uri)
	response := md5sum(ha1 + ":" + nonce + ":" + ha2)

	return fmt.Sprintf(
		`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`,
		username, realm, nonce, uri, response,
	)
}

func md5sum(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func extractAuthParam(header, key string) string {
	idx := strings.Index(header, key+"=")
	if idx < 0 {
		return ""
	}
	rest := header[idx+len(key)+1:]
	if strings.HasPrefix(rest, `"`) {
		end := strings.Index(rest[1:], `"`)
		if end < 0 {
			return ""
		}
		return rest[1 : 1+end]
	}
	end := strings.IndexAny(rest, ", ")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

func registerUser(t *testing.T, h *harness, username, password, callID string, cseq int) {
	t.Helper()

	msg := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		username, username, callID, cseq,
		[]string{
			fmt.Sprintf("Contact: <sip:%s@127.0.0.1:%d>", username, h.clientAddr.Port),
			"Expires: 3600",
		}, "")

	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)
	if code != 401 {
		t.Fatalf("expected 401, got %d", code)
	}

	nonce := extractAuthParam(extractHeader(resp, "WWW-Authenticate"), "nonce")
	authHeader := buildDigestAuth(username, "test.local", password, nonce, "REGISTER", "sip:test.local")

	msg2 := buildRequest("REGISTER", "sip:test.local", h.clientAddr.Port,
		username, username, callID+"b", cseq+1,
		[]string{
			fmt.Sprintf("Contact: <sip:%s@127.0.0.1:%d>", username, h.clientAddr.Port),
			"Expires: 3600",
			"Authorization: " + authHeader,
		}, "")

	resp2 := h.sendSIP(msg2)
	code2, _ := parseStatusLine(resp2)
	if code2 != 200 {
		t.Fatalf("REGISTER (auth) for %s: expected 200, got %d\n%s", username, code2, resp2)
	}
}

func getNonceForUser(t *testing.T, h *harness, username string) string {
	t.Helper()
	msg := buildRequest("INVITE", "sip:somebody@test.local", h.clientAddr.Port,
		username, "somebody", "nonce-fetch-"+username, 1,
		[]string{fmt.Sprintf("Contact: <sip:%s@127.0.0.1:%d>", username, h.clientAddr.Port)}, "")

	resp := h.sendSIP(msg)
	code, _ := parseStatusLine(resp)

	// May get 100 Trying first
	if code == 100 {
		h.clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 65535)
		n, _, _ := h.clientConn.ReadFromUDP(buf)
		resp = string(buf[:n])
	}

	return extractAuthParam(extractHeader(resp, "Proxy-Authenticate"), "nonce")
}
