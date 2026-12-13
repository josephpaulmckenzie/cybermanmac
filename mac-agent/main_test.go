package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSanitizeFilename(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd":       "passwd",
		"..\\..\\windows\\x.txt": "x.txt",
		"normal file.pdf":        "normal file.pdf",
		"...":                    "file",
		"a/b/c.jpg":              "c.jpg",
		"weird<>name?.png":       "weird__name_.png",
	}
	for in, want := range cases {
		if got := sanitizeFilename(in); got != want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPasswordHashing(t *testing.T) {
	var c Config
	if c.checkCmdPassword("anything") {
		t.Error("no password set must reject")
	}
	c.setCmdPassword("hunter2")
	if !c.checkCmdPassword("hunter2") {
		t.Error("correct password rejected")
	}
	if c.checkCmdPassword("hunter3") || c.checkCmdPassword("") {
		t.Error("wrong/empty password accepted")
	}
	if strings.Contains(c.CmdHash, "hunter2") {
		t.Error("hash leaks password")
	}
}

func TestAuthMiddleware(t *testing.T) {
	cfg = Config{TokenHash: hashToken("secret-token-123")}
	h := auth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })

	req := httptest.NewRequest("GET", "/api/ping", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != 401 {
		t.Errorf("no token: got %d, want 401", rec.Code)
	}

	req = httptest.NewRequest("GET", "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != 401 {
		t.Errorf("wrong token: got %d, want 401", rec.Code)
	}

	req = httptest.NewRequest("GET", "/api/ping", nil)
	req.Header.Set("Authorization", "Bearer secret-token-123")
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != 200 {
		t.Errorf("good token: got %d, want 200", rec.Code)
	}
}

func TestTokenConfigMigrationAndRotation(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("CYBERMANMAC_HOME", configHome)
	t.Setenv("CYBERMANMAC_ROOT", configHome)
	t.Setenv("CYBERMANMAC_CMD_PASSWORD", "")
	legacyToken := "existing-2.2-token"
	if err := os.WriteFile(filepath.Join(configHome, "config.json"),
		[]byte(`{"token":"`+legacyToken+`","port":8765}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := loadConfig(0, false, ""); err != nil {
		t.Fatal(err)
	}
	if cfg.Token != legacyToken || cfg.TokenHash != hashToken(legacyToken) {
		t.Fatal("legacy token was not preserved and hashed")
	}
	if tokenProvisioningOutput != "" {
		t.Fatal("migration unexpectedly exposed the existing token")
	}
	data, err := os.ReadFile(filepath.Join(configHome, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), legacyToken) || strings.Contains(string(data), `"token":`) {
		t.Fatalf("migrated config still contains plaintext token: %s", data)
	}

	if err := loadConfig(0, true, ""); err != nil {
		t.Fatal(err)
	}
	if cfg.Token == "" || cfg.Token == legacyToken || cfg.TokenHash != hashToken(cfg.Token) {
		t.Fatal("rotation did not replace the token")
	}
	if tokenProvisioningOutput != cfg.Token {
		t.Fatal("explicit rotation should expose the new token once for pairing")
	}
}

func TestPrivateAndTailnetAddressPolicy(t *testing.T) {
	for _, address := range []string{"192.168.1.10", "10.0.0.2", "100.90.1.2", "fd7a:115c:a1e0::1234"} {
		if !isAllowedPeerIP(net.ParseIP(address)) {
			t.Errorf("expected private/tailnet address %q to be allowed", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "203.0.113.4", "127.0.0.1", "169.254.1.2"} {
		if isAllowedPeerIP(net.ParseIP(address)) {
			t.Errorf("expected public/loopback/link-local address %q to be rejected", address)
		}
	}

	called := false
	handler := restrictPeerNetworks(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest("GET", "/api/ping", nil)
	request.RemoteAddr = "100.90.1.2:3456"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("tailnet peer was rejected: code=%d", response.Code)
	}

	called = false
	request = httptest.NewRequest("GET", "/api/ping", nil)
	request.RemoteAddr = "8.8.8.8:3456"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("public peer reached API: code=%d", response.Code)
	}
}

func TestShellRequiresPassword(t *testing.T) {
	cfg = Config{TokenHash: hashToken("t")}
	// No command password set -> 403
	req := httptest.NewRequest("POST", "/api/shell", strings.NewReader(`{"command":"echo hi","password":"x"}`))
	rec := httptest.NewRecorder()
	handleShell(rec, req)
	if rec.Code != 403 {
		t.Errorf("no pw set: got %d, want 403", rec.Code)
	}
	cfg.setCmdPassword("pw123")
	req = httptest.NewRequest("POST", "/api/shell", strings.NewReader(`{"command":"echo hi","password":"wrong"}`))
	rec = httptest.NewRecorder()
	handleShell(rec, req)
	if rec.Code != 403 {
		t.Errorf("wrong pw: got %d, want 403", rec.Code)
	}
	req = httptest.NewRequest("POST", "/api/shell", strings.NewReader(`{"command":"echo cyberman","password":"pw123"}`))
	rec = httptest.NewRecorder()
	handleShell(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "cyberman") {
		t.Errorf("good pw: got %d body %s", rec.Code, rec.Body.String())
	}
}

func TestResizeNearest(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 3200, 2000))
	img.Set(0, 0, color.RGBA{255, 0, 0, 255})
	out := resizeNearest(img, 1600)
	if out.Bounds().Dx() != 1600 || out.Bounds().Dy() != 1000 {
		t.Errorf("resize = %v, want 1600x1000", out.Bounds())
	}
	small := image.NewRGBA(image.Rect(0, 0, 800, 600))
	if resizeNearest(small, 1600).Bounds().Dx() != 800 {
		t.Error("small image must not upscale")
	}
}

func TestParseBattery(t *testing.T) {
	out := "Now drawing from 'AC Power'\n -InternalBattery-0 (id=123)\t87%; charging; 0:42 remaining present: true"
	if got := parseBattery(out); !strings.Contains(got, "87%") {
		t.Errorf("parseBattery = %q", got)
	}
}

// ---------- 2.0 tests ----------

func TestConfinePath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	t.Setenv("CYBERMANMAC_ROOT", "")
	cfg = Config{TokenHash: hashToken("t"), FileRoot: root}
	resolved := resolvedRoot()

	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "a.txt"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}
	// Symlink inside root pointing out, symlink pointing in, dangling link out.
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(root, "inside-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "nope.txt"), filepath.Join(root, "dangling")); err != nil {
		t.Fatal(err)
	}

	okCases := map[string]string{
		"":                               resolved,
		"sub":                            filepath.Join(resolved, "sub"),
		"sub/a.txt":                      filepath.Join(resolved, "sub", "a.txt"),
		"sub/../sub/a.txt":               filepath.Join(resolved, "sub", "a.txt"),
		filepath.Join(root, "sub"):       filepath.Join(resolved, "sub"),
		"inside-link/a.txt":              filepath.Join(resolved, "sub", "a.txt"),
		"new-folder/not-created-yet.txt": filepath.Join(resolved, "new-folder", "not-created-yet.txt"),
	}
	for in, want := range okCases {
		got, err := confinePath(in)
		if err != nil {
			t.Errorf("confinePath(%q) error: %v", in, err)
		} else if got != want {
			t.Errorf("confinePath(%q) = %q, want %q", in, got, want)
		}
	}

	badCases := []string{
		"../outside",
		"sub/../../outside",
		"..",
		filepath.Join(outside, "secret.txt"), // absolute outside root
		"/etc/passwd",
		"escape",            // symlink to outside dir
		"escape/secret.txt", // through symlink, existing or not
		"escape/not-created-yet.txt",
		"dangling", // dangling symlink pointing outside
	}
	for _, in := range badCases {
		if got, err := confinePath(in); err == nil {
			t.Errorf("confinePath(%q) = %q, want escape rejection", in, got)
		}
	}
}

func TestValidateEntryName(t *testing.T) {
	for _, good := range []string{"file.txt", "My Folder", "café ☕.png", ".hidden"} {
		if _, err := validateEntryName(good); err != nil {
			t.Errorf("validateEntryName(%q) rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"", " ", ".", "..", "a/b", `a\b`, "../x", strings.Repeat("x", 256)} {
		if _, err := validateEntryName(bad); err == nil {
			t.Errorf("validateEntryName(%q) accepted, want error", bad)
		}
	}
}

func TestParseTopCPU(t *testing.T) {
	out := "Processes: 400 total\nCPU usage: 50.0% user, 40.0% sys, 10.0% idle\n\n" +
		"Processes: 400 total\nCPU usage: 12.34% user, 7.66% sys, 80.00% idle\n"
	pct, ok := parseTopCPU(out)
	if !ok || pct < 19.99 || pct > 20.01 {
		t.Errorf("parseTopCPU = %v,%v want ~20,true (last sample wins)", pct, ok)
	}
	if _, ok := parseTopCPU("no cpu here"); ok {
		t.Error("parseTopCPU garbage must not be ok")
	}
}

func TestParseVMStat(t *testing.T) {
	out := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                              1000.
Pages active:                           100000.
Pages inactive:                          50000.
Pages wired down:                        20000.
Pages occupied by compressor:            10000.
`
	vs, ok := parseVMStat(out)
	if !ok || vs.PageSize != 16384 || vs.Active != 100000 || vs.Wired != 20000 || vs.Compressed != 10000 {
		t.Errorf("parseVMStat = %+v ok=%v", vs, ok)
	}
	wantUsed := int64(130000) * 16384
	if vs.usedBytes() != wantUsed {
		t.Errorf("usedBytes = %d, want %d", vs.usedBytes(), wantUsed)
	}
}

func TestParseBatteryPercent(t *testing.T) {
	cases := []struct {
		out      string
		pct      int
		charging bool
		ok       bool
	}{
		{"Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t87%; charging; 0:42 remaining present: true", 87, true, true},
		{"Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t55%; discharging; 3:10 remaining present: true", 55, false, true},
		{" -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true", 100, false, true},
		{" -InternalBattery-0 (id=1)\t90%; not charging; present: true", 90, false, true},
		{"Now drawing from 'AC Power'", 0, false, false},
	}
	for _, c := range cases {
		pct, charging, ok := parseBatteryPercent(c.out)
		if pct != c.pct || charging != c.charging || ok != c.ok {
			t.Errorf("parseBatteryPercent(%q) = %d,%v,%v want %d,%v,%v", c.out, pct, charging, ok, c.pct, c.charging, c.ok)
		}
	}
}

func TestLinuxParsers(t *testing.T) {
	total, avail, ok := parseMeminfo("MemTotal:       16384000 kB\nMemFree: 1000 kB\nMemAvailable:   8192000 kB\n")
	if !ok || total != 16384000 || avail != 8192000 {
		t.Errorf("parseMeminfo = %d,%d,%v", total, avail, ok)
	}

	idle, tot, ok := parseProcStatCPU("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\n")
	if !ok || idle != 800 || tot != 1000 {
		t.Errorf("parseProcStatCPU = %d,%d,%v", idle, tot, ok)
	}
	// Next sample: +100 total, +50 idle => 50% busy.
	if pct := cpuPercentFromProc(800, 1000, 850, 1100); pct != 50 {
		t.Errorf("cpuPercentFromProc = %v, want 50", pct)
	}

	rx, tx, ok := parseNetDev("Inter-| Receive | Transmit\n face |bytes packets\n" +
		"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n" +
		"  eth0: 204800 10 0 0 0 0 0 0 102400 10 0 0 0 0 0 0\n")
	if !ok || rx != 204800 || tx != 102400 {
		t.Errorf("parseNetDev = %d,%d,%v (loopback must be skipped)", rx, tx, ok)
	}

	if secs, ok := parseProcUptime("123456.78 98765.43\n"); !ok || secs != 123456 {
		t.Errorf("parseProcUptime = %d,%v", secs, ok)
	}
}

func TestParseNetstatIB(t *testing.T) {
	out := `Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>      00:00:00:00:00:00  1000     0     500000     1000     0     500000     0
en0        1500  <Link#6>      aa:bb:cc:dd:ee:ff  2000     0    2048000     1500     0    1024000     0
en0        1500  192.168.1     192.168.1.10       2000     -    2048000     1500     -    1024000     -
`
	rx, tx, ok := parseNetstatIB(out)
	if !ok || rx != 2048000 || tx != 1024000 {
		t.Errorf("parseNetstatIB = %d,%d,%v (link rows only, no lo0, no double count)", rx, tx, ok)
	}
	if got := throughputKBps(0, 102400, 1); got != 100 {
		t.Errorf("throughputKBps = %v, want 100", got)
	}
	if got := throughputKBps(5000, 100, 1); got != 0 {
		t.Errorf("throughputKBps counter reset = %v, want 0", got)
	}
}

func TestMonitorHelpers(t *testing.T) {
	if sec, ok := parseBoottime("{ sec = 1733000000, usec = 123456 } Sat Dec  7 10:00:00 2025"); !ok || sec != 1733000000 {
		t.Errorf("parseBoottime = %d,%v", sec, ok)
	}
	if got := formatUptime(90061); got != "1d 1h 1m" {
		t.Errorf("formatUptime = %q", got)
	}
	if got := formatUptime(3661); got != "1h 1m" {
		t.Errorf("formatUptime = %q", got)
	}
	if got := parseWifi("Current Wi-Fi Network: HomeNet\n"); got != "HomeNet" {
		t.Errorf("parseWifi = %q", got)
	}
	if got := parseWifi("You are not associated with an AirPort network.\n"); got != "" {
		t.Errorf("parseWifi not-associated = %q, want empty", got)
	}
}

func TestParseShortcut(t *testing.T) {
	good := map[string]struct {
		key  string
		mods string
	}{
		"cmd+shift+c":        {"c", "cmd,shift"},
		"cmd+shift+C":        {"c", "cmd,shift"},
		"ctrl+option+delete": {"delete", "ctrl,option"},
		"command+tab":        {"tab", "cmd"},
		"alt+f4":             {"f4", "option"},
		"return":             {"return", ""},
		"A":                  {"A", ""},
		"cmd+volumeup":       {"volumeup", "cmd"},
	}
	for in, want := range good {
		key, mods, err := parseShortcut(in)
		if err != nil || key != want.key || strings.Join(mods, ",") != want.mods {
			t.Errorf("parseShortcut(%q) = %q,%v,%v want %q,[%s]", in, key, mods, err, want.key, want.mods)
		}
	}
	for _, bad := range []string{"", "cmd+", "+c", "cmd+banana", "banana+c", "cmd+shift", "hyper+c", "cmd++c"} {
		if _, _, err := parseShortcut(bad); err == nil {
			t.Errorf("parseShortcut(%q) accepted, want error", bad)
		}
	}
}

func TestValidateAutomation(t *testing.T) {
	good := [][2]string{
		{"shell", "echo hi"}, {"app", "Safari"}, {"url", "https://example.com/x"},
		{"shortcut", "cmd+shift+c"}, {"say", "hello"}, {"notify", "done"},
	}
	for _, c := range good {
		if err := validateAutomation(c[0], c[1]); err != nil {
			t.Errorf("validateAutomation(%q,%q) rejected: %v", c[0], c[1], err)
		}
	}
	bad := [][2]string{
		{"shell", ""}, {"app", ""}, {"app", "-a"}, {"app", "Foo/Bar"},
		{"url", "file:///etc/passwd"}, {"url", "javascript:alert(1)"}, {"url", "https://"},
		{"shortcut", "cmd+banana"}, {"say", ""}, {"notify", ""}, {"explode", "x"}, {"", "x"},
	}
	for _, c := range bad {
		if err := validateAutomation(c[0], c[1]); err == nil {
			t.Errorf("validateAutomation(%q,%q) accepted, want error", c[0], c[1])
		}
	}
}

func TestMouseValidation(t *testing.T) {
	if clampCoord(-5) != 0 || clampCoord(99999) != 20000 || clampCoord(123.5) != 123.5 {
		t.Error("clampCoord wrong")
	}
	bad := mouseRequest{Action: "teleport"}
	if validateMouse(&bad) == nil {
		t.Error("unknown mouse action accepted")
	}
	bad = mouseRequest{Action: "move", DX: 1e9}
	if validateMouse(&bad) == nil {
		t.Error("huge dx accepted")
	}
	good := mouseRequest{Action: " Scroll ", ScrollY: -3}
	if err := validateMouse(&good); err != nil || good.Action != "scroll" {
		t.Errorf("validateMouse scroll = %v action %q", err, good.Action)
	}
}

func TestDirectKeyboardMapping(t *testing.T) {
	for _, test := range []struct {
		key       string
		wantCode  uint16
		wantShift bool
	}{
		{"a", 0, false},
		{"A", 0, true},
		{"c", 8, false},
		{"!", 18, true},
		{" ", 49, false},
	} {
		code, shift, ok := asciiKeyCode(test.key)
		if !ok || code != test.wantCode || shift != test.wantShift {
			t.Errorf("asciiKeyCode(%q) = %d,%t,%t", test.key, code, shift, ok)
		}
	}
	if isValidKey("+") {
		t.Error("shortcut separator must not be accepted as a standalone key")
	}
	if !hasTypeableText("漢字\n") || hasTypeableText("\x01\x02") {
		t.Error("text typeability check mishandled Unicode or control-only input")
	}
	if script, ok := buildSpecialKeyScript("volumeup"); !ok || !strings.Contains(script, "set volume") {
		t.Errorf("volumeup script = %s,%v", script, ok)
	}
	if _, ok := buildSpecialKeyScript("brightnessup"); ok {
		t.Error("brightness key must use the in-process CoreGraphics backend")
	}
}

type fakeInputBackend struct {
	isAvailable                                   bool
	trusted                                       bool
	authorized                                    bool
	cursorX, cursorY                              float64
	cursorErr, mouseErr, keyErr, textErr, testErr error
	mouseCalls, keyCalls, textCalls, testCalls    int
	lastAction, lastKey, lastText                 string
}

func (b *fakeInputBackend) name() string                 { return "fake CoreGraphics backend" }
func (b *fakeInputBackend) available() bool              { return b.isAvailable }
func (b *fakeInputBackend) accessibilityTrusted() bool   { return b.trusted }
func (b *fakeInputBackend) eventPostingAuthorized() bool { return b.authorized }
func (b *fakeInputBackend) cursorPosition() (float64, float64, error) {
	return b.cursorX, b.cursorY, b.cursorErr
}
func (b *fakeInputBackend) postMouse(a string, _, _ float64, _ int, _ bool) error {
	b.mouseCalls++
	b.lastAction = a
	return b.mouseErr
}
func (b *fakeInputBackend) postKey(k string, _ []string) error {
	b.keyCalls++
	b.lastKey = k
	return b.keyErr
}
func (b *fakeInputBackend) postText(s string) error { b.textCalls++; b.lastText = s; return b.textErr }
func (b *fakeInputBackend) postTestEvent() error    { b.testCalls++; return b.testErr }

func useFakeInputBackend(t *testing.T, backend *fakeInputBackend) {
	t.Helper()
	previous := inputBackendFactory
	inputBackendFactory = func() inputBackend { return backend }
	t.Cleanup(func() { inputBackendFactory = previous })
}

func TestInputHandlerSuccessAndFailure(t *testing.T) {
	cfg = Config{TokenHash: hashToken("t")}
	backend := &fakeInputBackend{isAvailable: true, trusted: true, authorized: true, cursorX: 30, cursorY: 40}
	useFakeInputBackend(t, backend)
	cursorMu.Lock()
	cursorKnown, dragging = false, false
	cursorMu.Unlock()

	key := httptest.NewRecorder()
	handleKey(key, httptest.NewRequest("POST", "/", strings.NewReader(`{"type":"key","key":"c"}`)))
	if key.Code != 200 || backend.keyCalls != 1 || backend.lastKey != "c" {
		t.Fatalf("key success: %d %s", key.Code, key.Body.String())
	}
	textResponse := httptest.NewRecorder()
	handleKey(textResponse, httptest.NewRequest("POST", "/", strings.NewReader(`{"type":"text","text":"hello"}`)))
	if textResponse.Code != 200 || backend.textCalls != 1 || backend.lastText != "hello" {
		t.Fatalf("text success: %d %s", textResponse.Code, textResponse.Body.String())
	}
	mouse := httptest.NewRecorder()
	handleMouse(mouse, httptest.NewRequest("POST", "/", strings.NewReader(`{"action":"click"}`)))
	if mouse.Code != 200 || backend.mouseCalls != 1 || backend.lastAction != "click" {
		t.Fatalf("mouse success: %d %s", mouse.Code, mouse.Body.String())
	}

	backend.keyErr = errAccessibilityDenied
	denied := httptest.NewRecorder()
	handleKey(denied, httptest.NewRequest("POST", "/", strings.NewReader(`{"type":"key","key":"return"}`)))
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), `"code":"accessibility_denied"`) {
		t.Fatalf("key denial: %d %s", denied.Code, denied.Body.String())
	}
	backend.keyErr = errors.New("event creation failed")
	failed := httptest.NewRecorder()
	handleKey(failed, httptest.NewRequest("POST", "/", strings.NewReader(`{"type":"key","key":"return"}`)))
	if failed.Code != http.StatusInternalServerError || !strings.Contains(failed.Body.String(), `"code":"input_failed"`) {
		t.Fatalf("key failure: %d %s", failed.Code, failed.Body.String())
	}
	backend.mouseErr = errAccessibilityDenied
	mouseDenied := httptest.NewRecorder()
	handleMouse(mouseDenied, httptest.NewRequest("POST", "/", strings.NewReader(`{"action":"move","dx":1,"dy":1}`)))
	if mouseDenied.Code != http.StatusForbidden || !strings.Contains(mouseDenied.Body.String(), `"code":"accessibility_denied"`) {
		t.Fatalf("mouse denial: %d %s", mouseDenied.Code, mouseDenied.Body.String())
	}
	backend.mouseErr = errors.New("event creation failed")
	mouseFailed := httptest.NewRecorder()
	handleMouse(mouseFailed, httptest.NewRequest("POST", "/", strings.NewReader(`{"action":"click"}`)))
	if mouseFailed.Code != http.StatusInternalServerError || !strings.Contains(mouseFailed.Body.String(), `"code":"input_failed"`) {
		t.Fatalf("mouse failure: %d %s", mouseFailed.Code, mouseFailed.Body.String())
	}
}

func TestInputDiagnosticEndpoints(t *testing.T) {
	cfg = Config{TokenHash: hashToken("t")}
	backend := &fakeInputBackend{isAvailable: true, trusted: true, authorized: true}
	useFakeInputBackend(t, backend)
	t.Setenv("XPC_SERVICE_NAME", "com.joseph.cybermanmac")
	req := httptest.NewRequest(http.MethodGet, "/api/input/diagnostics", nil)
	req.Header.Set("Authorization", "Bearer t")
	response := httptest.NewRecorder()
	auth(handleInputDiagnostics)(response, req)
	if response.Code != 200 {
		t.Fatalf("diagnostics: %d %s", response.Code, response.Body.String())
	}
	for _, field := range []string{"executable", "pid", "launchdManaged", "launchdService", "accessibilityAuthorized", "eventPostAuthorized"} {
		if !strings.Contains(response.Body.String(), field) {
			t.Errorf("diagnostics missing %s: %s", field, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), "tokenHash") || strings.Contains(response.Body.String(), "Bearer t") {
		t.Fatalf("diagnostics leaked auth data: %s", response.Body.String())
	}
	var diagnostics struct {
		Agent struct {
			LaunchdManaged bool   `json:"launchdManaged"`
			LaunchdService string `json:"launchdService"`
		} `json:"agent"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &diagnostics); err != nil ||
		!diagnostics.Agent.LaunchdManaged || diagnostics.Agent.LaunchdService != "com.joseph.cybermanmac" {
		t.Fatalf("launchd diagnostics = %+v, err=%v", diagnostics.Agent, err)
	}

	testReq := httptest.NewRequest(http.MethodPost, "/api/input/diagnostics/test", nil)
	testReq.Header.Set("Authorization", "Bearer t")
	testResponse := httptest.NewRecorder()
	auth(handleInputDiagnosticsTest)(testResponse, testReq)
	if testResponse.Code != 200 || backend.testCalls != 1 || !strings.Contains(testResponse.Body.String(), `"eventPosted":true`) {
		t.Fatalf("test event: %d %s", testResponse.Code, testResponse.Body.String())
	}
	backend.testErr = errAccessibilityDenied
	denied := httptest.NewRecorder()
	auth(handleInputDiagnosticsTest)(denied, testReq)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), `"code":"accessibility_denied"`) {
		t.Fatalf("test denial: %d %s", denied.Code, denied.Body.String())
	}
	noAuth := httptest.NewRecorder()
	auth(handleInputDiagnostics)(noAuth, httptest.NewRequest(http.MethodGet, "/api/input/diagnostics", nil))
	if noAuth.Code != http.StatusUnauthorized {
		t.Fatalf("diagnostics without token: %d", noAuth.Code)
	}
}

func TestLaunchdDetection(t *testing.T) {
	if !isLaunchdManaged(1, "") || !isLaunchdManaged(501, "com.example.agent") {
		t.Fatal("launchd context not detected")
	}
	if isLaunchdManaged(501, "") {
		t.Fatal("interactive child incorrectly identified as launchd")
	}
}

// Handler-level tests (run on Linux; mac-only paths assert 501 there).
func TestMonitorAndPingHandlers(t *testing.T) {
	cfg = Config{TokenHash: hashToken("t")}
	rec := httptest.NewRecorder()
	handlePing(rec, httptest.NewRequest("GET", "/api/ping", nil))
	var ping map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ping); err != nil || ping["version"] != version {
		t.Errorf("ping = %s, want version 2.0", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handleMonitor(rec, httptest.NewRequest("GET", "/api/monitor", nil))
	var mon map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &mon); err != nil {
		t.Fatalf("monitor bad JSON: %v", err)
	}
	for _, k := range []string{"ok", "host", "os", "time", "cpuPercent", "memUsedGB", "memTotalGB",
		"diskFreeGB", "diskTotalGB", "batteryPercent", "batteryCharging", "batteryText",
		"uptimeSeconds", "uptimeText", "wifi", "localIP", "netRxKBps", "netTxKBps", "volume"} {
		if _, present := mon[k]; !present {
			t.Errorf("monitor missing field %q: %s", k, rec.Body.String())
		}
	}
	if runtime.GOOS == "linux" {
		if mon["batteryPercent"] != nil || mon["volume"] != nil {
			t.Errorf("linux battery/volume must be null: %s", rec.Body.String())
		}
		if mon["memTotalGB"].(float64) <= 0 || mon["uptimeSeconds"].(float64) <= 0 {
			t.Errorf("linux monitor should have real mem/uptime: %s", rec.Body.String())
		}
	}
}

func TestInputHandlersValidation(t *testing.T) {
	cfg = Config{TokenHash: hashToken("t")}
	post := func(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		return rec
	}
	if rec := post(handleMouse, `{"action":"teleport"}`); rec.Code != 400 {
		t.Errorf("bad mouse action: got %d, want 400", rec.Code)
	}
	if rec := post(handleKey, `{"type":"key","key":"banana"}`); rec.Code != 400 {
		t.Errorf("bad key: got %d, want 400", rec.Code)
	}
	if rec := post(handleKey, `{"type":"key","key":"return","modifiers":["hyper"]}`); rec.Code != 400 {
		t.Errorf("bad modifier: got %d, want 400", rec.Code)
	}
	if rec := post(handleKey, `{"type":"shortcut","keys":"cmd+banana"}`); rec.Code != 400 {
		t.Errorf("bad shortcut: got %d, want 400", rec.Code)
	}
	if rec := post(handleAutomation, `{"type":"explode","value":"x"}`); rec.Code != 400 {
		t.Errorf("bad automation type: got %d, want 400", rec.Code)
	}
	if runtime.GOOS != "darwin" {
		if rec := post(handleMouse, `{"action":"click"}`); rec.Code != 501 {
			t.Errorf("mouse on linux: got %d, want 501", rec.Code)
		}
		if rec := post(handleKey, `{"type":"text","text":"hi"}`); rec.Code != 501 {
			t.Errorf("key on linux: got %d, want 501", rec.Code)
		}
		if rec := post(handleAutomation, `{"type":"app","value":"Safari"}`); rec.Code != 501 {
			t.Errorf("automation app on linux: got %d, want 501", rec.Code)
		}
		rec := httptest.NewRecorder()
		handleScreenInfo(rec, httptest.NewRequest("GET", "/api/screen/info", nil))
		if rec.Code != 501 {
			t.Errorf("screen info on linux: got %d, want 501", rec.Code)
		}
	}
	// Automation shell shares /api/shell gating and works on Linux.
	cfg.setCmdPassword("pw123")
	if rec := post(handleAutomation, `{"type":"shell","value":"echo auto","password":"wrong"}`); rec.Code != 403 {
		t.Errorf("automation shell wrong pw: got %d, want 403", rec.Code)
	}
	rec := post(handleAutomation, `{"type":"shell","value":"echo auto","password":"pw123"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "auto") {
		t.Errorf("automation shell: got %d body %s", rec.Code, rec.Body.String())
	}
}

func TestFSHandlers(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CYBERMANMAC_ROOT", "")
	drop := filepath.Join(root, "Downloads", "CybermanMac")
	t.Setenv("CYBERMANMAC_DROP", drop)
	cfg = Config{TokenHash: hashToken("t"), FileRoot: root}
	cfg.setCmdPassword("pw123")
	if err := os.MkdirAll(drop, 0755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "keep.txt"), []byte("keep"), 0644)
	os.WriteFile(filepath.Join(drop, "dropfile.txt"), []byte("drop"), 0644)
	os.MkdirAll(filepath.Join(root, "afolder"), 0755)

	get := func(h http.HandlerFunc, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", target, nil))
		return rec
	}
	post := func(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		return rec
	}

	// List root: folders first, parent empty.
	rec := get(handleFSList, "/api/fs/list")
	var list struct {
		Root    string `json:"root"`
		Parent  string `json:"parent"`
		Entries []struct {
			Name  string `json:"name"`
			IsDir bool   `json:"isDir"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != 200 {
		t.Fatalf("fs list: %d %s", rec.Code, rec.Body.String())
	}
	if list.Parent != "" || len(list.Entries) == 0 || !list.Entries[0].IsDir {
		t.Errorf("fs list root wrong: %s", rec.Body.String())
	}
	// Escape attempt via query.
	if rec := get(handleFSList, "/api/fs/list?path="+url.QueryEscape("../")); rec.Code != 400 {
		t.Errorf("fs list escape: got %d, want 400", rec.Code)
	}
	// Download.
	rec = get(handleFSDownload, "/api/fs/download?path="+url.QueryEscape("keep.txt"))
	if rec.Code != 200 || rec.Body.String() != "keep" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "keep.txt") {
		t.Errorf("fs download: %d %q", rec.Code, rec.Body.String())
	}
	// Mkdir + rename (no clobber).
	if rec := post(handleFSMkdir, `{"path":"","name":"newdir"}`); rec.Code != 200 {
		t.Errorf("fs mkdir: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(handleFSMkdir, `{"path":"","name":"newdir"}`); rec.Code != 409 {
		t.Errorf("fs mkdir clobber: got %d, want 409", rec.Code)
	}
	if rec := post(handleFSRename, `{"path":"keep.txt","newName":"afolder"}`); rec.Code != 409 {
		t.Errorf("fs rename clobber: got %d, want 409", rec.Code)
	}
	if rec := post(handleFSRename, `{"path":"keep.txt","newName":"renamed.txt"}`); rec.Code != 200 {
		t.Errorf("fs rename: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(handleFSRename, `{"path":"","newName":"x"}`); rec.Code != 400 {
		t.Errorf("fs rename root: got %d, want 400", rec.Code)
	}
	// Upload into newdir, twice (no clobber).
	upload := func() *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "hello.txt")
		fw.Write([]byte("hello"))
		mw.Close()
		req := httptest.NewRequest("POST", "/api/fs/upload?path="+url.QueryEscape("newdir"), &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		handleFSUpload(rec, req)
		return rec
	}
	if rec := upload(); rec.Code != 200 {
		t.Errorf("fs upload: %d %s", rec.Code, rec.Body.String())
	}
	rec = upload()
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hello (1).txt") {
		t.Errorf("fs upload no-clobber: %d %s", rec.Code, rec.Body.String())
	}
	// Delete: root rejected; outside drop needs command password.
	if rec := post(handleFSDelete, `{"path":"","password":"pw123"}`); rec.Code != 400 {
		t.Errorf("fs delete root: got %d, want 400", rec.Code)
	}
	rec = post(handleFSDelete, `{"path":"renamed.txt"}`)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "command password") {
		t.Errorf("fs delete outside drop without pw: %d %s, want 403 mentioning command password", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "renamed.txt")); err != nil {
		t.Error("file must survive rejected delete")
	}
	if runtime.GOOS != "darwin" {
		// With password: trashed inside root, not unlinked.
		if rec := post(handleFSDelete, `{"path":"renamed.txt","password":"pw123"}`); rec.Code != 200 {
			t.Errorf("fs delete with pw: %d %s", rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(root, ".Trash-cybermanmac", "renamed.txt")); err != nil {
			t.Errorf("deleted file should be in trash folder: %v", err)
		}
		// Inside drop folder: no password needed.
		dropRel := filepath.Join("Downloads", "CybermanMac", "dropfile.txt")
		body, _ := json.Marshal(map[string]string{"path": dropRel})
		if rec := post(handleFSDelete, string(body)); rec.Code != 200 {
			t.Errorf("fs delete inside drop without pw: %d %s", rec.Code, rec.Body.String())
		}
	}
}
