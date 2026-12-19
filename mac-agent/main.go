// CybermanMac agent: token-gated LAN HTTPS server that lets Joseph's phone
// remote-control his Mac. LAN only — never port-forward this.
// 2.3.1 adds TLS (self-signed ECDSA, fingerprint-pinned by clients; see
// tls.go). Plain HTTP only via the explicit CYBERMANMAC_HTTP_ROLLBACK=1 /
// --http-rollback recovery switch.
//
// 2.0 adds: /api/monitor, /api/input/mouse, /api/input/key, a root-confined
// file manager under /api/fs/, /api/screen/info, and /api/automation/run.
// Security model unchanged from 1.0: every endpoint requires the pairing
// token (auth), and shell commands additionally require the command
// password. Deleting files outside the drop folder also requires the
// command password (see handleFSDelete).
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "2.3.1"

type Config struct {
	Token       string `json:"-"` // Runtime only. Never serialized.
	TokenHash   string `json:"tokenHash,omitempty"`
	LegacyToken string `json:"token,omitempty"` // Read once to migrate 2.2 configs.
	Port        int    `json:"port"`
	CmdSalt     string `json:"cmdSalt,omitempty"`
	CmdHash     string `json:"cmdHash,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	// FileRoot confines the file manager. Empty configs default to $HOME.
	FileRoot string `json:"fileRoot,omitempty"`
}

var cfg Config
var cfgDir string
var tokenProvisioningOutput string

func configDir() string {
	if d := os.Getenv("CYBERMANMAC_HOME"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cybermanmac")
}

func dropDir() string {
	if d := os.Getenv("CYBERMANMAC_DROP"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads", "CybermanMac")
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashPassword(salt, pw string) string {
	h := sha256.Sum256([]byte(salt + ":" + pw))
	return hex.EncodeToString(h[:])
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func (c *Config) setCmdPassword(pw string) {
	c.CmdSalt = randHex(16)
	c.CmdHash = hashPassword(c.CmdSalt, pw)
}

func (c *Config) checkCmdPassword(pw string) bool {
	if c.CmdHash == "" || pw == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashPassword(c.CmdSalt, pw)), []byte(c.CmdHash)) == 1
}

func saveConfig() error {
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	return os.WriteFile(filepath.Join(cfgDir, "config.json"), data, 0600)
}

// fileRoot is the effective file-manager root: env override wins, then the
// persisted config value, then $HOME. (The --root flag is folded into the
// config by loadConfig, so it persists.)
func fileRoot() string {
	if d := os.Getenv("CYBERMANMAC_ROOT"); d != "" {
		if abs, err := filepath.Abs(d); err == nil {
			return abs
		}
		return filepath.Clean(d)
	}
	if cfg.FileRoot != "" {
		return cfg.FileRoot
	}
	return mustHome()
}

func loadConfig(portFlag int, resetToken bool, rootFlag string) error {
	cfg = Config{}
	cfgDir = configDir()
	tokenProvisioningOutput = ""
	path := filepath.Join(cfgDir, "config.json")
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return fmt.Errorf("bad config %s: %w", path, err)
		}
	}
	if resetToken || (cfg.TokenHash == "" && cfg.LegacyToken == "") {
		cfg.Token = randHex(16) // 32 hex chars, shown only for explicit provisioning.
		cfg.TokenHash = hashToken(cfg.Token)
		tokenProvisioningOutput = cfg.Token
	} else if cfg.TokenHash == "" {
		// Preserve the pairing token already stored by existing Android installs.
		cfg.Token = cfg.LegacyToken
		cfg.TokenHash = hashToken(cfg.Token)
	}
	cfg.LegacyToken = ""
	if cfg.Port == 0 {
		cfg.Port = 8765
	}
	if portFlag > 0 {
		cfg.Port = portFlag
	}
	if cfg.CreatedAt == "" {
		cfg.CreatedAt = time.Now().Format(time.RFC3339)
	}
	if pw := os.Getenv("CYBERMANMAC_CMD_PASSWORD"); pw != "" && cfg.CmdHash == "" {
		cfg.setCmdPassword(pw)
	}
	// File-manager root precedence: --root flag > CYBERMANMAC_ROOT env >
	// persisted config > $HOME. Flag/env values are persisted so the root
	// is stable across restarts; a 1.0 config (no fileRoot) gets $HOME.
	root := rootFlag
	if root == "" {
		root = os.Getenv("CYBERMANMAC_ROOT")
	}
	if root != "" {
		if abs, err := filepath.Abs(root); err == nil {
			cfg.FileRoot = abs
		} else {
			cfg.FileRoot = filepath.Clean(root)
		}
	}
	if cfg.FileRoot == "" {
		cfg.FileRoot = mustHome()
	}
	return saveConfig()
}

var tailnetIPv4 = mustCIDR("100.64.0.0/10")
var tailnetIPv6 = mustCIDR("fd7a:115c:a1e0::/48")

func mustCIDR(cidr string) *net.IPNet {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return network
}

func isAllowedPeerIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return ip.IsPrivate() || tailnetIPv4.Contains(ip) || tailnetIPv6.Contains(ip)
}

func localIPs() []string {
	var ips []string
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || !isAllowedPeerIP(ipnet.IP) {
				continue
			}
			ips = append(ips, ipnet.IP.String())
		}
	}
	sort.Strings(ips)
	return ips
}

func restrictPeerNetworks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !isAllowedPeerIP(net.ParseIP(host)) {
			writeErr(w, http.StatusForbidden, "connection must come from a private LAN or tailnet address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tlsCfg nil means explicit HTTP rollback; non-nil wraps every listener.
func serveOnPrivateInterfaces(srv *http.Server, port int, tlsCfg *tls.Config) error {
	listeners := make(map[string]net.Listener)
	reconcile := func() {
		current := make(map[string]bool)
		for _, ip := range localIPs() {
			address := net.JoinHostPort(ip, strconv.Itoa(port))
			current[address] = true
			if listeners[address] != nil {
				continue
			}
			listener, err := net.Listen("tcp", address)
			if err != nil {
				fmt.Fprintf(os.Stderr, "listener unavailable on %s: %v\n", address, err)
				continue
			}
			listeners[address] = listener
			go func(l net.Listener) { _ = srv.Serve(wrapListener(l, tlsCfg)) }(listener)
		}
		for address, listener := range listeners {
			if !current[address] {
				_ = listener.Close()
				delete(listeners, address)
			}
		}
	}
	reconcile()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		reconcile()
	}
	return nil
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func decodeBody(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		want := cfg.TokenHash
		// Keep direct handler tests and older in-process callers compatible.
		if want == "" && cfg.Token != "" {
			want = hashToken(cfg.Token)
		}
		if subtle.ConstantTimeCompare([]byte(hashToken(got)), []byte(want)) != 1 || got == "" {
			writeErr(w, http.StatusUnauthorized, "bad or missing pairing token")
			return
		}
		next(w, r)
	}
}

func isMac() bool { return runtime.GOOS == "darwin" }

func hasInteractiveStdin() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func osa(script string) (string, error) {
	if !isMac() {
		return "", fmt.Errorf("macOS only (agent is running on %s)", runtime.GOOS)
	}
	return runCmd(10*time.Second, "osascript", "-e", script)
}

func osaQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

// sanitizeFilename strips any path components and dangerous characters.
func sanitizeFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' || r == ' ' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ".")
	if out == "" {
		out = "file"
	}
	if len(out) > 180 {
		out = out[:180]
	}
	return out
}

// uniquePath returns dir/name, or dir/"name (1).ext", "(2)", ... if taken,
// so uploads/trash moves never clobber an existing file. Lstat (not Stat)
// so a dangling symlink counts as taken — creating through it would write
// to wherever it points.
func uniquePath(dir, name string) string {
	dest := filepath.Join(dir, name)
	if _, err := os.Lstat(dest); os.IsNotExist(err) {
		return dest
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", base, i, ext))
		if _, err := os.Lstat(cand); os.IsNotExist(err) {
			return cand
		}
	}
}

// ---------- handlers ----------

func handlePing(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	writeJSON(w, 200, map[string]any{"ok": true, "name": "CybermanMac", "version": version, "host": host, "os": runtime.GOOS})
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	// Authenticated status: version + transport. The fingerprint is safe
	// to show here (it is a public pin value, printed in the startup log);
	// it lets a paired client confirm it pinned the cert this agent serves.
	info := map[string]any{"ok": true, "os": runtime.GOOS, "version": version,
		"time":       time.Now().Format(time.RFC3339),
		"tlsEnabled": agentTLSEnabled, "tlsFingerprint": agentTLSFingerprint}
	if host, err := os.Hostname(); err == nil {
		info["host"] = host
	}
	// Disk free on home volume
	var st syscall.Statfs_t
	home, _ := os.UserHomeDir()
	if err := syscall.Statfs(home, &st); err == nil {
		info["diskFreeGB"] = float64(st.Bavail*uint64(st.Bsize)) / 1e9
		info["diskTotalGB"] = float64(st.Blocks*uint64(st.Bsize)) / 1e9
	}
	if isMac() {
		if out, err := runCmd(5*time.Second, "pmset", "-g", "batt"); err == nil {
			info["battery"] = parseBattery(out)
		}
		if out, err := runCmd(5*time.Second, "uptime"); err == nil {
			info["uptime"] = out
		}
		if out, err := osa(`output volume of (get volume settings)`); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(out)); err == nil {
				info["volume"] = v
			}
		}
		if out, err := runCmd(5*time.Second, "networksetup", "-getairportnetwork", "en0"); err == nil {
			info["wifi"] = strings.TrimSpace(strings.TrimPrefix(out, "Current Wi-Fi Network:"))
		}
	} else {
		if data, err := os.ReadFile("/proc/uptime"); err == nil {
			f := strings.Fields(string(data))
			if len(f) > 0 {
				if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
					info["uptimeSeconds"] = int64(secs)
				}
			}
		}
	}
	writeJSON(w, 200, info)
}

func parseBattery(pmsetOut string) string {
	for _, line := range strings.Split(pmsetOut, "\n") {
		if strings.Contains(line, "%") {
			return strings.TrimSpace(line)
		}
	}
	return strings.TrimSpace(pmsetOut)
}

func handleMedia(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Value  int    `json:"value"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}

	// Use macOS' system media-key handling for transport controls. This
	// targets the active media session (including Safari video) instead of
	// sending AppleScript commands only to Spotify or Music.
	var script string
	switch req.Action {
	case "playpause", "play", "pause", "next", "previous":
		keyCode := map[string]int{
			"previous":  98,  // F7 / previous track
			"playpause": 100, // F8 / play-pause
			"play":      100,
			"pause":     100,
			"next":      101, // F9 / next track
		}[req.Action]
		script = fmt.Sprintf(`tell application "System Events" to key code %d`, keyCode)
	case "volume":
		v := req.Value
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		script = fmt.Sprintf("set volume output volume %d", v)
	case "volumeUp", "volumeDown":
		delta := 10
		if req.Action == "volumeDown" {
			delta = -10
		}
		script = fmt.Sprintf(`set v to (output volume of (get volume settings)) + (%d)
if v > 100 then set v to 100
if v < 0 then set v to 0
set volume output volume v
return v`, delta)
	case "mute":
		script = "set volume output muted true"
	case "unmute":
		script = "set volume output muted false"
	default:
		writeErr(w, 400, "unknown media action: "+req.Action)
		return
	}

	out, err := osa(script)
	if err != nil {
		message := strings.TrimSpace(out + " " + err.Error())
		if req.Action == "playpause" || req.Action == "play" || req.Action == "pause" ||
			req.Action == "next" || req.Action == "previous" {
			message = "macOS could not send the media key. Check CybermanMac's Accessibility permission in System Settings > Privacy & Security > Accessibility. " + message
		}
		writeErr(w, 500, message)
		return
	}
	resp := map[string]any{"ok": true, "action": req.Action}
	if v, err := strconv.Atoi(strings.TrimSpace(out)); err == nil {
		resp["volume"] = v
	}
	writeJSON(w, 200, resp)
}

func handlePower(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	var err error
	var out string
	switch req.Action {
	case "lock":
		// Ctrl+Cmd+Q locks. Needs Accessibility permission for the agent.
		out, err = osa(`tell application "System Events" to keystroke "q" using {control down, command down}`)
		if err != nil {
			// Fallback: display sleep (locks if "require password after sleep" is on)
			out2, err2 := runCmd(5*time.Second, "pmset", "displaysleepnow")
			if err2 == nil {
				writeJSON(w, 200, map[string]any{"ok": true, "action": "lock", "note": "display slept (keystroke lock failed — grant Accessibility permission for true lock)"})
				return
			}
			out = out + " " + out2
		}
	case "displayoff":
		out, err = runCmd(5*time.Second, "pmset", "displaysleepnow")
	case "sleep":
		out, err = runCmd(5*time.Second, "pmset", "sleepnow")
	case "wake":
		out, err = runCmd(5*time.Second, "caffeinate", "-u", "-t", "1")
	default:
		writeErr(w, 400, "unknown power action: "+req.Action)
		return
	}
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "action": req.Action})
}

func handleApps(w http.ResponseWriter, r *http.Request) {
	apps := []string{}
	if isMac() {
		for _, dir := range []string{"/Applications", filepath.Join(mustHome(), "Applications")} {
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".app") {
					apps = append(apps, strings.TrimSuffix(e.Name(), ".app"))
				}
			}
		}
		sort.Strings(apps)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "apps": apps})
}

func mustHome() string { h, _ := os.UserHomeDir(); return h }

func handleOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		App string `json:"app"`
		URL string `json:"url"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	var out string
	var err error
	switch {
	case req.App != "":
		out, err = runCmd(10*time.Second, "open", "-a", req.App)
	case strings.HasPrefix(req.URL, "http://") || strings.HasPrefix(req.URL, "https://"):
		out, err = runCmd(10*time.Second, "open", req.URL)
	default:
		writeErr(w, 400, "provide app name or http(s) url")
		return
	}
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func handleClipboardGet(w http.ResponseWriter, r *http.Request) {
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	out, err := exec.Command("pbpaste").Output()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "text": string(out)})
}

func handleClipboardSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	cmd := exec.Command("pbcopy")
	cmd.Stdin = strings.NewReader(req.Text)
	if out, err := cmd.CombinedOutput(); err != nil {
		writeErr(w, 500, strings.TrimSpace(string(out)+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "chars": len([]rune(req.Text))})
}

const maxUpload = 100 << 20 // 100 MB

func handleUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, 400, "upload too large or bad form: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing file field")
		return
	}
	defer file.Close()
	dir := dropDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	name := sanitizeFilename(header.Filename)
	dest := uniquePath(dir, name)
	name = filepath.Base(dest)
	out, err := os.Create(dest)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	n, err := io.Copy(out, file)
	out.Close()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": name, "bytes": n, "savedTo": dest})
}

func handleFiles(w http.ResponseWriter, r *http.Request) {
	dir := dropDir()
	os.MkdirAll(dir, 0755)
	entries, _ := os.ReadDir(dir)
	files := []map[string]any{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			files = append(files, map[string]any{
				"name": e.Name(), "bytes": info.Size(),
				"modified": info.ModTime().Format(time.RFC3339),
			})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i]["name"].(string) < files[j]["name"].(string) })
	writeJSON(w, 200, map[string]any{"ok": true, "files": files, "folder": dir})
}

func handleDownload(w http.ResponseWriter, r *http.Request) {
	name := sanitizeFilename(r.URL.Query().Get("name"))
	path := filepath.Join(dropDir(), name)
	if !strings.HasPrefix(path, dropDir()+string(os.PathSeparator)) {
		writeErr(w, 400, "bad name")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	defer f.Close()
	info, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	if info != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	io.Copy(w, f)
}

// resizeNearest downscales img so width <= maxW, preserving aspect.
func resizeNearest(img image.Image, maxW int) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxW {
		return img
	}
	nh := h * maxW / w
	if nh < 1 {
		nh = 1
	}
	dst := image.NewRGBA(image.Rect(0, 0, maxW, nh))
	for y := 0; y < nh; y++ {
		sy := b.Min.Y + y*h/nh
		for x := 0; x < maxW; x++ {
			sx := b.Min.X + x*w/maxW
			dst.Set(x, y, img.At(sx, sy))
		}
	}
	return dst
}

var _ = color.RGBA{}

func handleScreenshot(w http.ResponseWriter, r *http.Request) {
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	tmp := filepath.Join(os.TempDir(), "cybermanmac-shot.png")
	defer os.Remove(tmp)
	out, err := runCmd(15*time.Second, "screencapture", "-x", tmp)
	if err != nil {
		writeErr(w, 500, "screencapture failed (grant Screen Recording permission to the agent/Terminal): "+strings.TrimSpace(out+" "+err.Error()))
		return
	}
	f, err := os.Open(tmp)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer f.Close()
	img, _, err := image.Decode(f)
	if err != nil {
		writeErr(w, 500, "decode screenshot: "+err.Error())
		return
	}
	maxW := 1600
	if v := r.URL.Query().Get("w"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 200 && n <= 4000 {
			maxW = n
		}
	}
	quality := 80
	if v := r.URL.Query().Get("q"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			quality = n
			if quality < 40 {
				quality = 40
			}
			if quality > 95 {
				quality = 95
			}
		}
	}
	// Report pre-resize pixel dimensions so the app can map taps on the
	// (possibly downscaled) image back to display coordinates.
	orig := img.Bounds()
	w.Header().Set("X-Orig-Width", strconv.Itoa(orig.Dx()))
	w.Header().Set("X-Orig-Height", strconv.Itoa(orig.Dy()))
	img = resizeNearest(img, maxW)
	w.Header().Set("Content-Type", "image/jpeg")
	jpeg.Encode(w, img, &jpeg.Options{Quality: quality})
}

func handleShell(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command  string `json:"command"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	code, resp := runShellCommand(req.Command, req.Password)
	writeJSON(w, code, resp)
}

// runShellCommand is the shared shell execution behind /api/shell and
// /api/automation/run {type:"shell"}. Same gating both ways: a command
// password must be set on the agent and the caller must supply it.
func runShellCommand(command, password string) (int, map[string]any) {
	if cfg.CmdHash == "" {
		return 403, map[string]any{"ok": false, "error": "command password not set on Mac agent — run: cybermanmac-agent --set-password"}
	}
	if !cfg.checkCmdPassword(password) {
		return 403, map[string]any{"ok": false, "error": "bad command password"}
	}
	if strings.TrimSpace(command) == "" {
		return 400, map[string]any{"ok": false, "error": "empty command"}
	}
	shell := "/bin/zsh"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, shell, "-lc", command)
	cmd.Dir = mustHome()
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			exit = -1
			stderr.WriteString("\n[timed out after 30s]")
		} else {
			exit = -1
			stderr.WriteString("\n" + err.Error())
		}
	}
	trim := func(s string) string {
		if len(s) > 200000 {
			return s[:200000] + "\n[output truncated]"
		}
		return s
	}
	return 200, map[string]any{
		"ok": true, "exitCode": exit,
		"stdout": trim(stdout.String()), "stderr": trim(stderr.String()),
	}
}

func handleNotify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	if req.Title == "" {
		req.Title = "CybermanMac"
	}
	out, err := osa(fmt.Sprintf("display notification %s with title %s", osaQuote(req.Body), osaQuote(req.Title)))
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func handleSay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeErr(w, 400, "provide text")
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only (agent is running on "+runtime.GOOS+")")
		return
	}
	go exec.Command("say", req.Text).Run()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func promptPassword() {
	fmt.Print("Set a command password (required for terminal commands from phone): ")
	reader := bufio.NewReader(os.Stdin)
	pw, _ := reader.ReadString('\n')
	pw = strings.TrimSpace(pw)
	if pw == "" {
		fmt.Println("No password set — terminal endpoint stays disabled. Run with --set-password later.")
		return
	}
	cfg.setCmdPassword(pw)
	if err := saveConfig(); err != nil {
		fmt.Println("save failed:", err)
		return
	}
	fmt.Println("Command password set.")
}

func main() {
	portFlag := flag.Int("port", 0, "port to listen on (default from config, 8765)")
	setPw := flag.Bool("set-password", false, "set/change the command password and exit")
	resetToken := flag.Bool("reset-token", false, "generate a new pairing token")
	rootFlag := flag.String("root", "", "file-manager root folder (default $HOME; persisted in config)")
	httpRollback := flag.Bool("http-rollback", false, "RECOVERY ONLY: serve plain HTTP instead of HTTPS (same as CYBERMANMAC_HTTP_ROLLBACK=1)")
	printFP := flag.Bool("print-tls-fingerprint", false, "print the TLS certificate SHA256 fingerprint and exit (generates the cert on first run)")
	flag.Parse()

	if *resetToken && !hasInteractiveStdin() {
		fmt.Fprintln(os.Stderr, "--reset-token requires an interactive Terminal; no token was rotated.")
		return
	}
	if err := loadConfig(*portFlag, *resetToken, *rootFlag); err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(1)
	}
	if *setPw {
		promptPassword()
		return
	}
	if *resetToken {
		fmt.Printf("New pairing token (copy now; it will not be shown again): %s\n", tokenProvisioningOutput)
		return
	}
	if *printFP {
		_, fp, err := loadOrCreateTLSConfig(cfgDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tls error:", err)
			os.Exit(1)
		}
		fmt.Println(fp)
		return
	}
	// Transport decision, fail-closed: HTTPS unless the explicit rollback
	// switch is set; a certificate error aborts startup, never downgrades.
	var tlsCfg *tls.Config
	if httpRollbackRequested(*httpRollback) {
		agentTLSEnabled = false
		agentTLSFingerprint = ""
		fmt.Fprintln(os.Stderr, "WARNING: CYBERMANMAC_HTTP_ROLLBACK is set — serving PLAIN HTTP (recovery only). Unset it and restart to return to HTTPS.")
	} else {
		var err error
		tlsCfg, agentTLSFingerprint, err = loadOrCreateTLSConfig(cfgDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tls error (fail-closed, not serving plain HTTP):", err)
			os.Exit(1)
		}
		agentTLSEnabled = true
	}
	if cfg.CmdHash == "" {
		if fi, _ := os.Stdin.Stat(); fi != nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			fmt.Println("First run: terminal commands need their own password.")
			promptPassword()
		} else {
			fmt.Println("Note: no command password set; terminal endpoint disabled. Run: cybermanmac-agent --set-password")
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/ping", auth(handlePing))
	mux.HandleFunc("/api/status", auth(handleStatus))
	mux.HandleFunc("/api/media", auth(handleMedia))
	mux.HandleFunc("/api/power", auth(handlePower))
	mux.HandleFunc("/api/apps", auth(handleApps))
	mux.HandleFunc("/api/open", auth(handleOpen))
	mux.HandleFunc("/api/clipboard", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			handleClipboardGet(w, r)
		} else {
			handleClipboardSet(w, r)
		}
	}))
	mux.HandleFunc("/api/files/upload", auth(handleUpload))
	mux.HandleFunc("/api/files/download", auth(handleDownload))
	mux.HandleFunc("/api/files", auth(handleFiles))
	mux.HandleFunc("/api/screenshot", auth(handleScreenshot))
	mux.HandleFunc("/api/shell", auth(handleShell))
	mux.HandleFunc("/api/notify", auth(handleNotify))
	mux.HandleFunc("/api/say", auth(handleSay))
	// 2.0 endpoints — same pairing-token auth as everything else.
	mux.HandleFunc("/api/monitor", auth(handleMonitor))
	mux.HandleFunc("/api/input/mouse", auth(handleMouse))
	mux.HandleFunc("/api/input/key", auth(handleKey))
	mux.HandleFunc("/api/input/diagnostics", auth(handleInputDiagnostics))
	mux.HandleFunc("/api/input/diagnostics/test", auth(handleInputDiagnosticsTest))
	mux.HandleFunc("/api/fs/list", auth(handleFSList))
	mux.HandleFunc("/api/fs/download", auth(handleFSDownload))
	mux.HandleFunc("/api/fs/upload", auth(handleFSUpload))
	mux.HandleFunc("/api/fs/rename", auth(handleFSRename))
	mux.HandleFunc("/api/fs/delete", auth(handleFSDelete))
	mux.HandleFunc("/api/fs/mkdir", auth(handleFSMkdir))
	mux.HandleFunc("/api/fs/open", auth(handleFSOpen))
	mux.HandleFunc("/api/screen/info", auth(handleScreenInfo))
	mux.HandleFunc("/api/automation/run", auth(handleAutomation))

	ips := localIPs()
	scheme := "https"
	if !agentTLSEnabled {
		scheme = "http (ROLLBACK)"
	}
	fmt.Printf("🤖 CybermanMac agent %s running on private LAN/Tailscale interfaces (%s).\n", version, scheme)
	if agentTLSEnabled {
		fmt.Printf("   TLS fingerprint (SHA256): %s\n", agentTLSFingerprint)
		fmt.Printf("CYBERMANMAC_TLS_FINGERPRINT=%s\n", agentTLSFingerprint)
	}
	for _, ip := range ips {
		fmt.Printf("   Available address: %s   Port: %d\n", ip, cfg.Port)
	}
	if len(ips) == 0 {
		fmt.Printf("   Waiting for a private LAN or Tailscale interface on port %d.\n", cfg.Port)
	}
	if tokenProvisioningOutput != "" {
		if hasInteractiveStdin() {
			fmt.Printf("Pairing token (copy now; it will not be shown again): %s\n", tokenProvisioningOutput)
		} else {
			fmt.Println("Pairing token was withheld from noninteractive output. Stop the agent and run --reset-token in Terminal to pair.")
		}
		tokenProvisioningOutput = ""
	}
	fmt.Printf("   File drop folder: %s\n", dropDir())
	fmt.Printf("   File manager root: %s\n", fileRoot())

	srv := &http.Server{
		Handler:           restrictPeerNetworks(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}
	if err := serveOnPrivateInterfaces(srv, cfg.Port, tlsCfg); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}

// ============================ 2.0: monitor ============================
//
// GET /api/monitor — one JSON snapshot for the app's dashboard. All fields
// are always present; batteryPercent/volume are null when unknown (e.g.
// Linux, or a desktop Mac with no battery).
//
// Parsers below are pure functions over command/file output so they can be
// unit-tested with fixtures on any OS. CPU and network throughput need a
// previous sample to diff against; those baselines live in monCache.

var (
	batteryPctRe = regexp.MustCompile(`(\d{1,3})%`)
	boottimeRe   = regexp.MustCompile(`sec\s*=\s*(\d+)`)
)

// parseTopCPU extracts CPU busy % from `top -l 2 -n 0` output. The first
// sample top prints is a since-boot average, so the LAST "CPU usage:" line
// (the interval sample) wins. Busy = 100 - idle.
func parseTopCPU(out string) (float64, bool) {
	var idle float64
	found := false
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "CPU usage:") {
			continue
		}
		// e.g. "CPU usage: 12.34% user, 5.67% sys, 81.99% idle"
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if strings.HasSuffix(part, "% idle") {
				if v, err := strconv.ParseFloat(strings.TrimSuffix(part, "% idle"), 64); err == nil {
					idle, found = v, true
				}
			}
		}
	}
	if !found {
		return 0, false
	}
	return clampPercent(100 - idle), true
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

type vmStat struct {
	PageSize   int64
	Active     int64
	Wired      int64
	Compressed int64
	Free       int64
	Inactive   int64
}

// parseVMStat parses macOS `vm_stat` output (page counts).
func parseVMStat(out string) (vmStat, bool) {
	var vs vmStat
	vs.PageSize = 4096
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "page size of") {
			// "Mach Virtual Memory Statistics: (page size of 16384 bytes)"
			f := strings.Fields(line)
			for i, w := range f {
				if w == "of" && i+1 < len(f) {
					if n, err := strconv.ParseInt(f[i+1], 10, 64); err == nil && n > 0 {
						vs.PageSize = n
					}
				}
			}
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(val), "."), 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(name) {
		case "Pages active":
			vs.Active = n
		case "Pages wired down":
			vs.Wired = n
		case "Pages occupied by compressor":
			vs.Compressed = n
		case "Pages free":
			vs.Free = n
		case "Pages inactive":
			vs.Inactive = n
		}
	}
	return vs, vs.Active+vs.Wired > 0
}

// usedBytes approximates Activity Monitor's "Memory Used":
// active + wired + compressed pages.
func (vs vmStat) usedBytes() int64 {
	return (vs.Active + vs.Wired + vs.Compressed) * vs.PageSize
}

// parseBatteryPercent parses `pmset -g batt` output.
// e.g. " -InternalBattery-0 (id=123)\t87%; charging; 0:42 remaining present: true"
// "charged" (plugged in, full) reports charging=false; the human-readable
// batteryText still shows the raw line. Careful: "discharging" and
// "not charging" both contain the substring "charging".
func parseBatteryPercent(out string) (percent int, charging bool, ok bool) {
	m := batteryPctRe.FindStringSubmatch(out)
	if m == nil {
		return 0, false, false
	}
	percent, err := strconv.Atoi(m[1])
	if err != nil || percent > 100 {
		return 0, false, false
	}
	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "discharging"), strings.Contains(lower, "not charging"):
		charging = false
	case strings.Contains(lower, "; charging"), strings.Contains(lower, " charging;"):
		charging = true
	}
	return percent, charging, true
}

// parseMeminfo parses Linux /proc/meminfo (values in kB).
func parseMeminfo(out string) (totalKB, availKB int64, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		name, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		f := strings.Fields(val)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(name) {
		case "MemTotal":
			totalKB = n
		case "MemAvailable":
			availKB = n
		}
	}
	return totalKB, availKB, totalKB > 0
}

// parseProcStatCPU parses the aggregate "cpu " line of Linux /proc/stat,
// returning idle (idle+iowait) and total jiffies.
func parseProcStatCPU(out string) (idle, total uint64, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || f[0] != "cpu" {
			continue
		}
		vals := make([]uint64, 0, len(f)-1)
		for _, s := range f[1:] {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			vals = append(vals, n)
			total += n
		}
		// user nice system idle iowait irq softirq steal ...
		idle = vals[3] + vals[4]
		return idle, total, total > 0
	}
	return 0, 0, false
}

// cpuPercentFromProc diffs two /proc/stat samples into a busy %.
func cpuPercentFromProc(prevIdle, prevTotal, idle, total uint64) float64 {
	if total <= prevTotal {
		return 0
	}
	dTotal := float64(total - prevTotal)
	dIdle := float64(idle - prevIdle)
	return clampPercent(100 * (1 - dIdle/dTotal))
}

// parseNetDev sums rx/tx byte counters from Linux /proc/net/dev,
// skipping loopback.
func parseNetDev(out string) (rx, tx uint64, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		iface := strings.TrimSpace(name)
		if iface == "lo" || iface == "" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
		ok = true
	}
	return rx, tx, ok
}

// parseNetstatIB sums Ibytes/Obytes from macOS `netstat -ib`. Each
// interface has several rows (link-layer + one per address); only the
// "<Link#n>" rows are summed to avoid double-counting, and lo0 is skipped.
// Column positions come from the header line.
func parseNetstatIB(out string) (rx, tx uint64, ok bool) {
	iRx, iTx := -1, -1
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Name" {
			for i, h := range f {
				if h == "Ibytes" {
					iRx = i
				}
				if h == "Obytes" {
					iTx = i
				}
			}
			continue
		}
		if iRx < 0 || iTx < 0 || len(f) <= iRx || len(f) <= iTx {
			continue
		}
		if f[0] == "lo0" || !strings.Contains(line, "<Link#") {
			continue
		}
		r, err1 := strconv.ParseUint(f[iRx], 10, 64)
		t, err2 := strconv.ParseUint(f[iTx], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
		ok = true
	}
	return rx, tx, ok
}

// throughputKBps converts a byte-counter delta over dt seconds to KB/s
// (1 KB = 1024 bytes). Counter resets/wraps report 0 rather than garbage.
func throughputKBps(prev, cur uint64, dtSeconds float64) float64 {
	if cur < prev || dtSeconds <= 0 {
		return 0
	}
	return float64(cur-prev) / dtSeconds / 1024
}

// parseBoottime extracts the boot epoch from `sysctl -n kern.boottime`:
// "{ sec = 1733000000, usec = 123456 } Sat Dec  7 10:00:00 2025"
func parseBoottime(out string) (int64, bool) {
	m := boottimeRe.FindStringSubmatch(out)
	if m == nil {
		return 0, false
	}
	sec, err := strconv.ParseInt(m[1], 10, 64)
	return sec, err == nil && sec > 0
}

// parseProcUptime parses Linux /proc/uptime ("123456.78 98765.43").
func parseProcUptime(out string) (int64, bool) {
	f := strings.Fields(out)
	if len(f) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return int64(secs), true
}

func formatUptime(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh %dm", d, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	default:
		return fmt.Sprintf("%dm %ds", m, s)
	}
}

// parseWifi extracts the SSID from `networksetup -getairportnetwork en0`.
// Returns "" when not associated / Wi-Fi off.
func parseWifi(out string) string {
	out = strings.TrimSpace(out)
	if strings.HasPrefix(out, "Current Wi-Fi Network:") {
		return strings.TrimSpace(strings.TrimPrefix(out, "Current Wi-Fi Network:"))
	}
	return ""
}

// monCache holds diff baselines + the ~2s CPU cache so dashboard polling
// stays cheap (`top -l 2` takes about a second to run).
type monitorCache struct {
	mu        sync.Mutex
	cpuAt     time.Time
	cpuPct    float64
	hasCPU    bool
	procIdle  uint64
	procTotal uint64
	hasProc   bool
	netRx     uint64
	netTx     uint64
	netAt     time.Time
	hasNet    bool
	rxKBps    float64
	txKBps    float64
}

var monCache monitorCache

// sampleNetRates diffs fresh byte counters against the previous sample.
// Samples <0.5s apart reuse the last computed rates (too noisy otherwise)
// without moving the baseline.
func (c *monitorCache) sampleNetRates(rx, tx uint64, now time.Time) (float64, float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasNet {
		c.netRx, c.netTx, c.netAt, c.hasNet = rx, tx, now, true
		return 0, 0
	}
	dt := now.Sub(c.netAt).Seconds()
	if dt < 0.5 {
		return c.rxKBps, c.txKBps
	}
	c.rxKBps = throughputKBps(c.netRx, rx, dt)
	c.txKBps = throughputKBps(c.netTx, tx, dt)
	c.netRx, c.netTx, c.netAt = rx, tx, now
	return c.rxKBps, c.txKBps
}

func macCPUPct() float64 {
	monCache.mu.Lock()
	if monCache.hasCPU && time.Since(monCache.cpuAt) < 2*time.Second {
		v := monCache.cpuPct
		monCache.mu.Unlock()
		return v
	}
	monCache.mu.Unlock()
	out, err := runCmd(5*time.Second, "top", "-l", "2", "-n", "0")
	if err != nil {
		return 0
	}
	pct, ok := parseTopCPU(out)
	if !ok {
		return 0
	}
	monCache.mu.Lock()
	monCache.cpuPct, monCache.cpuAt, monCache.hasCPU = pct, time.Now(), true
	monCache.mu.Unlock()
	return pct
}

func linuxCPUPct() float64 {
	read := func() (uint64, uint64, bool) {
		data, err := os.ReadFile("/proc/stat")
		if err != nil {
			return 0, 0, false
		}
		return parseProcStatCPU(string(data))
	}
	idle, total, ok := read()
	if !ok {
		return 0
	}
	monCache.mu.Lock()
	prevIdle, prevTotal, has := monCache.procIdle, monCache.procTotal, monCache.hasProc
	monCache.procIdle, monCache.procTotal, monCache.hasProc = idle, total, true
	monCache.mu.Unlock()
	if !has {
		// First call: take a short second sample so the dashboard shows a
		// real number immediately instead of 0.
		time.Sleep(120 * time.Millisecond)
		idle2, total2, ok2 := read()
		if !ok2 {
			return 0
		}
		monCache.mu.Lock()
		monCache.procIdle, monCache.procTotal = idle2, total2
		monCache.mu.Unlock()
		return cpuPercentFromProc(idle, total, idle2, total2)
	}
	return cpuPercentFromProc(prevIdle, prevTotal, idle, total)
}

func handleMonitor(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	now := time.Now()
	resp := map[string]any{
		"ok": true, "host": host, "os": runtime.GOOS,
		"time":            now.Format(time.RFC3339),
		"cpuPercent":      0.0,
		"memUsedGB":       0.0,
		"memTotalGB":      0.0,
		"diskFreeGB":      0.0,
		"diskTotalGB":     0.0,
		"batteryPercent":  nil,
		"batteryCharging": false,
		"batteryText":     "",
		"uptimeSeconds":   int64(0),
		"uptimeText":      "",
		"wifi":            "",
		"localIP":         "",
		"netRxKBps":       0.0,
		"netTxKBps":       0.0,
		"volume":          nil,
	}
	if ips := localIPs(); len(ips) > 0 {
		resp["localIP"] = ips[0]
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(mustHome(), &st); err == nil {
		resp["diskFreeGB"] = float64(st.Bavail*uint64(st.Bsize)) / 1e9
		resp["diskTotalGB"] = float64(st.Blocks*uint64(st.Bsize)) / 1e9
	}

	if isMac() {
		resp["cpuPercent"] = macCPUPct()
		if out, err := runCmd(5*time.Second, "sysctl", "-n", "hw.memsize"); err == nil {
			if total, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil {
				resp["memTotalGB"] = float64(total) / 1e9
			}
		}
		if out, err := runCmd(5*time.Second, "vm_stat"); err == nil {
			if vs, ok := parseVMStat(out); ok {
				resp["memUsedGB"] = float64(vs.usedBytes()) / 1e9
			}
		}
		if out, err := runCmd(5*time.Second, "pmset", "-g", "batt"); err == nil {
			resp["batteryText"] = parseBattery(out)
			if pct, charging, ok := parseBatteryPercent(out); ok {
				resp["batteryPercent"] = pct
				resp["batteryCharging"] = charging
			}
		}
		if out, err := runCmd(5*time.Second, "sysctl", "-n", "kern.boottime"); err == nil {
			if boot, ok := parseBoottime(out); ok {
				secs := now.Unix() - boot
				resp["uptimeSeconds"] = secs
				resp["uptimeText"] = formatUptime(secs)
			}
		}
		if resp["uptimeText"] == "" {
			if out, err := runCmd(5*time.Second, "uptime"); err == nil {
				resp["uptimeText"] = out
			}
		}
		for _, dev := range []string{"en0", "en1"} {
			if out, err := runCmd(5*time.Second, "networksetup", "-getairportnetwork", dev); err == nil {
				if ssid := parseWifi(out); ssid != "" {
					resp["wifi"] = ssid
					break
				}
			}
		}
		if out, err := osa(`output volume of (get volume settings)`); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(out)); err == nil {
				resp["volume"] = v
			}
		}
		if out, err := runCmd(5*time.Second, "netstat", "-ib"); err == nil {
			if rx, tx, ok := parseNetstatIB(out); ok {
				resp["netRxKBps"], resp["netTxKBps"] = monCache.sampleNetRates(rx, tx, now)
			}
		}
	} else {
		// Linux: real partial data; battery/wifi/volume stay null/empty.
		resp["cpuPercent"] = linuxCPUPct()
		if data, err := os.ReadFile("/proc/meminfo"); err == nil {
			if totalKB, availKB, ok := parseMeminfo(string(data)); ok {
				resp["memTotalGB"] = float64(totalKB*1024) / 1e9
				resp["memUsedGB"] = float64((totalKB-availKB)*1024) / 1e9
			}
		}
		if data, err := os.ReadFile("/proc/uptime"); err == nil {
			if secs, ok := parseProcUptime(string(data)); ok {
				resp["uptimeSeconds"] = secs
				resp["uptimeText"] = formatUptime(secs)
			}
		}
		if data, err := os.ReadFile("/proc/net/dev"); err == nil {
			if rx, tx, ok := parseNetDev(string(data)); ok {
				resp["netRxKBps"], resp["netTxKBps"] = monCache.sampleNetRates(rx, tx, now)
			}
		}
	}
	writeJSON(w, 200, resp)
}

// ============================ 2.0: input ============================
//
// POST /api/input/mouse and /api/input/key turn the phone into a trackpad /
// keyboard. macOS only (501 elsewhere). CoreGraphics posts events directly
// from the agent process, which must be authorized in Accessibility.
//
// Validation runs before the backend check, so bad input is a 400 on any OS
// and only well-formed requests get the 501 on unsupported platforms.

func runJXA(script string) (string, error) {
	if !isMac() {
		return "", fmt.Errorf("macOS only (agent is running on %s)", runtime.GOOS)
	}
	return runCmd(10*time.Second, "osascript", "-l", "JavaScript", "-e", script)
}

// clampCoord keeps cursor coordinates in display points within sane bounds.
func clampCoord(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 20000 {
		return 20000
	}
	return v
}

type mouseRequest struct {
	Action  string  `json:"action"`
	DX      float64 `json:"dx"`
	DY      float64 `json:"dy"`
	X       float64 `json:"x"`
	Y       float64 `json:"y"`
	ScrollY float64 `json:"scrollY"`
}

var mouseActions = map[string]bool{
	"move": true, "moveto": true, "click": true, "rightclick": true,
	"doubleclick": true, "scroll": true,
	"dragstart": true, "dragmove": true, "dragend": true,
}

func validateMouse(req *mouseRequest) error {
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if !mouseActions[req.Action] {
		return fmt.Errorf("unknown mouse action: %q", req.Action)
	}
	// Numbers come from JSON (never raw strings), but range-check anyway
	// before they are formatted into a script.
	for name, v := range map[string]float64{"dx": req.DX, "dy": req.DY, "x": req.X, "y": req.Y} {
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > 20000 {
			return fmt.Errorf("%s out of range", name)
		}
	}
	if math.IsNaN(req.ScrollY) || math.IsInf(req.ScrollY, 0) || math.Abs(req.ScrollY) > 1000 {
		return fmt.Errorf("scrollY out of range")
	}
	return nil
}

// Agent-tracked cursor. Relative moves are applied to this position; discrete
// actions re-read the real cursor through CoreGraphics in the agent process.
var (
	cursorMu    sync.Mutex
	cursorX     = 500.0
	cursorY     = 400.0
	cursorKnown bool
	dragging    bool
)

func handleMouse(w http.ResponseWriter, r *http.Request) {
	var req mouseRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	if err := validateMouse(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	backend := inputBackendFactory()
	if !backend.available() {
		writeInputError(w, "mouse input", errInputBackendUnavailable)
		return
	}
	cursorMu.Lock()
	defer cursorMu.Unlock()

	discrete := map[string]bool{"click": true, "rightclick": true, "doubleclick": true, "scroll": true, "dragstart": true}
	if !cursorKnown || discrete[req.Action] {
		qx, qy, err := backend.cursorPosition()
		if err != nil {
			writeInputError(w, "read cursor position", err)
			return
		}
		cursorX, cursorY, cursorKnown = clampCoord(qx), clampCoord(qy), true
	}
	x, y := cursorX, cursorY
	switch req.Action {
	case "move", "dragmove":
		x, y = x+req.DX, y+req.DY
	case "moveto":
		x, y = req.X, req.Y
	}
	x, y = clampCoord(x), clampCoord(y)
	scrollLines := int(math.Round(req.ScrollY))

	if err := backend.postMouse(req.Action, x, y, scrollLines, dragging); err != nil {
		writeInputError(w, "mouse input", err)
		return
	}
	cursorX, cursorY, cursorKnown = x, y, true
	switch req.Action {
	case "dragstart":
		dragging = true
	case "dragend":
		dragging = false
	}
	writeJSON(w, 200, map[string]any{"ok": true, "x": x, "y": y})
}

// --- keyboard ---

// macOS virtual key codes for named keys (US layout).
var keyCodes = map[string]int{
	"return": 36, "enter": 36, "escape": 53, "esc": 53, "tab": 48,
	"space": 49, "delete": 51, "backspace": 51, "forwarddelete": 117,
	"up": 126, "down": 125, "left": 123, "right": 124,
	"home": 115, "end": 119, "pageup": 116, "pagedown": 121,
	"f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97,
	"f7": 98, "f8": 100, "f9": 101, "f10": 109, "f11": 103, "f12": 111,
}

// Volume keys are applied through macOS volume settings. Brightness keys use
// CoreGraphics keyboard events in the agent process.
var specialKeys = map[string]bool{
	"volumeup": true, "volumedown": true, "mute": true,
	"brightnessup": true, "brightnessdown": true,
}

var modifierAliases = map[string]string{
	"cmd": "cmd", "command": "cmd", "meta": "cmd",
	"ctrl": "ctrl", "control": "ctrl",
	"option": "option", "opt": "option", "alt": "option",
	"shift": "shift",
}

// canonicalModifiers validates modifier names and returns canonical,
// de-duplicated names (cmd/ctrl/option/shift) in input order.
func canonicalModifiers(mods []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, m := range mods {
		canon, ok := modifierAliases[strings.ToLower(strings.TrimSpace(m))]
		if !ok {
			return nil, fmt.Errorf("unknown modifier: %q (use cmd, ctrl, option, shift)", m)
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, nil
}

func isValidKey(key string) bool {
	if _, ok := keyCodes[key]; ok {
		return true
	}
	if specialKeys[key] {
		return true
	}
	r := []rune(key)
	return len(r) == 1 && r[0] > ' ' && r[0] < 0x7f && r[0] != '+'
}

// parseShortcut parses "cmd+shift+c" into key + canonical modifiers. The
// last token is the key (single character or named key); every earlier
// token must be a modifier. A lone key ("return", "c") is allowed.
func parseShortcut(s string) (key string, mods []string, err error) {
	parts := strings.Split(s, "+")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		if parts[i] == "" {
			return "", nil, fmt.Errorf("bad shortcut %q: empty part", s)
		}
	}
	rawKey := parts[len(parts)-1]
	mods, err = canonicalModifiers(parts[:len(parts)-1])
	if err != nil {
		return "", nil, err
	}
	key = strings.ToLower(rawKey)
	if _, named := keyCodes[key]; named || specialKeys[key] {
		return key, mods, nil
	}
	// Single character: keep case when shift is not held (so "A" types a
	// capital), lowercase when shift is explicit (cmd+shift+C == cmd+shift+c).
	if len([]rune(rawKey)) == 1 {
		for _, m := range mods {
			if m == "shift" {
				rawKey = strings.ToLower(rawKey)
			}
		}
		if isValidKey(rawKey) {
			return rawKey, mods, nil
		}
	}
	return "", nil, fmt.Errorf("unknown key in shortcut %q: %q", s, rawKey)
}

// buildSpecialKeyScript keeps the existing volume and mute controls, which use
// macOS volume settings and do not synthesize keyboard or mouse events.
func buildSpecialKeyScript(key string) (string, bool) {
	switch key {
	case "volumeup":
		return "set v to (output volume of (get volume settings)) + 10\nif v > 100 then set v to 100\nset volume output volume v", true
	case "volumedown":
		return "set v to (output volume of (get volume settings)) - 10\nif v < 0 then set v to 0\nset volume output volume v", true
	case "mute":
		return "set volume output muted not (output muted of (get volume settings))", true
	}
	return "", false
}

func executeKey(key string, mods []string) error {
	if script, special := buildSpecialKeyScript(key); special {
		out, err := osa(script)
		if err != nil {
			return fmt.Errorf("special key action failed: %s", strings.TrimSpace(out+" "+err.Error()))
		}
		return nil
	}
	return inputBackendFactory().postKey(key, mods)
}

func handleKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type      string   `json:"type"`
		Text      string   `json:"text"`
		Key       string   `json:"key"`
		Modifiers []string `json:"modifiers"`
		Keys      string   `json:"keys"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	// Validate fully before the macOS check (400 beats 501).
	var key string
	var mods []string
	var err error
	switch strings.ToLower(strings.TrimSpace(req.Type)) {
	case "text":
		if req.Text == "" {
			writeErr(w, 400, "provide text")
			return
		}
		if len([]rune(req.Text)) > 10000 {
			writeErr(w, 400, "text too long (max 10000 characters)")
			return
		}
		if !hasTypeableText(req.Text) {
			writeErr(w, 400, "text contains nothing typeable")
			return
		}
	case "key":
		key = strings.ToLower(strings.TrimSpace(req.Key))
		if len([]rune(req.Key)) == 1 {
			key = req.Key // preserve case for a single character
		}
		if !isValidKey(key) && !isValidKey(strings.ToLower(key)) {
			writeErr(w, 400, "unknown key: "+req.Key)
			return
		}
		if _, named := keyCodes[strings.ToLower(key)]; named || specialKeys[strings.ToLower(key)] {
			key = strings.ToLower(key)
		}
		if mods, err = canonicalModifiers(req.Modifiers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	case "shortcut":
		if key, mods, err = parseShortcut(req.Keys); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	default:
		writeErr(w, 400, `unknown type: `+req.Type+` (use "text", "key", or "shortcut")`)
		return
	}
	backend := inputBackendFactory()
	if !backend.available() {
		writeInputError(w, "keyboard input", errInputBackendUnavailable)
		return
	}
	if strings.EqualFold(req.Type, "text") {
		if err := backend.postText(req.Text); err != nil {
			writeInputError(w, "typing", err)
			return
		}
	} else if err := executeKey(key, mods); err != nil {
		writeInputError(w, "keyboard input", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "type": strings.ToLower(req.Type)})
}

// --- screen info ---

const screenInfoScript = `ObjC.import('AppKit');
var s = $.NSScreen.mainScreen;
var f = s.frame;
JSON.stringify({width: f.size.width, height: f.size.height, scale: s.backingScaleFactor});`

func parseScreenJSON(out string) (width, height, scale float64, ok bool) {
	var v struct {
		Width  float64 `json:"width"`
		Height float64 `json:"height"`
		Scale  float64 `json:"scale"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &v); err != nil || v.Width <= 0 || v.Height <= 0 {
		return 0, 0, 0, false
	}
	if v.Scale <= 0 {
		v.Scale = 1
	}
	return v.Width, v.Height, v.Scale, true
}

// GET /api/screen/info — main display size in points (the coordinate space
// /api/input/mouse moveto uses) plus the Retina backing scale factor.
func handleScreenInfo(w http.ResponseWriter, r *http.Request) {
	if !isMac() {
		writeErr(w, 501, "macOS only: screen info needs a Mac (agent is running on "+runtime.GOOS+")")
		return
	}
	out, err := runJXA(screenInfoScript)
	if err != nil {
		writeErr(w, 500, "screen info failed: "+strings.TrimSpace(out+" "+err.Error()))
		return
	}
	width, height, scale, ok := parseScreenJSON(out)
	if !ok {
		writeErr(w, 500, "could not parse screen info: "+out)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "displayWidth": width, "displayHeight": height, "scale": scale,
	})
}

// ============================ 2.0: file manager ============================
//
// /api/fs/* is confined to fileRoot() (default $HOME, --root /
// CYBERMANMAC_ROOT / config fileRoot). Every path goes through confinePath,
// which resolves symlinks and rejects anything landing outside the root —
// including a symlink inside the root that points out, and a not-yet-created
// file under such a symlink.
//
// Delete never unlinks: files go to the Trash. Deleting anything outside
// the 1.0 drop folder additionally requires the command password, so a
// stolen pairing token alone can't trash arbitrary files in $HOME.

const maxDownload = 200 << 20 // 200 MB

// resolvePath makes p absolute and resolves symlinks in the longest
// existing prefix (the tail may not exist yet, e.g. an upload target).
// Dangling symlinks are followed manually one level at a time so a link
// pointing outside the root is still caught.
func resolvePath(p string) string { return resolvePathDepth(p, 0) }

func resolvePathDepth(p string, depth int) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if depth > 10 {
		return abs
	}
	// Walk up to the longest existing ancestor, remembering the tail.
	cur := abs
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	resolved, err := filepath.EvalSymlinks(cur)
	if err != nil {
		// Dangling symlink or loop: follow the link target manually.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if target, rerr := os.Readlink(cur); rerr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				return resolvePathDepth(filepath.Join(append([]string{target}, tail...)...), depth+1)
			}
		}
		resolved = cur
	}
	if len(tail) > 0 {
		resolved = filepath.Join(append([]string{resolved}, tail...)...)
	}
	return filepath.Clean(resolved)
}

func resolvedRoot() string { return resolvePath(fileRoot()) }

// isWithin reports whether path is dir itself or underneath it. Both must
// already be absolute and symlink-resolved.
func isWithin(path, dir string) bool {
	if path == dir {
		return true
	}
	if dir == string(os.PathSeparator) {
		return strings.HasPrefix(path, dir)
	}
	return strings.HasPrefix(path, dir+string(os.PathSeparator))
}

// confinePath resolves p (absolute, or relative to the root; empty = root)
// and rejects anything outside the file root.
func confinePath(p string) (string, error) {
	root := resolvedRoot()
	if strings.TrimSpace(p) == "" {
		return root, nil
	}
	cand := p
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(root, cand)
	}
	resolved := resolvePath(cand)
	if !isWithin(resolved, root) {
		return "", fmt.Errorf("path is outside the file root (%s)", root)
	}
	return resolved, nil
}

// validateEntryName checks a single file/folder name for rename/mkdir:
// no separators or traversal, so the result always stays in its folder.
// (Unlike sanitizeFilename it preserves Unicode and punctuation.)
func validateEntryName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid name: %q", name)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return "", fmt.Errorf("name must not contain path separators: %q", name)
	}
	if len(name) > 255 {
		return "", fmt.Errorf("name too long (max 255 bytes)")
	}
	return name, nil
}

func handleFSList(w http.ResponseWriter, r *http.Request) {
	path, err := confinePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		writeErr(w, 404, "not found: "+path)
		return
	}
	if !info.IsDir() {
		writeErr(w, 400, "not a folder: "+path)
		return
	}
	dirEntries, err := os.ReadDir(path)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type entry struct {
		Name     string `json:"name"`
		Path     string `json:"path"`
		IsDir    bool   `json:"isDir"`
		Bytes    int64  `json:"bytes"`
		Modified string `json:"modified"`
	}
	entries := []entry{}
	for _, e := range dirEntries {
		full := filepath.Join(path, e.Name())
		en := entry{Name: e.Name(), Path: full}
		// Stat follows symlinks so a link to a folder lists as a folder
		// (opening it is still confinement-checked). Fall back to the
		// link itself for dangling links.
		if fi, err := os.Stat(full); err == nil {
			en.IsDir = fi.IsDir()
			if !fi.IsDir() {
				en.Bytes = fi.Size()
			}
			en.Modified = fi.ModTime().Format(time.RFC3339)
		} else if fi, err := e.Info(); err == nil {
			en.Modified = fi.ModTime().Format(time.RFC3339)
		}
		entries = append(entries, en)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir // folders first
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	root := resolvedRoot()
	parent := ""
	if path != root {
		parent = filepath.Dir(path)
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "root": root, "path": path, "parent": parent, "entries": entries,
	})
}

func handleFSDownload(w http.ResponseWriter, r *http.Request) {
	path, err := confinePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		writeErr(w, 404, "not found: "+path)
		return
	}
	if info.IsDir() {
		writeErr(w, 400, "cannot download a folder")
		return
	}
	if info.Size() > maxDownload {
		writeErr(w, 413, fmt.Sprintf("file too large to download (%d bytes, max %d)", info.Size(), int64(maxDownload)))
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer f.Close()
	name := strings.ReplaceAll(filepath.Base(path), `"`, "_")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func handleFSUpload(w http.ResponseWriter, r *http.Request) {
	dir, err := confinePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		writeErr(w, 400, "upload target is not an existing folder: "+dir)
		return
	}
	// 100 MB file cap, plus slack for multipart framing.
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+(1<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "upload too large (max 100 MB)")
			return
		}
		writeErr(w, 400, "bad upload form: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing file field")
		return
	}
	defer file.Close()
	name := sanitizeFilename(header.Filename)
	var dest string
	var out *os.File
	for attempt := 0; attempt < 100; attempt++ {
		dest = uniquePath(dir, name)
		// O_EXCL so a race (or a planted symlink) can't redirect the write.
		out, err = os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if out == nil {
		writeErr(w, 500, "could not create a unique file name")
		return
	}
	n, err := io.Copy(out, io.LimitReader(file, maxUpload+1))
	out.Close()
	if err != nil {
		os.Remove(dest)
		writeErr(w, 500, err.Error())
		return
	}
	if n > maxUpload {
		os.Remove(dest)
		writeErr(w, 413, "upload too large (max 100 MB)")
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "name": filepath.Base(dest), "bytes": n,
		"path": dest, "savedTo": dest,
	})
}

func handleFSRename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		NewName string `json:"newName"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	path, err := confinePath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if path == resolvedRoot() {
		writeErr(w, 400, "cannot rename the file root itself")
		return
	}
	name, err := validateEntryName(req.NewName)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, err := os.Lstat(path); err != nil {
		writeErr(w, 404, "not found: "+path)
		return
	}
	dest := filepath.Join(filepath.Dir(path), name)
	if dest == path {
		writeJSON(w, 200, map[string]any{"ok": true, "path": path, "name": name})
		return
	}
	if _, err := os.Lstat(dest); err == nil {
		writeErr(w, 409, "already exists: "+name)
		return
	}
	if _, err := confinePath(dest); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := os.Rename(path, dest); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": dest, "name": name})
}

// movePath renames src to dest, falling back to copy+remove for a regular
// file across filesystems. Directories only move via rename.
func movePath(src, dest string) error {
	if err := os.Rename(src, dest); err == nil {
		return nil
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("could not move folder across filesystems")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dest)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dest)
		return err
	}
	return os.Remove(src)
}

func handleFSDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	path, err := confinePath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	root := resolvedRoot()
	if path == root {
		writeErr(w, 400, "cannot delete the file root itself")
		return
	}
	if _, err := os.Lstat(path); err != nil {
		writeErr(w, 404, "not found: "+path)
		return
	}
	// Password rule: inside the drop folder the pairing token is enough
	// (that's the phone's own sandbox). Anywhere else in the root, the
	// command password is required. The error wording contains
	// "command password" so the app knows to prompt for it.
	drop := resolvePath(dropDir())
	insideDrop := path != drop && isWithin(path, drop)
	if !insideDrop && !cfg.checkCmdPassword(req.Password) {
		if cfg.CmdHash == "" {
			writeErr(w, 403, "command password not set on Mac agent — deleting outside the drop folder requires a command password (run: cybermanmac-agent --set-password)")
		} else {
			writeErr(w, 403, "command password required to delete files outside the drop folder")
		}
		return
	}

	trashedTo := ""
	if isMac() {
		// Finder delete = real Trash, with Put Back support.
		script := fmt.Sprintf(`tell application "Finder" to delete POSIX file %s`, osaQuote(path))
		if _, err := osa(script); err != nil {
			// Fallback: move into ~/.Trash ourselves.
			trashDir := filepath.Join(mustHome(), ".Trash")
			if err := os.MkdirAll(trashDir, 0700); err != nil {
				writeErr(w, 500, "trash failed: "+err.Error())
				return
			}
			trashedTo = uniquePath(trashDir, filepath.Base(path))
			if err := movePath(path, trashedTo); err != nil {
				writeErr(w, 500, "trash failed: "+err.Error())
				return
			}
		}
	} else {
		// Linux (dev/testing): trash folder inside the root. Never rm.
		trashDir := filepath.Join(root, ".Trash-cybermanmac")
		if path == trashDir {
			writeErr(w, 400, "cannot delete the trash folder itself")
			return
		}
		if err := os.MkdirAll(trashDir, 0700); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		trashedTo = uniquePath(trashDir, filepath.Base(path))
		if err := movePath(path, trashedTo); err != nil {
			writeErr(w, 500, "trash failed: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": path, "trashedTo": trashedTo})
}

func handleFSMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	dir, err := confinePath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name, err := validateEntryName(req.Name)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		writeErr(w, 400, "parent is not an existing folder: "+dir)
		return
	}
	dest := filepath.Join(dir, name)
	if _, err := os.Lstat(dest); err == nil {
		writeErr(w, 409, "already exists: "+name)
		return
	}
	if _, err := confinePath(dest); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := os.Mkdir(dest, 0755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": dest, "name": name})
}

func handleFSOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	path, err := confinePath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, err := os.Stat(path); err != nil {
		writeErr(w, 404, "not found: "+path)
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only: opening files needs a Mac (agent is running on "+runtime.GOOS+")")
		return
	}
	if out, err := runCmd(10*time.Second, "open", path); err != nil {
		writeErr(w, 500, strings.TrimSpace(out+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": path})
}

// ============================ 2.0: automation ============================
//
// POST /api/automation/run {type, value, password} — one entry point for
// app-defined buttons/shortcuts. shell keeps the exact /api/shell gating
// (command password); the rest are macOS-only (501 on Linux).

func validateAutomation(typ, value string) error {
	typ = strings.ToLower(strings.TrimSpace(typ))
	value = strings.TrimSpace(value)
	switch typ {
	case "shell":
		if value == "" {
			return fmt.Errorf("empty shell command")
		}
		if len(value) > 10000 {
			return fmt.Errorf("shell command too long")
		}
	case "app":
		if value == "" {
			return fmt.Errorf("provide an app name")
		}
		if len(value) > 255 || strings.Contains(value, "/") || strings.HasPrefix(value, "-") {
			return fmt.Errorf("invalid app name: %q", value)
		}
	case "url":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("url must be http(s) with a host: %q", value)
		}
	case "shortcut":
		if _, _, err := parseShortcut(value); err != nil {
			return err
		}
	case "say", "notify":
		if value == "" {
			return fmt.Errorf("provide text for %s", typ)
		}
		if len(value) > 2000 {
			return fmt.Errorf("text too long (max 2000 characters)")
		}
	default:
		return fmt.Errorf("unknown automation type: %q (use shell, app, url, shortcut, say, notify)", typ)
	}
	return nil
}

func handleAutomation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type     string `json:"type"`
		Value    string `json:"value"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, "bad JSON")
		return
	}
	typ := strings.ToLower(strings.TrimSpace(req.Type))
	value := strings.TrimSpace(req.Value)
	if err := validateAutomation(typ, value); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if typ == "shell" {
		code, resp := runShellCommand(value, req.Password)
		resp["type"] = typ
		writeJSON(w, code, resp)
		return
	}
	if !isMac() {
		writeErr(w, 501, "macOS only: automation type "+typ+" needs a Mac (agent is running on "+runtime.GOOS+")")
		return
	}
	var out string
	var err error
	switch typ {
	case "app":
		out, err = runCmd(10*time.Second, "open", "-a", value)
	case "url":
		out, err = runCmd(10*time.Second, "open", value)
	case "shortcut":
		var key string
		var mods []string
		key, mods, err = parseShortcut(value)
		if err == nil {
			err = executeKey(key, mods)
		}
	case "say":
		go exec.Command("say", value).Run()
	case "notify":
		out, err = osa(fmt.Sprintf("display notification %s with title %s", osaQuote(value), osaQuote("CybermanMac")))
	}
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out+" "+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "type": typ})
}
