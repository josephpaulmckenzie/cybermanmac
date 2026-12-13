package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	errAccessibilityDenied     = errors.New("Accessibility permission is not granted for event posting")
	errInputBackendUnavailable = errors.New("CoreGraphics input backend is unavailable on this platform")
	errInputEventCreation      = errors.New("CoreGraphics could not create the requested input event")
)

type inputBackend interface {
	name() string
	available() bool
	accessibilityTrusted() bool
	eventPostingAuthorized() bool
	cursorPosition() (float64, float64, error)
	postMouse(action string, x, y float64, scrollLines int, dragging bool) error
	postKey(key string, modifiers []string) error
	postText(text string) error
	postTestEvent() error
}

var inputBackendFactory = newInputBackend

func isLaunchdManaged(parentPID int, serviceName string) bool {
	return parentPID == 1 || strings.TrimSpace(serviceName) != ""
}

func currentExecutablePath() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

func handleInputDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	backend := inputBackendFactory()
	serviceName := os.Getenv("XPC_SERVICE_NAME")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"agent": map[string]any{
			"executable":     currentExecutablePath(),
			"pid":            os.Getpid(),
			"parentPid":      os.Getppid(),
			"launchdManaged": isLaunchdManaged(os.Getppid(), serviceName),
			"launchdService": serviceName,
			"goos":           runtime.GOOS,
		},
		"input": map[string]any{
			"backend":                 backend.name(),
			"available":               backend.available(),
			"accessibilityAuthorized": backend.accessibilityTrusted(),
			"eventPostAuthorized":     backend.eventPostingAuthorized(),
		},
	})
}

// POST this endpoint only when an explicit event-post test is desired. It
// posts a mouse-moved event at the current pointer location (no click or key).
func handleInputDiagnosticsTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "use POST to run the input event test")
		return
	}
	backend := inputBackendFactory()
	if !backend.available() {
		writeInputError(w, "test input event", errInputBackendUnavailable)
		return
	}
	if err := backend.postTestEvent(); err != nil {
		writeInputError(w, "test input event", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"eventPosted": true,
		"event":       "mouseMoved at current pointer position",
		"note":        "CGEventPost is asynchronous; this confirms permission preflight and event submission, not application-level handling.",
	})
}

func writeInputError(w http.ResponseWriter, operation string, err error) {
	switch {
	case errors.Is(err, errAccessibilityDenied):
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"code":  "accessibility_denied",
			"error": accessibilityPermissionMessage(),
		})
	case errors.Is(err, errInputBackendUnavailable):
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"ok":    false,
			"code":  "input_backend_unavailable",
			"error": fmt.Sprintf("%s: %v", operation, err),
		})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"code":  "input_failed",
			"error": fmt.Sprintf("%s failed: %v", operation, err),
		})
	}
}

func accessibilityPermissionMessage() string {
	executable := currentExecutablePath()
	if executable == "" {
		executable = "(could not resolve agent executable path)"
	}
	return fmt.Sprintf(
		"macOS denied CoreGraphics event posting for the CybermanMac agent process (PID %d, executable %s). Add this exact executable in System Settings > Privacy & Security > Accessibility, then restart the LaunchAgent.",
		os.Getpid(),
		executable,
	)
}

func hasTypeableText(text string) bool {
	for _, r := range text {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			return true
		}
	}
	return false
}

// asciiKeyCode maps a printable US-layout ASCII character to its physical
// virtual key code. Uppercase and shifted punctuation set needsShift.
func asciiKeyCode(key string) (keyCode uint16, needsShift bool, ok bool) {
	if len(key) != 1 {
		return 0, false, false
	}
	ch := key[0]
	lower := byte(ch)
	if lower >= 'A' && lower <= 'Z' {
		lower += 'a' - 'A'
		needsShift = true
	}
	codes := map[byte]uint16{
		'a': 0, 's': 1, 'd': 2, 'f': 3, 'h': 4, 'g': 5, 'z': 6, 'x': 7,
		'c': 8, 'v': 9, 'b': 11, 'q': 12, 'w': 13, 'e': 14, 'r': 15,
		'y': 16, 't': 17, '1': 18, '2': 19, '3': 20, '4': 21, '6': 22,
		'5': 23, '=': 24, '9': 25, '7': 26, '-': 27, '8': 28, '0': 29,
		']': 30, 'o': 31, 'u': 32, '[': 33, 'i': 34, 'p': 35, 'l': 37,
		'j': 38, '\'': 39, 'k': 40, ';': 41, '\\': 42, ',': 43, '/': 44,
		'n': 45, 'm': 46, '.': 47, '`': 50,
	}
	if code, exists := codes[lower]; exists {
		if ch != lower && lower < 'a' {
			return 0, false, false
		}
		return code, needsShift, true
	}
	shifted := map[byte]byte{
		'!': '1', '@': '2', '#': '3', '$': '4', '^': '6', '%': '5',
		'&': '7', '*': '8', '(': '9', ')': '0', '_': '-', '+': '=',
		'}': ']', '{': '[', '|': '\\', ':': ';', '"': '\'',
		'<': ',', '>': '.', '?': '/', '~': '`',
	}
	if base, exists := shifted[ch]; exists {
		return codes[base], true, true
	}
	if ch == ' ' {
		return 49, false, true
	}
	return 0, false, false
}
