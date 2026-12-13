//go:build darwin

package main

/*
#cgo LDFLAGS: -framework ApplicationServices -framework CoreGraphics
#include <ApplicationServices/ApplicationServices.h>
#include <CoreGraphics/CoreGraphics.h>
#include <stdint.h>

static int cm_accessibility_trusted(void) {
	return AXIsProcessTrusted() ? 1 : 0;
}

static int cm_event_post_authorized(void) {
	return CGPreflightPostEventAccess() ? 1 : 0;
}

static int cm_cursor_position(double *x, double *y) {
	CGEventRef event = CGEventCreate(NULL);
	if (event == NULL) {
		return 0;
	}
	CGPoint point = CGEventGetLocation(event);
	CFRelease(event);
	*x = point.x;
	*y = point.y;
	return 1;
}

// Return codes: 0=posted, 1=permission denied, 2=event creation failed.
static int cm_post_mouse(int action, double x, double y, int scroll, int dragging) {
	if (!CGPreflightPostEventAccess()) {
		return 1;
	}

	CGPoint point = CGPointMake(x, y);
	CGEventRef events[4] = { NULL, NULL, NULL, NULL };
	size_t count = 0;
	CGEventType type;
	CGMouseButton button = kCGMouseButtonLeft;

	switch (action) {
	case 0: // move
		type = dragging ? kCGEventLeftMouseDragged : kCGEventMouseMoved;
		events[count++] = CGEventCreateMouseEvent(NULL, type, point, button);
		break;
	case 1: // moveto
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, point, button);
		break;
	case 2: // click
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseDown, point, kCGMouseButtonLeft);
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseUp, point, kCGMouseButtonLeft);
		break;
	case 3: // right click
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventRightMouseDown, point, kCGMouseButtonRight);
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventRightMouseUp, point, kCGMouseButtonRight);
		break;
	case 4: // double click
		for (int click = 1; click <= 2; click++) {
			CGEventRef down = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseDown, point, kCGMouseButtonLeft);
			CGEventRef up = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseUp, point, kCGMouseButtonLeft);
			if (down != NULL) CGEventSetIntegerValueField(down, kCGMouseEventClickState, click);
			if (up != NULL) CGEventSetIntegerValueField(up, kCGMouseEventClickState, click);
			events[count++] = down;
			events[count++] = up;
		}
		break;
	case 5: // scroll
		events[count++] = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitLine, 1, scroll);
		if (events[0] != NULL) CGEventSetLocation(events[0], point);
		break;
	case 6: // drag start
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseDown, point, kCGMouseButtonLeft);
		break;
	case 7: // drag move
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseDragged, point, kCGMouseButtonLeft);
		break;
	case 8: // drag end
		events[count++] = CGEventCreateMouseEvent(NULL, kCGEventLeftMouseUp, point, kCGMouseButtonLeft);
		break;
	default:
		return 2;
	}

	for (size_t i = 0; i < count; i++) {
		if (events[i] == NULL) {
			for (size_t j = 0; j < count; j++) {
				if (events[j] != NULL) CFRelease(events[j]);
			}
			return 2;
		}
	}
	for (size_t i = 0; i < count; i++) {
		CGEventPost(kCGHIDEventTap, events[i]);
		CFRelease(events[i]);
	}
	return 0;
}

static int cm_post_key(uint16_t keyCode, uint64_t flags) {
	if (!CGPreflightPostEventAccess()) {
		return 1;
	}
	CGEventRef down = CGEventCreateKeyboardEvent(NULL, keyCode, true);
	CGEventRef up = CGEventCreateKeyboardEvent(NULL, keyCode, false);
	if (down == NULL || up == NULL) {
		if (down != NULL) CFRelease(down);
		if (up != NULL) CFRelease(up);
		return 2;
	}
	CGEventSetFlags(down, (CGEventFlags)flags);
	CGEventSetFlags(up, (CGEventFlags)flags);
	CGEventPost(kCGHIDEventTap, down);
	CGEventPost(kCGHIDEventTap, up);
	CFRelease(down);
	CFRelease(up);
	return 0;
}

static int cm_post_unicode(const uint16_t *units, size_t length) {
	if (!CGPreflightPostEventAccess()) {
		return 1;
	}
	CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0, true);
	CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0, false);
	if (down == NULL || up == NULL) {
		if (down != NULL) CFRelease(down);
		if (up != NULL) CFRelease(up);
		return 2;
	}
	CGEventKeyboardSetUnicodeString(down, length, (const UniChar *)units);
	CGEventKeyboardSetUnicodeString(up, length, (const UniChar *)units);
	CGEventPost(kCGHIDEventTap, down);
	CGEventPost(kCGHIDEventTap, up);
	CFRelease(down);
	CFRelease(up);
	return 0;
}

static int cm_post_test_event(void) {
	if (!CGPreflightPostEventAccess()) {
		return 1;
	}
	CGEventRef current = CGEventCreate(NULL);
	if (current == NULL) {
		return 2;
	}
	CGPoint point = CGEventGetLocation(current);
	CFRelease(current);
	CGEventRef event = CGEventCreateMouseEvent(NULL, kCGEventMouseMoved, point, kCGMouseButtonLeft);
	if (event == NULL) {
		return 2;
	}
	CGEventPost(kCGHIDEventTap, event);
	CFRelease(event);
	return 0;
}
*/
import "C"

import (
	"fmt"
	"strings"
	"unicode/utf16"
	"unsafe"
)

type coreGraphicsBackend struct{}

func newInputBackend() inputBackend { return coreGraphicsBackend{} }

func (coreGraphicsBackend) name() string    { return "CoreGraphics CGEvent (agent process)" }
func (coreGraphicsBackend) available() bool { return true }
func (coreGraphicsBackend) accessibilityTrusted() bool {
	return C.cm_accessibility_trusted() != 0
}
func (coreGraphicsBackend) eventPostingAuthorized() bool {
	return C.cm_event_post_authorized() != 0
}

func (coreGraphicsBackend) cursorPosition() (float64, float64, error) {
	var x, y C.double
	if C.cm_cursor_position(&x, &y) == 0 {
		return 0, 0, errInputEventCreation
	}
	return float64(x), float64(y), nil
}

func (coreGraphicsBackend) postMouse(action string, x, y float64, scrollLines int, dragging bool) error {
	actionCode := map[string]int{
		"move": 0, "moveto": 1, "click": 2, "rightclick": 3,
		"doubleclick": 4, "scroll": 5, "dragstart": 6, "dragmove": 7, "dragend": 8,
	}[action]
	result := C.cm_post_mouse(C.int(actionCode), C.double(x), C.double(y), C.int(scrollLines), cBool(dragging))
	return cInputResult(result)
}

func cBool(value bool) C.int {
	if value {
		return 1
	}
	return 0
}

func cInputResult(result C.int) error {
	switch int(result) {
	case 0:
		return nil
	case 1:
		return errAccessibilityDenied
	default:
		return errInputEventCreation
	}
}

func (coreGraphicsBackend) postKey(key string, modifiers []string) error {
	keyCode, needsShift, ok := asciiKeyCode(key)
	if !ok {
		if code, exists := keyCodes[strings.ToLower(key)]; exists {
			keyCode, ok = uint16(code), true
		} else if key == "brightnessup" {
			keyCode, ok = 144, true
		} else if key == "brightnessdown" {
			keyCode, ok = 145, true
		}
	}
	if !ok {
		return fmt.Errorf("unsupported key %q", key)
	}
	flags := cgModifierFlags(modifiers)
	if needsShift {
		flags |= C.uint64_t(C.kCGEventFlagMaskShift)
	}
	return cInputResult(C.cm_post_key(C.uint16_t(keyCode), flags))
}

func cgModifierFlags(modifiers []string) C.uint64_t {
	var flags C.uint64_t
	for _, modifier := range modifiers {
		switch modifier {
		case "cmd":
			flags |= C.uint64_t(C.kCGEventFlagMaskCommand)
		case "ctrl":
			flags |= C.uint64_t(C.kCGEventFlagMaskControl)
		case "option":
			flags |= C.uint64_t(C.kCGEventFlagMaskAlternate)
		case "shift":
			flags |= C.uint64_t(C.kCGEventFlagMaskShift)
		}
	}
	return flags
}

func (backend coreGraphicsBackend) postText(text string) error {
	runes := []rune(text)
	var chunk []uint16
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		result := C.cm_post_unicode((*C.uint16_t)(unsafe.Pointer(&chunk[0])), C.size_t(len(chunk)))
		chunk = nil
		return cInputResult(result)
	}
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '\r' || r == '\n':
			if r == '\r' && i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			if err := flush(); err != nil {
				return err
			}
			if err := backend.postKey("return", nil); err != nil {
				return err
			}
		case r == '\t':
			if err := flush(); err != nil {
				return err
			}
			if err := backend.postKey("tab", nil); err != nil {
				return err
			}
		case r < 0x20 || r == 0x7f:
			// Match the previous input behavior by dropping other controls.
		default:
			units := utf16.Encode([]rune{r})
			if len(chunk)+len(units) > 20 {
				if err := flush(); err != nil {
					return err
				}
			}
			chunk = append(chunk, units...)
		}
	}
	return flush()
}

func (coreGraphicsBackend) postTestEvent() error {
	return cInputResult(C.cm_post_test_event())
}
