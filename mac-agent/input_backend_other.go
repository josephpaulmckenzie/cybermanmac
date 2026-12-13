//go:build !darwin

package main

type unavailableInputBackend struct{}

func newInputBackend() inputBackend { return unavailableInputBackend{} }

func (unavailableInputBackend) name() string                 { return "unavailable (macOS required)" }
func (unavailableInputBackend) available() bool              { return false }
func (unavailableInputBackend) accessibilityTrusted() bool   { return false }
func (unavailableInputBackend) eventPostingAuthorized() bool { return false }
func (unavailableInputBackend) cursorPosition() (float64, float64, error) {
	return 0, 0, errInputBackendUnavailable
}
func (unavailableInputBackend) postMouse(string, float64, float64, int, bool) error {
	return errInputBackendUnavailable
}
func (unavailableInputBackend) postKey(string, []string) error { return errInputBackendUnavailable }
func (unavailableInputBackend) postText(string) error          { return errInputBackendUnavailable }
func (unavailableInputBackend) postTestEvent() error           { return errInputBackendUnavailable }
