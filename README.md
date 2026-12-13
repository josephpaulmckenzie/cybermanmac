# CybermanMac 2.3 🤖

Remote-control your Mac from Android with a live dashboard, trackpad and keyboard, file manager, remote screen, terminal, clipboard, media and power controls, and custom automations.

The Android app and Mac agent keep the existing manual APK build and HTTP API. Preferred connectivity is through Tailscale; local Wi-Fi remains available as an explicitly acknowledged legacy mode.

## Security and connection modes

### Tailscale — preferred

Tailscale encrypts traffic between tailnet devices. Install and sign in to Tailscale on the Mac and Android phone, and keep its VPN connected on Android. In CybermanMac Settings, enter the Mac's Tailscale IP and port 8765, then choose **Use & test Tailscale**.

The app requires a Tailscale-range IP and an active Android VPN route, then binds each HTTP connection to that specific network. If the VPN disconnects, requests fail; CybermanMac does not retry over Wi-Fi. The status identifies the selected Tailscale route and agent reachability.

### Local Wi-Fi — unencrypted legacy mode

Local Wi-Fi uses plain HTTP. The app displays a warning and requires explicit acknowledgement before it sends the pairing token or command password. Use it only on a trusted Wi-Fi network. The agent accepts only private LAN and Tailscale source addresses.

The app never switches between modes automatically. Selecting one mode tests and uses only that mode. Local HTTP requires acknowledgement for the selected IP/port and each active trusted Wi-Fi network. A network change or app restart requires acknowledgement again before requests resume. Android also checks that the selected Wi-Fi network is trusted by the system.

### Credentials

Every API endpoint requires the pairing token. The token is encrypted in Android Keystore on the phone. The Mac agent stores a SHA-256 hash of the token in its mode-0600 config file. Existing 2.2 configs are migrated on first launch without changing the token or requiring the Android app to re-pair.

Terminal commands, shell automations, and deletes outside the drop folder also require the command password. Treat it and the pairing token as credentials. Never port-forward port 8765 or share either credential in screenshots or logs.

## Mac setup

1. Run the Mac agent from Terminal. On first start, set a command password if prompted. The initial pairing token is shown once only when started interactively; routine startup diagnostics never show it. If first started by LaunchAgent, stop it and run --reset-token from Terminal to provision a token.
2. The agent prints private LAN and Tailscale addresses it is listening on, plus port 8765. It tracks interface changes while running.
3. If macOS Firewall asks whether to allow incoming connections, allow the agent on private networks.

macOS permissions:

- **Accessibility** is required for remote keyboard and mouse input, screen taps, and true lock. Add the exact LaunchAgent executable (the path in ProgramArguments), not Terminal or osascript. Input events are posted directly by the agent process. After granting permission, restart the LaunchAgent.
- **Screen Recording** is required for screenshots and remote screen. Grant the agent permission if screenshots fail, then restart it.
- **Automation / Finder** may prompt on the first delete; Finder is used to move items to Trash.
- Media transport controls require an active media player. The input diagnostics report Accessibility API trust separately from CoreGraphics event-post authorization.

For stable macOS TCC identity across future rebuilds, sign each replacement with the same local code-signing identity. This Mac currently has no valid code-signing identity, so its existing agent is unsigned. In Keychain Access, create a self-signed certificate named **CybermanMac Agent Local Signing** with certificate type **Code Signing**, stored in the login keychain. Confirm it appears in:

    security find-identity -p codesigning -v

After building, sign the executable before installing it:

    codesign --force --identifier com.joseph.cybermanmac.agent --sign "CybermanMac Agent Local Signing" "$HOME/Downloads/cybermanmac-agent-mac-intel.new"
    codesign -dv --verbose=2 "$HOME/Downloads/cybermanmac-agent-mac-intel.new" 2>&1

### Token rotation

Stop the running agent first. Then run:

    ./cybermanmac-agent-mac-intel --reset-token

This replaces the server token hash, displays the new token once, and exits without starting a second agent. Start the agent normally and update the token in Android Settings. Requests authenticated with the old token are rejected by the new process.

Other agent options:

    ./cybermanmac-agent-mac-intel --set-password
    ./cybermanmac-agent-mac-intel --port 9000
    ./cybermanmac-agent-mac-intel --root ~/Documents

Configuration is stored in ~/.cybermanmac/config.json with private file permissions. The agent binds only eligible private LAN and Tailscale interface addresses and rejects requests from public source addresses. LaunchAgent logs never contain pairing tokens; token provisioning must be run from an interactive Terminal.

## Android setup

Install the 2.3 APK over the existing 2.2 installation; it keeps the same package, signing key, and encrypted pairing token.

1. Open **Settings**.
2. For preferred connectivity, enter the Mac's Tailscale IP, port, and pairing token. Connect Tailscale on Android, then tap **Use & test Tailscale**.
3. To use local Wi-Fi, enter the Mac's private LAN IP and port and tap **Use & test local Wi-Fi**. Read and acknowledge the unencrypted HTTP warning.
4. The Home dashboard identifies the selected mode and reports route or agent availability.

Existing 2.2 host, port, and token values are preserved and migrated as a local Wi-Fi profile. The app requires the local-network warning to be acknowledged before sending requests. This avoids silently resuming unencrypted requests.

## Features

### Dashboard
Connection mode and status, live CPU, memory, disk, battery, Wi-Fi, IP, uptime, throughput and volume; quick lock, sleep, wake, media, screenshot and clipboard actions; automation buttons.

### Trackpad and keyboard
One-finger move, tap/click, double-tap, two-finger right-click and scrolling, double-tap drag, sensitivity controls, text entry, special keys, modifier toggles and common shortcuts.

### Files
Browse the Mac file root, upload files up to 100 MiB, download files up to 200 MiB, open and rename files, create folders, and move deletions to Trash. Deletes outside ~/Downloads/CybermanMac require the command password. Symlink escapes are blocked.

### Remote screen
View screenshots with 1s, 2s, or 5s refresh, pinch zoom and pan, or enable screen-control mode to click, right-click, drag and scroll.

### Terminal and automations
Run shell commands with the command password; view output and reuse recent commands. Create, edit, reorder, or delete automations for shell, app, URL, keyboard shortcut, speech, or notifications. Shell automations also require the command password.

### Clipboard, media and Mac actions
Send and receive clipboard text, control playback and volume, lock/sleep/wake the Mac, launch apps or URLs, send notifications, and use Mac text-to-speech.

## Troubleshooting

- **Tailscale route unavailable:** connect the Tailscale app on Android and confirm the Mac and phone are signed in to the same tailnet. CybermanMac will not use Wi-Fi as a fallback.
- **Agent unreachable:** confirm it is running, check the selected profile's IP and port, and allow incoming connections in macOS Firewall.
- **401 / bad token:** enter the current token. After --reset-token, the old token is invalid.
- **Local mode unavailable:** connect to a system-trusted Wi-Fi network. Local mode requires a private LAN IP and explicit warning acknowledgement.
- **Keyboard or mouse input fails:** call GET /api/input/diagnostics with the pairing token. It reports the agent executable, PID, launchd context, Accessibility trust, and CoreGraphics event-post authorization. If denied, add the exact reported executable in System Settings > Privacy & Security > Accessibility and restart the LaunchAgent. To explicitly test event posting without clicking or typing, call POST /api/input/diagnostics/test; it submits a mouse-moved event at the current pointer location.
- **Screenshots fail:** grant Screen Recording and restart the agent.
- **Terminal or protected delete asks for a password:** set it with --set-password.
- **Media does nothing:** start playback on the Mac. The agent can report that a media key was sent even when no player responds.
- **Brightness keys do nothing:** macOS keyboard codes vary; volume keys are more reliable.

## Build

The APK remains a manually built, debug-signed sideload. Build with ./build-apk.sh; it expects JDK, Android SDK build-tools 34.0.0, and Kotlin under ~/workspace/.tools. It produces build/manual/cybermanmac.apk and copies it to ~/Desktop/cybermanmac-2.3.apk. The version code is 5 so it upgrades the existing version 2.2 app.

Run Mac-agent tests with `cd mac-agent && go test ./...`. On the Intel Mac, build the corrected LaunchAgent executable with:

    cd mac-agent
    CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -o "$HOME/Downloads/cybermanmac-agent-mac-intel.new" .

To install while preserving the old executable, back it up and restart launchd:

    AGENT="$HOME/cybermanmac-agent-mac-intel"
    NEW="$HOME/Downloads/cybermanmac-agent-mac-intel.new"
    PLIST="$HOME/Library/LaunchAgents/com.joseph.cybermanmac.plist"
    launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
    cp -p "$AGENT" "$AGENT.backup.$(date +%Y%m%d-%H%M%S)"
    install -m 755 "$NEW" "$AGENT"
    launchctl bootstrap "gui/$(id -u)" "$PLIST"
    launchctl kickstart -k "gui/$(id -u)/com.joseph.cybermanmac"

Then add that exact AGENT executable under System Settings > Privacy & Security > Accessibility if diagnostics reports event posting unauthorized. Do not grant permission to Terminal or osascript for keyboard/mouse input.
