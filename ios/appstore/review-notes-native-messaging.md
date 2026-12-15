# App Review note: browser extension native-messaging paths (Mac)

LocalGateKeys for Mac has a browser extension for Chrome, Edge, Firefox, Brave, Vivaldi and Opera. Those browsers talk to a local app only through
"native messaging": the browser starts a helper program (`lgk-native-host`, embedded in the app, sandboxed with the
app group) after finding a small JSON manifest in a fixed per-browser folder in the user's Library:

- `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`
- `~/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/`
- `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/`
- `~/Library/Application Support/Mozilla/NativeMessagingHosts/`
- `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/`
- `~/Library/Application Support/Vivaldi/NativeMessagingHosts/`
- `~/Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts/`

The browsers do not read the manifest from anywhere else, and a sandboxed app cannot write there without an
exception, so the app declares `com.apple.security.temporary-exception.files.home-relative-path.read-write` for exactly
those seven folders. Other Mac password managers that ship browser extensions (Bitwarden and 1Password) rely on the same
mechanism.

What the app writes there: only the manifest JSON file (host name, path to `lgk-native-host` inside the app bundle,
allowed extension ids), and only after the user turns on the browser connection in Settings. It reads nothing from
those folders except to remove its own manifest. The helper reads no vault file, never logs request bodies and opens no
network port; it forwards each request to the running app, which asks the user before anything is shared.
