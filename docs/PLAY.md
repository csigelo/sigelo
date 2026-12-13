# Google Play readiness

Paths below are relative to `apps/android/app/` unless they start with `apps/` or `relay/`. Line numbers are as of this commit.

## What is fine as it is

- **The page is bundled.** The WebView loads `index.html` from the APK's assets (`src/main/java/io/sigelo/app/MainActivity.java:193`). Any request outside them is refused (`MainActivity.java:427`). A link elsewhere opens in the browser (`MainActivity.java:471`). File access is off (`MainActivity.java:183`). The app downloads no code, which is what the Device and Network Abuse policy forbids: https://support.google.com/googleplay/android-developer/answer/9888379
- **No Google push.** Built in push is our own stream (`PushClient.java`, `Ntfy.java:23`); Push app goes through UnifiedPush (`UnifiedPush.java`). Play does not require FCM. Its only effect is on the battery exemption (item 4).
- **No exact alarms.** `StayConnected.java:302` uses `setAndAllowWhileIdle` and `PushClient.java:179` uses `set`, both inexact. `apps/android/check.mjs` fails a build that adds one, so no `SCHEDULE_EXACT_ALARM` declaration is needed.
- **No overlay, no full-screen intent today.** The manifest has no `SYSTEM_ALERT_WINDOW` and no `USE_FULL_SCREEN_INTENT` (`src/main/AndroidManifest.xml:13-37`).
- **Package visibility.** `<queries>` names three intents and the OEM settings packages (`AndroidManifest.xml:44-65`). There is no `QUERY_ALL_PACKAGES`, and `check.mjs` refuses one.
- **Notification channels:** `messages_high` at high importance (`SigeloBridge.java:965`), `calls` high (`CallService.java:197`), `call` low (`CallService.java:560`), `connection` low (`StayConnected.java:334`, `PushClient.java:328`).
- **No native code.** Java and the page only, so Play's 16 KB page-size rule has nothing to align. `apps/android/check.mjs` fails a build that adds a `.so`, `jniLibs` or an NDK build.

## Android 16 (target API 36)

The app targets API 36 (`build.gradle:22`), built with AGP 8.9.3 on Gradle 8.11.1 (8.9.1 is the first AGP for API 36). Checked against https://developer.android.com/about/versions/16/behavior-changes-16 and https://developer.android.com/about/versions/16/behavior-changes-all.

Changes that applied:

- **Edge to edge, no opt-out.** "your app can't opt-out of going edge-to-edge". The `values-v35` opt-out is gone. From Android 15 the WebView sits in a frame padded by the system bars, the cutout and the keyboard (`MainActivity.java:336`). The page's colour shows behind the bars.
- **Predictive back.** "`onBackPressed` is not called and `KeyEvent.KEYCODE_BACK` is not dispatched anymore". The app opts in (`AndroidManifest.xml:74`) and registers its own callback (`MainActivity.java:290`). See below.

Checked and not applicable, each guarded by `check.mjs`:

- Orientation and resizability ignored on large screens: the app sets no orientation, aspect-ratio or resizability limit. The page reflows, and `configChanges` keeps it across a rotation.
- JobScheduler quotas, abandoned jobs, `scheduleAtFixedRate`: no jobs, no fixed-rate schedule. The alarms are inexact (above).
- Foreground services: Android 16 adds no rule. The types and their permissions are unchanged (item 3 below).
- 16 KB page-size compatibility mode: no native library.
- Elegant text height, `MediaStore#getVersion`, health permissions, Bluetooth bond loss, broadcast priority: not used.

Not guarded by `check.mjs`:

- Safer Intents (`intentMatchingFlags`) is opt-in. Not adopted: the UnifiedPush receivers take other apps' broadcasts.
- Intent redirection hardening: the app starts no intent taken from another intent's extras.
- Local network permission: opt-in on Android 16, not enforced for API 36. See item 8 below.

## Predictive back

The page decides every Back, as before (`ui.js` `sigeloBack`). Before Android 13 Back arrives through `onBackPressed`. From 13 the app's callback is registered while the page has somewhere to go back to. The page tells the shell at each change of the screen (bridge `back`, `boot.mjs` `watchBack`, `ui.js` `sigeloBackRoot`).

| Where | Back | Animation |
|---|---|---|
| Chats with nothing open, the lock screen, the first run's welcome | the system's: the app goes to the background, as `leave()` did (Android 12+ does not finish a launcher's root activity) | back to home, predictive |
| A sheet, a pending reply, a screen inside the page, a tab other than Chats | the page's: closes it or goes one screen back | none: the WebView gives no preview |
| The call screen, live or ringing | the page's: minimised to the call bar, unchanged | none |
| A new identity's words (the door) | nothing | none |
| The page loading, or not saying | the page's (its answer, else the WebView's history) | none |

## Data safety form

Play's rules: https://support.google.com/googleplay/android-developer/answer/10787469. These are draft answers taken from the code. The operator submits them.

Nothing below is shared with third parties, sold, or used for ads. There is no analytics, ads or crash-reporting SDK. The app has no dependency at all (`app/build.gradle`).

**Not collected:**

- Messages, photos, files, voice messages and calls are end-to-end encrypted. Play puts data "unreadable by you or anyone other than the sender and recipient" out of scope. The relay holds only ciphertext, until it is read (`relay/site/privacy.md`).
- The 25 words, keys, contacts and history stay on the phone. There is no backup (`allowBackup="false"` and the data extraction rules in `AndroidManifest.xml`).
- The sealed copy at the relay is off by default and encrypted under a key from the user's words (`THREAT-MODEL.md` §2.23).
- What the camera and the microphone capture, and files, leave the phone only inside an end-to-end encrypted message or call.

**Collected, for app functionality only, not shared, encrypted in transit:**

- **User IDs:** the identity's public DID and its mailbox topics. The relay needs them to deliver (`THREAT-MODEL.md` §3.10).
- **Device or other IDs:** the push topic and endpoint. They go to the relay and, for Built in push (the default), to push.sigelo.ai (`PushClient.java`, `UnifiedPush.java`). A wake carries no content (`WebPush.java:39`).
- **IP address:** used while connected, logged cut to /24 or /48 for 7 days. Rate limits apply per prefix (`relay/park.mjs:33`). No location is inferred. Answer as the privacy policy does.
- **App activity:** message sizes and timing per session (`THREAT-MODEL.md` §3.10), never the content.

**Security:** encrypted in transit: yes. Deletion on request: yes, by an erasure request signed with the recovery key (`relay/site/privacy.md:30-34`).

**Permissions and why:**

| Permission | Why | Asked |
|---|---|---|
| `CAMERA` | scan a code, take a photo, video in a call (on screen only: no `camera` service type) | at the first scan, photo or Camera in a call |
| `RECORD_AUDIO` | voice messages, calls | at the first voice message or call |
| `POST_NOTIFICATIONS` | a message or a call: the name only, never the text | at need (a first message's card, or the switch), never at a start |
| `FOREGROUND_SERVICE_MICROPHONE` | a call keeps the microphone while the app is in the background | no prompt |
| `FOREGROUND_SERVICE_SPECIAL_USE` | Built in push and Stay connected hold one connection open | no prompt |
| `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` | without it Doze cuts the push connection | once, only after the user taps Allow on the app's own sheet ("Let it run in the background?"); later from Settings only |
| `WRITE_EXTERNAL_STORAGE` (Android 9 only) | a file saved to Downloads at the user's tap | at the first save |
| `INTERNET`, `ACCESS_NETWORK_STATE`, `RECEIVE_BOOT_COMPLETED`, `MODIFY_AUDIO_SETTINGS`, `WAKE_LOCK`, `VIBRATE`, `BLUETOOTH` (up to Android 11) | the network, push after a reboot, a call's audio route and ring | no prompt |

## Signing

New apps must publish an Android App Bundle (https://developer.android.com/guide/app-bundle), and Play signs what it serves. By default Google generates the key (https://support.google.com/googleplay/android-developer/answer/9842756). In that case:

- Play installs and F-Droid/GitHub installs can never update each other.
- `AllowedAPKSigningKeys` (`apps/android/fdroid/io.sigelo.app.yml:44`) would not match Play builds.

The other choice is to upload our existing key with PEPK. Then one certificate serves all three stores, but Google holds a copy of the key. That belongs in `THREAT-MODEL.md`.

Either way, Play's split APKs are not byte-identical to our release APK. The reproducible-build claim (`apps/android/FDROID.md:80`) covers the GitHub/F-Droid APK only.

## To do before a Play submission

1. **Done: target API 36** (above). Since 31 August 2026, new apps and updates must target 36 (https://developer.android.com/google/play/requirements/target-sdk). CI compiles it. Back and edge to edge still need a run on an Android 16 device before a submission.
2. **Required: a release AAB and a signing decision** (above). `build.gradle:5` builds an unsigned APK only. Add `bundleRelease` to the ceremony, and either upload our key with PEPK or document a second certificate.
3. **Required: foreground service declarations in Play Console**, one per type. Each needs a description, the user impact if interrupted, and a video (https://support.google.com/googleplay/android-developer/answer/13392821).
   - `microphone` (CallService, `AndroidManifest.xml:159-163`, `CallService.java:580`). The video shows a call being placed.
   - `specialUse` for StayConnected and PushClient (`AndroidManifest.xml:106-126`). Play allows it only "in limited scenarios" and reviews it. The subtype text at `AndroidManifest.xml:113` and `:125` must match the declaration.
4. **Required: the battery-exemption declaration.** We ask with `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (`AndroidManifest.xml:22`, `StayConnected.java:234`). Google's table (https://developer.android.com/training/monitoring-device-state/doze-standby#exemption-cases) rejects messaging apps that could use FCM. It accepts those that "can't use FCM because of technical dependency on another messaging service". The declaration must state:
   - end-to-end encrypted messaging and calling;
   - no Google Play services by design, with wakes from the app's own push server or the user's UnifiedPush distributor;
   - asked once, only after the user taps Allow on the app's own sheet saying why.
5. **Required: a privacy policy URL** in the listing, plus the Data safety answers above.
6. **Recommended: a Play build without the direct prompt** if review refuses item 4. It would open the battery list (`ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS`), which `StayConnected.java:235` already falls back to.
7. **Recommended: when the push build adds a full-screen ring** (`CallService.java:70`), declare `USE_FULL_SCREEN_INTENT` as a calling app. On Android 14+ Play grants it only to calling and alarm apps (https://support.google.com/googleplay/android-developer/answer/13392821). Check `NotificationManager.canUseFullScreenIntent()` before relying on it.
8. **Recommended: plan for the local network permission.** Android 16 introduces one, and it will gate the plain-HTTP LAN path (`res/xml/network_security_config.xml:8`; behavior-changes-16 above).
9. **WebView metrics: opted out** (`android.webkit.WebView.MetricsOptOut` in the manifest). Without it, the system WebView may report usage to Google when the user allows diagnostics. Done.
