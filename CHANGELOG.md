# Changelog

Short commit hashes cited in this repository refer to the pre-publication development
history, which is not public. This public history starts at the import of 2026-10-01.

Each heading names what it releases: `sigelo library` (npm `sigelo` and the Go module, csigelo/sigelo) or `apps` (csigelo/sigelo-apps), each on its own version; a bare `vX.Y.Z` (up to 0.1.24) released both.

## unreleased
- **Notifications:** a topic set to On notifies while Sigelo is away, also when its contact is on Quiet.
- **Calls:** on a locked phone a call shows Sigelo's call screen over the lock screen; swiping Sigelo away no longer silences a ringing call.
- **Notifications:** a deleted topic's notification goes away; tapping a topic's notification opens that topic, never another.

- **Agent seats:** a forced Take the relay refuses (node_unreached) now leaves no order behind at the seat; giving or taking the seat signs the next list under the list's lock.
- **Agent seats:** a returning seat that cannot read its node's inbox or order box no longer starts as the seat on its old list: it says why (seat_unknown) and tries again.
- **Agent seats:** a seat that finds it was replaced hands over what it took once its watcher has stopped, so messages taken in its last seconds reach the new seat too.
- **Devices:** after a forced take from an older snapshot, `device add` no longer reuses a live node's index (and so its identity); a clash is refused, never dropped from the list.
- **Agent seats:** a node that wakes from sleep starts the failover count again instead of taking the seat at once on what it read before the sleep.
- **Agent seats:** a seat that was cut off checks for a newer seat before anything else when it is back, and the app keeps the newest seat (epoch first), so Take no longer fails with seat_stale for hours.
- **Agent seats:** two nodes taking one seat epoch at once (a failover and a forced Take) now converge: the lower node index stands, the other demotes; with failover on, a forced Take goes to its candidate only.
- **host:** an operator's seat moved to an older app gets plain progress lines again; the step-record flag stayed on from an earlier receipt and the app showed JSON.
- **host:** a turn with one step now ends with "worked: 1 step", not "1 steps".
- **host:** a turn cut short by the usage limit, a lost login or a broken stream now ends its progress row with "no result" instead of leaving it on "worked".
- **Chats:** a progress step that names itself or a non-agent step as its parent is shown and counted at the top; it was counted but never drawn.
- **Chats:** two agent turns back to back no longer fold into one progress row; the second turn's first step was dropped and its marks taken from the first.
- **host:** at the brief level a thought no longer uses one of the 8 progress lines or the 20 s window, so tool steps are no longer cut by thinking.
- **host:** progress lines no longer leak secrets or private text: a command shows its program and one argument, titles and plans lose URL paths and folders, a failure shows a category, not output.
- **host:** a message to a topic waiting for a session (all sessions busy, or the host stopping) is spooled and its id kept, so a restart puts it in again; it was lost.
- **Notifications:** a message that comes while the app has been in the background over a minute shows a notification at once; the WebView had paused the app until it was opened.
- **Notifications:** Settings → Notifications → Check shows why a notification may not come (permission, channel, battery, push service, last push) and tests one from the phone and one via the relay.
- **Notifications:** with the app paused, a push says “New message” for a message, and a second message rings a minute after the first once the phone confirmed it, not 15 minutes later.
- **Notifications:** with Built in push, a second page of the app that Android never pauses takes the connection 20 s after you leave Sigelo, so messages notify with the sender's name.
- **Notifications:** "Show message text in notifications" (Settings → Notifications, off by default): the text instead of "New message"; the lock screen never shows it.
- **Calls:** a call that comes while Sigelo is away rings full screen with the caller's name, or as a banner with Answer and Decline; Answer takes the call in one tap.
- **Notifications:** Check shows the receiver (connected, last handoff, last message it took) and a third test, Test the receiver.
- **relay:** pushes name their kind (message or other) and the phone confirms one it showed (`POST /push/ack`); `{v, test: true}` on `$sigelo/push` sends one test push in 30 s.
- **Progress:** each step in an agent's progress row shows whether it worked or failed and how long it took; the result rides on the next line, so a turn costs at most one message more (older apps keep the plain lines).
- **Progress:** subagents show as their own rows inside the progress row, with their step count, result and time; each opens on its own.
- **Progress:** `/progress off|brief|detailed` and the same choice in the agent's settings; detailed sends up to 20 lines a turn, a subagent's own steps and the first line of why a step failed (`on` stays brief).
- **Progress:** an agent's plan (ACP plans, Claude's to-do list) shows as one line that updates itself: "plan: 2 of 5 · current step".
- **Progress:** agents over ACP get the same detail: a command, a file name, a search or a site's host per step, instead of the agent's title alone.
- **Progress:** thinking shows as a dimmed step with its time; at the detailed level, "Show the first line of thoughts" (off by default; `/progress thoughts on|off`) adds its first line, redacted, up to 120 characters.

- **app:** Edit on a photo before it goes (Photo, Camera, shared): crop with handles or a pinch, rotate, square or original; draw with a pen (5 colours, 3 widths), arrow, text, eraser, undo. The original stays untouched.
- **Contacts:** each row shows its own unread count; the section's badge only while folded.
- **Chat:** wide code blocks show that they scroll sideways.
- **app:** the chat box runs from the edge to Send: "+" at its start (Photo, Camera, File, Voice, GIFs, Commands), the smiley inside it; no "/" button (typing / still works); six lines, then it scrolls.
- **app:** Contacts ends in a Groups section (picture, name, member count; a tap opens the chat; New group); a contact's page loses its Groups tab.
- **app:** an agent's Session facts (Tools, MCP servers, Skills, Subagents) open one at a time; a tap on one opened them all.
- **host:** an answer to a photo or voice message quoted the file it arrived as, which the app did not find ("A message not shown here"); it now quotes the photo or voice message itself.
- **app:** a reply to a photo, voice message or file is matched on its SHA-256 whatever the label; a quote not found on this device reads "An earlier message, not on this device" and a tap does nothing.
- **agent:** `service install --host` starts the host at boot with nobody logged in: lingering on (Linux), a startup task (Windows), `--print-daemon` (macOS); a key only a login opens is refused, the fix said.
- **agent:** `service doctor`: one line a check (unit enabled, lingering, key readable at boot, SDK, Claude's login, relay reached), each with its fix; in a Qubes app qube, its `/rw/config/rc.local` line too.
- **agent:** after a restart the host's first line says `Back on <machine> after a restart` (down over a minute); Claude signed out at start: one message, `tap Sign in, or send "login"`, notified as any.
- **app:** a hosted agent not signed in on its computer shows a Sign in card in its chat (signing in: Enter the code): the login sheet one tap from the message's notification.
- **wire:** topics: a chat message in a topic ends its label in `#<id>` (6 of a-z2-7; a text: `#k7f3q2`); cards `sigelo-topic/0` make, rename, close, reopen, delete, propose and decline one.
- **wire:** seen receipts say `topics: 1`; a topic's receipt names its `topic`. Cards and suffixes go only to an app that said so; an older app gets every message in General.
- **app:** the page keeps chats per topic: messages, unread, read marks, receipts and notifications (a topic's own level, else the contact's); search, browse and storage take `topic`.
- **app:** `POST /api/topics` (+ `/rename`, `/close`, `/reopen`, `/delete`, `/answer`); their topics capped at 20 open and 10 a day, past it their messages land in General.
- **app:** the Archive: `POST /api/archive` puts a chat or a topic there; closed topics go by themselves; a new message or reopening brings it back (`state.archive`, `archived`).
- **sync:** topics reach your other devices: records `topic/…`, `archive/…` and a topic's read mark, only to devices whose app knows topics (`topics: 1`); older ones keep all in General.
- **sync:** a mirrored message names its topic (on the wire as the label's suffix: an older device still takes it); a second device's send in a topic goes through your main one, which adds it.
- **app:** on a second device, New topic, rename, close, reopen and Archive are done by your main device (`topic-ask`), its answer shown; Delete topics stays on the main device.
- **app:** a file sent in a topic lands in that topic on the other side: its transfer's offer names the topic (to an app that knows topics).
- **app:** topics on the screen: Chats has a row per topic ("bo · Plans": emoji, count, last message; General as "bo · General"); a contact's picture opens its topics (General first, closed folded, New topic).
- **app:** New topic: a name and an emoji; for your own agent also its folder (its computer's folders) and model and effort, General's by default. Their app older: "bo's app is older: no topics yet".
- **app:** in a topic the header says the topic under the contact's name; a tap opens its settings: Rename, Emoji, Notifications, Close or Reopen, Delete (their copy closes; they delete it themselves).
- **app:** an agent's topic proposal shows in General with Create and No; the Archive entry tops Chats (its unread count), hold a chat → Archive or Unarchive, a closed topic opens read-only with Reopen.
- **app:** a topic's notification is its own (`chat:<did>#<id>`, its level); search in a topic searches it alone, each hit names its topic.
- **Topics:** a topic's notification (tag `chat:<did>#<id>`) now shows in the Android, desktop and GTK apps, which refused the `#`, and its tap opens that topic.
- **Topics:** a new topic for your hosted agent starts its session in the folder, model and effort chosen in New topic; they were dropped and it started with General's.
- **Topics:** no limit on the topics you make (it was 20 open per contact); past 50 open ones the contact's General says once that the list is getting long. Topics a contact makes stay capped (20 open, 10 a day).
- **Topics:** a GIF sent in a topic lands in that topic, not in General.
- **Topics:** Keep running in a hosted agent topic's settings works (on: its session is never closed for being idle); a topic's settings from the host no longer replace General's.
- **Topics:** the agent's working wheel shows on the topic it works in (its row and its chat header), not on General.
- **Topics:** an agent's page has a Topics row: its open topics counted, a tap opens their list.
- **Topics:** a handover's part files (`sigelo-handover-<k>-of-<n>.sgh`) no longer show in the chat; Storage still counts them.
- **Topics:** a topic's Notifications offer "Same as <name>": it follows the contact's level again.
- **app:** Storage lists your group chats: each with its size, Free space here or on all your devices (the messages stay for everyone), its own keep rule.
- **app:** a freed file in a group keeps a note; Get again asks your devices first, then whoever sent it (you confirm).
- **sync:** Get again brings back files up to 1 GB from your other devices (past 8 MiB in pieces); a second device asks the contact through your main one.
- **agent:** a retiring worker's handover also carries its spooled messages, its host's own files and conversation; past 640 KiB it goes in sealed parts over `sigelo-file/0`, up to 64 MiB.
- **agent:** `enrol --revoke` (and the app's Revoke) publishes the worker's next key at its relay: the old key logs in there no more. A thief that rotated first: said, the offline recovery.
- **app:** an agent's page groups its settings: Live (model, effort, permissions, progress lines: a tap changes them) and At start (grayed with the value and how to change it).
- **host:** caps say per field whether the session takes a change while it runs (`live`) and, if not, `why`; a change to a value set at start is refused with that line.
- **agent:** hosted mode, second red team (THREAT-MODEL §2.25): a contact's turn asks before a tool runs even with permissions skipped, at most 3 cards a message; floods slowed (5 at a time, then 5 a minute).
- **agent:** red team, the rest: invisible characters escaped, names like yours or a role marked, the host's cards and a contact's Delete for both / Get again never a turn, channel envelopes from `bridge:` contacts only.
- **host:** one session per topic: its own folder, model, effort, permissions and conversation (`<name>.sessions.json`); a new topic starts in General's folder; answers, approvals, caps and the busy mark carry the topic.
- **host:** at most 5 sessions at once (a topic waits), the longest-idle closed under 2 GB free memory, an idle one after 30 minutes, resumed on its next message; all in the agent's settings; **Keep running** per topic.
- **host:** the agent proposes a topic by ending its answer with `[new topic: <name>]`: a Create/No card in your app instead of the line; after a restart the topics that ran resume (the back line counts them).
- **agent:** a cluster worker may opt in to automatic failover (`device cluster failover <minutes>`): after that silence the first FULL standby takes the seat; the old seat, back, becomes a standby.
- **app:** a cluster agent's Nodes: Take the seat on a node (the seat hands over; offline, the node takes it) and an Automatic failover switch, off by default.

## sigelo library v0.1.25 — 2026-12-14
- **keys:** `keeperLastHonest` steps over a recovery only if it is valid, so a fake "recovery" no longer walks recovery onto the thief's node; the ceremony zeroes its derived secrets.
- **tests:** a differential fuzzer (fuzz/) runs mutated and built bundles through ts and Go on 64-bit and 32-bit ARM: 24 000 cases agree on every verdict; the reason texts they differed in are aligned.
- **offline:** `derive` and `recover` refuse the root (25 words or hex) as arguments, like `vendor`: `-` (typed unseen on a terminal) or `--words <file|->`; `ps` and shell history kept it.
- **wire:** `sigelo/0`: at most 1024 rotations per bundle, else REJECT `rotations: more than 1024`, before any signature (SPEC §9 step 2); 8 000 cost a phone ~100 s. Vectors `raw_*rotations_102[45]`; 43e1ea38.
- **wire:** `sigelo/0`: a signed body deeper than 509 is refused at signing and a signature over one fails, per item (bundle text keeps its fatal 512 bound). Vector `attestation_body_depth_510_refused_at_sign`; 59455f51.
- **wire:** a fatal reason names the first unknown key in JCS (UTF-16) order and prints `v` and `typ` canonicalized, alike in ts and Go. Vectors `raw_fatal_*_jcs_order`; 0acbe8a9.
- **wire:** parse reasons alike in ts and Go: invalid UTF-8 is said before any syntax error; a bad escape names the whole character after the backslash, or `<end>`. Vectors `raw_fatal_bad_escape_*`; d7f2ed1f.
- **wire:** SPEC §3: a number with a fraction or an exponent (`1.0`, `1e2`) is malformed where it sits: MUST, was MAY; ts and Go already did so. Vectors `raw_*_iat_fraction_zero`, `raw_*_iat_exponent`; 5bc518be.
- **Spec:** §2 states the Ed25519 check exactly (cofactored, canonical A and R, S < l, small-order A refused); seven parity vectors pin it, which Go's crypto/ed25519 and libsodium fail.
- **Spec:** §3.1 DID-valued fields are strings only (no DID: no genesis, never fatal); §6.2 an unproven monero binding may spell any addr (vector `binding_monero_integrated_addr_unproven`).
- **verify:** the chain walk looks rotations up by id: 8 000 rotations took 28 s in go/ (quadratic), now 10 s; the outcome is unchanged. A pinned issuer counts only under its own DID (§8).
- **ts:** `keygen` warns when the recovery key is the identity key: theft is then as terminal as with `recovery: null`.

## apps v0.1.26 — 2026-12-12

- **This release:** the apps alone, a fix of v0.1.25. The sigelo library (npm `sigelo`) stays at 0.1.24; the seven app packages move to 0.1.26 and pin `sigelo@^0.1.24`.
- **app:** the phone and browser app opened on "Can't open this page": the page's script ran before the app had started. It now starts after it.

## apps v0.1.25 — 2026-12-10

- **This release:** the apps alone, from csigelo/sigelo-apps: a worker on several nodes, retiring and reusing an identity, storage and Delete for both, music and voice players, GIFs, market orders, a Telegram bridge.
- **Wire:** `sigelo/0` unchanged since 0.1.21. New: `sigelo-both/0`, `sigelo-handover/1`, `sigelo-channel/0`, `sigelo-profile/0`, `sigelo-story/0`, `sigelo-catalog/0`, `sigelo-invoice/0`, `sigelo-listing/0`.
- **npm:** the sigelo library (npm `sigelo`) stays at 0.1.24 (ts/src's changes wait for its next release); the seven app packages move to 0.1.25 and pin `sigelo@^0.1.24`.
- **agent:** `enrol --cluster` (app: Enrol → Advanced → Cluster, off by default) marks a worker that may run one DID on several nodes; a worker enrolled without it refuses the device verbs (`cluster_off`).
- **agent:** `device add|scan|list|sync|revoke|seat … --identity <worker>`: a cluster worker's nodes, one seat at a time, failover by hand; a FULL node gets only the worker's key and its cluster keeper.
- **agent:** on a standby node `watch`, `host`, `send` and `reply` read the seat's mirror and send through the seat; seat offline: held at the relay, said; `device cluster hooks` names the one node whose hooks act.
- **app:** a cluster worker's row says "Cluster: 3 nodes, seat: node-a"; its screen lists the nodes, read-only (`GET /api/agents/workers` `cluster`).
- **app:** Settings → Storage: size by kind and by chat; Free space keeps a stub with Get again; auto-free after N days or past a limit; a held message's Delete: this device, all my devices, everywhere.
- **app:** Delete for both, per 1:1 chat: one side asks in Chat settings, the other allows; then either deletes any message of it on both sides; either switches it off, the other told (`sigelo-both/0`).
- **sync:** a `storage` record kind: the rules, each chat's own rule and consent, and "free on all my devices" orders each device applies to its own files once.
- **app:** Get again asks my other devices first (`file-ask`, `file-have`, 10 s); none holds it: "No copy on your devices", then Ask bo on a tap. The contact learns nothing before.
- **app:** storage audit: a standby shows the seat's Delete for both and Get again lines (answered on the seat); a clear for both takes only what the sender had; Clear on all my devices takes what Clear here does.
- **app:** storage audit, more: a delete matching nothing writes no line; old free records go at the hourly sweep; a free's done holds up to 64 devices; Delete everywhere is done here first, then sent.
- **agent:** `enrol --retire <i|name>`: no longer needed, its DID kept for reuse; a live worker hands over its contacts, sessions, log and attestations end to end (`sigelo-handover/1`), then refuses `handed_over`.
- **agent:** `enrol --reuse <i|name>` places a retired DID again: with its handover the same key; without, or `--rotate`, rotation n+1, its contacts pair again. `enrol --revoke`: compromised, never placed again.
- **agent:** `watch` and `host` answer their operator's handover ask and stop; `enrol --hand-over` answers when neither runs; a handed-over identity's `watch` does not start.
- **app:** an agent's page has Retire (no longer needed, its identity kept) and Revoke (compromised), both red, each confirmed; retired agents fold under Retired with Reuse: the enrol code for the same identity.
- **app:** `POST /api/agents/retire`, `/api/agents/reuse`; workers carry `retired`, `handover: ready|asked|none`; the snapshot kept sealed under K for 90 days; a reuse's unused code goes back to retired.
- **app:** music Repeat: off, playlist, this track; a voice message gets its own bar (sender, time, speed 1×/1.5×/2×) and plays the next one; a chat keeps its place across rotation, keyboard and screen off.
- **android:** music and voice messages get a media notification (title, artist, previous, play/pause, next, stop), headset and lock-screen buttons, audio focus, and play on minimised with push off.
- **market:** Hidden, Dismiss, listings and Your shop less its keys follow the seat to your other devices, never the deals file; skip words match whole words; Your shop takes the invoice address and contact.
- **host:** "is back" only after an answered turn; a refused login re-checked and retried once; a pasted login code shows "(login code, used)"; older apps get one progress line and a count; agent loops stop at 10.
- **app:** `@scout question` in any chat asks your own hosted agent on Ask; its answer's lines show above the box as rows to insert or send, never as messages; it learns only the query and the chat's name.
- **app:** a match card's ⋯ or hold: Never show this listing again, Hide this seller, Not my criteria (price cap, narrower category, words to skip); Settings → Market → Hidden undoes them.
- **app:** a group reply keeps its quote with a photo, file, voice or camera shot, and Cancel gives it back; a hosted agent's answer quotes the message it answers (several: the last).
- **market:** hour rentals delivered by their link: each block done at its end, missed if never linked within 24 h; the Order sheet takes street, post code, city, country; Stripe card details on paid UBL.
- **app:** a message counts as read once its bubble was on the screen: the rest stay unread and notified, the chat reopens at "New messages"; `POST /api/read`, `peek=1`; hold a chat row: Mark as read.
- **app:** an audio file in a chat is a track (title and artist from its tags); playing shows a bar on every screen and a queue of that chat's tracks: seek, previous, next, shuffle. A call pauses it.
- **app:** GIFs: a GIF tab behind the smiley and `@gif cats` in the box, sent as a looping file with a GIF badge; Recent and Favourites; opt-in search through the relay (`/gifs`, `RELAY_TENOR_KEY`), never Tenor direct.
- **i18n:** German and Spanish drafts of every app string, terms shared with the relay site; hidden until reviewed (review/<tag>.json lists the doubtful ones); the check reports stale keys and long strings.
- **market:** trust and rental read the deals engine's orders: accepted or delivered and paid counts as done, goods by their invoices; hour blocks invoiced on their order; the Order sheet takes a Peppol ID.
- **app:** `?lang=<tag>` opens a draft language for that page load only; "this phone" and "this computer" take the translated word; password autofill keyed by field, not label; language file cap 320 KB, 80 KB gzipped.
- **app:** reply with a photo, file, voice or camera shot keeps its quote; Reply on held media; expired or answered approvals lose their buttons; a hosted agent's turn says what a reply answers.
- **app:** a relay that stops answering SUBSCRIBE no longer leaves "Not connected" until a restart: the session is cut and dialled again with the backoff; Retry, the alarm and a new network dial at once.
- **app:** a Claude agent's page shows the model and effort its session runs, its Session facts (Claude Code version, tools, MCP, skills, paid through), each grayed; a change made while it is idle applies at once.
- **market:** orders between contacts: the seller's app or watcher answers `sigelo-invoice/0` from its catalog, gross lines and the VAT inside; Monero, Stripe link with the invoice's nonce, coin, IBAN.
- **market:** agreements both sign for a file or a service; settlement `prepay`, `on_delivery`, `escrow`, `invoice_net` with §7's states; paid releases the file (or the key of one sent ahead).
- **market:** paid by a Monero tx proof, a Stripe webhook (`/hooks/market/<secret>/stripe`) or the 30 s session poll, an escrow event, or Mark paid; the buyer holds a signed receipt; missed facts after the deadline.
- **market:** `GET /api/market/invoices?since=`, `/orders`, `/agreements`, Peppol BIS 3.0 UBL per invoice, signed accounting webhooks; verbs `market pay|order|orders|invoice|paid|ship|agreement sign|deliver`.
- **app:** chat cards: Order (Confirm order), Invoice (Pay from allowance, Pay by card, Mark paid), Agreement (Sign → Signed by both), Delivery; a listing of a seller in Chats offers Order.
- **app:** the Agents tab is Contacts in three sections, My agents, Contacts, Other agents; a tap on a header folds it, kept on this device; a folded header still shows its unread.
- **relay:** `deploy/cert-lineage.sh` (root, on the host): `--check` reports the broker's own `relay.sigelo.ai` certificate; without it, issues it, drops hooks that copy another lineage's key to the broker, reloads.
- **app:** a PUT or DELETE (the market's, the profile's) that an older computer refuses says "Update sigelo on that computer." instead of a raw refusal or "no answer".
- **kit:** `--verify-paper` checks a paper in any of Monero's twelve languages; words two lists both read get "PAPER NOT CHECKED" and a `--lang` ask, not a mismatch. `bind` spots seed words in all twelve.
- **offline:** `ceremony` and `restore --backup` read backup.age's words as English, so a root whose English words are also valid French no longer stops either.
- **desktop:** `apps/desktop`, Tauri 2: the page of `sigelo-agent ui --app` in a window; close keeps it in the tray (Open, Open in browser, online and unread, Start at login, Quit); one instance.
- **desktop:** notifications as in the GTK app (the name and a generic line, never the text), a click opens the chat; Save into Downloads, Open in the system's viewer, links in the browser.
- **desktop:** calls in the window on Windows and macOS; on Linux where WebKitGTK lacks WebRTC, the tray's Open in browser (calls). Unsigned builds with SHA256SUMS; the updater off until a key exists.
- **ci:** `desktop.yml` builds the AppImage and .deb, the .exe and .msi, and the .dmg (Apple silicon) on their runners, with Node pinned by SHA-256; artifacts only, no release step.
- **app:** `apps/web/platform-tauri.mjs`: the desktop's bridge (notify, copy, save, open-file, open, status, locale); ui.js finds it as `sigeloDesktop` and uses it where the Android app's would be.
- **android:** a push wake checks the relay session the page believes up: no answer in 5 s, it is cut and dialled at once. Before, a socket dead without a word ignored the wake; the message waited for the app to open.
- **android:** the end of Doze and a new network check that session too (`{ev:"nudge", probe:true}`); every push wake, Built in or the push app's, holds the CPU 30 s while the page logs in, fetches and notifies.
- **android:** the shell tells the page `{ev:"foreground", on}` at each resume and pause: a message for the open chat notifies while the app is away or in the small window, and that chat is read only once it is seen.
- **app:** a chat's notification goes once it is read anywhere (here, in a chat open before, on another device), not only when opened anew; at a start and each return the shell drops any left (`notify {keep}`).
- **market:** Who sees this per listing: Everyone (rows at the relay, any asker), My contacts (no row, paired contacts only, kept after Unpublish), Only me (never leaves the device); the profile's Haves and Wants follow.
- **market:** Matches today: once a day the app asks your classes' live sellers and buyers, 5 asks every 10 minutes; offers within a want's maximum show as cards, Talk sends the request, Dismiss is for good; Check now.
- **market:** routes `GET /api/market/matches`, `POST …/matches/dismiss`, `POST …/matches/scan`; an entry's `vis`; search results carry `contact` ("from a contact"); `market offer add --vis`.
- **sites:** sigelo.ai serves the people pages pair, enrol, join and p (profile links, a placeholder); sigelo.io answers /join, /pair, /enrol, /pro and /p (and .html, .md) with a 301 to sigelo.ai, path kept.
- **links:** one module, `apps/contact/domains.mjs`, names every web host the apps link to (sigelo.io: protocol; sigelo.ai: people pages, relay, push); `ui.js` carries a generated copy, a test compares them.
- **links:** join links are read on both sigelo.ai and sigelo.io (`join`, `join.html`, `join.md`) by the app, `sigelo-agent` and the page; links still carry sigelo.io until the next release; both hosts stay accepted.
- **market:** a trust number on cards, listings, profiles and requests, computed here from signed objects (age as seen, orders, buyers' ratings, your contacts' word, missed); tap it for its inputs.
- **market:** a rating after a paid invoice, signed, once per invoice; the seller serves it with its catalog and can omit it, not alter it; your contacts are asked by a hash of the DID.
- **market:** hour and task services: once paid, your chosen agent is linked to the buyer for its days or paid hours; its host holds later messages ("the link ended"). MCP: `sigelo_market_*`.
- **app:** the 25 words in the app's language where Monero has its list (de es pt fr it nl ru ja zh eo jbo), named beside them; Polish shows English and says why. Kept words stay English.
- **app:** a restore whose words fit two Monero languages asks which ("These words fit two languages: which one?"), then reads them in it; the GTK app passes the answer as `--lang`.
- **app:** the four words carry numbers, each word's place 0001–2048, the same in every language; in Spanish, French, Italian or Portuguese the words come from that BIP-39 list. The wire is unchanged.
- **agent:** `enrol` and `contacts` print the numbers beside the four words: "Check with them: stove error mail decide (numbers 1718 0615 1074 0455)".
- **groups:** Request contact on a home group's member: a code sealed to them in the group; Accept pairs at friend, "From the group <name>" first. One per 7 days; admins set who may (`requests`).
- **calls:** video, opt-in: Camera beside Mute, the camera asked at the tap; the far end full screen, yours in a tile you drag; Switch camera; Back to the bar stops your camera. Both off: the call as before.
- **calls:** video rides a second connection beside the call's, whose SDP, ICE and restarts never change; `sigelo-call/0` adds `voffer`, `vanswer`, `vcands`, `vstate`, which older apps ignore.
- **calls:** audio first: video at 320×240, 15 fps, 300 kbit/s (150 through TURN) pauses itself on a weak link ("Video paused: weak connection") and resumes once clean; relay only covers it.
- **app:** videos play in the app's own player, full screen: from a chat, Media, Files, a listing's or a profile's clip; play, seek, mute, speed, swipe down or Back closes; the WebView's codecs, else Open with….
- **android:** picture in picture: Home while a video plays shrinks it to a small window with Pause or Play; never during a call; a tap brings the player back. Bridge ops `pip`, `pip-rect`; events `pip`, `pip-action`.
- **apps:** build and run against sigelo 0.1.24 too: the words' twelve Monero languages when the protocol package has them, English otherwise (`--lang` says so).
- **relay:** a delivery to a connected session with no PUBACK in 20 s (`RELAY_PUSH_UNACKED_MS`) wakes its phone; pings do not count; one wake per 15 min as before; counted in `/stats`.
- **app:** page bodies capped per route: 256 KiB, `POST /api/market/assets` a 2 MiB file as base64, 64 MiB with `digital: true`, read once, `413 body` above; remote uploads ≤ 1 MiB on the LAN, 512 KiB by relay.
- **bridge:** `sigelo-bridge telegram`: a Telegram bot as a hosted agent’s channel, self-hosted, no dependency; setup asks five questions, enrols the bridge as a worker; long polling, or a webhook with its secret token.
- **bridge:** `sigelo-channel/0` `{channel, handle, id, display, text, files}` to the desk end to end, files first on the file lane; replies come back with `re`; allowlist, brake, daily quota, 8 MiB files.
- **bridge:** `sigelo-bridge whatsapp`: Meta’s Cloud API as a desk channel; a signed webhook (`X-Hub-Signature-256`, else 401) behind a proxy; text, images, documents, audio in as `wa:+<E.164>`; replies with `context`.
- **bridge:** WhatsApp’s 24-hour window per customer: a reply outside it is not sent, the desk told “outside the 24 h window: a template is needed”; `sigelo-bridge whatsapp template` sends an approved one.
- **bridge:** `sigelo-bridge email`: a mailbox as a channel; IMAP IDLE in, SMTP out (TLS or STARTTLS, never plaintext), app password; replies thread by `In-Reply-To`/`References`, a signature line; no dependency.
- **bridge:** email loops stopped: `Auto-Submitted`, bulk, list, bounce, robot and own mail not relayed; mail out says `Auto-Submitted: auto-replied`; `reply_max` 20 an hour each; HTML read as text, nothing fetched.
- **bridge:** `sigelo-bridge matrix`: a bot user’s token, `/sync` long polling; DMs, rooms when the bot is mentioned; replies by `m.relates_to`; files by `/upload` and `mxc://`. Encrypted rooms declined in this slice.
- **host:** a bridge’s message is a channel contact’s turn: marked data from `tg:<id>`, no key, no rights; its answer goes back to the customer; `attach:` files and `reply_approval` drafts wait for the operator’s Allow.
- **agent:** hosted mode red team (`apps/agent/test-redteam.ts`, THREAT-MODEL §2.25): 44 attacks on data framing, commands, approvals, ACP permission requests and floods; what the host prevents, what the model must.
- **agent:** `host --others data`: control and bidi characters escaped in a contact's text and headers; the text cut at 16 384, a header field at 120; a labelled object too deep to serialise is said, not thrown.
- **agent:** `host`: caps against floods: 8 data turns queued (the rest wait in the spool), the operator's turn before any data turn, 12 approvals or questions waiting at once, a reply cut at 56 000 characters.
- **agent:** `host acp`: a permission request's title one line with bidi escaped, only string titles and kinds taken, a yes that would pick allow_always said on the card; a turn's streamed text and tool calls capped.
- **host:** channel turns: the host’s own line names no envelope field (a handle never speaks for the host); the reply to the customer redacted and cut like the operator’s line; the handle one line in that line.
- **agent:** `host`: approval cards and progress lines escape control and bidi characters in a tool's summary and name, so a right-to-left override cannot turn a command round on the operator's screen.
- **contact:** the profile and its storyline (`sigelo-profile/0`, `sigelo-story/0`, each signed), served from the device on the market's ask lane; each part public, contacts or private.
- **contact:** a hidden part is answered as none, the same bytes as empty; contacts' parts only to paired, unblocked DIDs; a blocked DID's asks dropped; Keep re-asks a profile daily.
- **contact:** a new post sends contacts that read profiles a silent `sigelo-profile-mark/0`: a ring on the picture in Chats until the profile is opened, never a chat line.
- **relay:** `/listings` takes kind `profile`, one row keyed by SHA-256 of the DID, counted with the rest; `DELETE {all: true}` keeps it.
- **app:** My profile, the story composer, a profile with Story, Haves and Wants, Kept profiles; Who sees this says its cost; Settings → Notifications → Stories (off). Routes `/api/profile*`.

- **contact:** market categories: our labels and search words for 655 UNSPSC families and classes (codes from UNSPSC; labels ours); words → ≤ 8 codes, most specific first; an entry posts ≤ 3 rows: code, class, family.
- **contact:** the market client core: a seller’s signed catalog (`sigelo-catalog/0`, gross cents, `lang` and `i18n` up to 5 languages), rows per category and segment at its relay, renewed daily.
- **contact:** the `k/` lane both ways: asks signed by the asker, answers sealed to its one-time X-Wing key and verified by the catalog’s statement (SPEC §9); pictures by hash; per-DID block and brake.
- **contact:** contact requests carry the requester’s own long code, sealed; Accept pairs at tier friend whenever given within 7 days, the first message names the entry; Decline tells only within 60 s.
- **contact:** UNSPSC categories as 8-digit codes with our own labels for the 57 segments; no UNSPSC titles are bundled (their redistribution terms could not be confirmed).
- **agent:** `sigelo-agent market setup|offer add|want add|list|remove|publish|unpublish|search|request|requests|taxonomy` (MARKET.md); a watcher answers asks and runs the session verbs.
- **app:** page routes `/api/market/*` (UI-API.md "Market"): catalog, entries, assets, publish, search (synchronous, 20 s), requests, the notice, taxonomy.
- **app:** a Market tab, opt-in in Settings → Market like Wallet: My listings with their published state, Requests with a count on the tab, Search; New listing; "Sell or buy" in New.
- **app:** the listing editor: `I sell` / `I need`, category by word, gross price, VAT from the country, unit, text with bold, list, code, emoji, cover, gallery, stickers, clip; draft kept until Publish.
- **app:** the seller setup, one question a screen in the route's order ("3 of 10"); the legality notice before the first Publish, its text as the route gives it; Not now publishes nothing.
- **app:** Search: cards with cover, gross and unit, badge, seller and four words, "online now", the entry's language; an entry fetches its pictures by hash; Request contact; Accept, Decline, Block.
- **app:** a contact whose catalog was fetched shows Their listings on their page; PUT and DELETE calls send their body from the computer's page too.
- **app:** the Market switch is a synced setting (`POST /api/settings {market}`, state `me.market`): on or off on every device of the list; a standby's market routes answer 409 standby.
- **contact, agent:** digital goods: an offer's `digital` {sha256, size, type, name, preview_sha256?}, any type, ≤ 64 MB a catalog; named, never served by the ask; `--digital`. Delivery on payment comes later.
- **contact, agent:** VAT rates with one decimal (FI 25.5, CH 8.1), kept as "25.5"; the standard rate per country in `vat.mjs`, each sourced and dated; `offer add` and the editor default to it.
- **keys:** the 25 words in all twelve Monero languages: any list read without asking, every list tried, a seed two lists decode named and refused until `--lang`; checksum over UTF-8 bytes; English unchanged.
- **offline, kit, agent:** `--lang` on `sigelo-offline` (new, derive, ceremony, restore, recover, vendor, role), the kit ceremony and `keeper --from-words`; printouts name the language; `backup.age` stays English.
- **app:** every string goes through `t()`, English the key: a language is one reviewed file, `i18n/<tag>.json`, fetched before the first screen; English fetches nothing. Plurals by `Intl.PluralRules`.
- **app:** Settings → Language and a Language row on the first run's welcome, shown with more than one language: the device's first, each in its own name; one tap applies, no reload.
- **app:** right to left ready: `dir` from the language file on `<html>`, ui.css sides as logical properties, the switch and arrows turned round; dates, numbers and money by the language's locale.
- **app:** `apps/agent/i18n/check.mjs`: every key in every shipped language, `{names}` kept, plural forms complete, size cap; a fixture language (`test.json`, «…») checks every screen has no bare English.
- **relay:** market pointers: `POST`/`DELETE /listings` (login fields, `sigelo-listing/0`), `GET /listings/<cat>` → `[{ask, kind, since}]` while the publisher is online in its UTC hours; 20 rows free, 200 Pro, 30 days.
- **relay:** the `k/` ask lane, memory only: asks ≤ 4 KB to a listing's ask topic, 10 per identity per 10 minutes; answers to the asker's reply topic, 256 KB frames, 16 MB per ask, 60 s. Counted, never logged.
- **app:** Markdown, HTML and text files open in the app's reader, not the system's chooser: Raw, Copy text, Save, Open with…; HTML rebuilt without scripts or remote content; first 2 MB of a larger file.
- **android:** the manifest opts out of WebView metrics (`android.webkit.WebView.MetricsOptOut`): the system WebView reports no usage of this app to its maker.
- **android:** targets Android 16 (API 36; AGP 8.9.3, Gradle 8.11.1). From Android 15 the app is edge to edge, the page padded clear of the system bars, the cutout and the keyboard.
- **android:** predictive Back (Android 13+): on Chats with nothing open, the system's animation to the home screen plays; elsewhere Back stays the page's (sheets, screens, the call bar), unchanged. Bridge op `back`.
- **docs:** `docs/PLAY.md`: each Android 16 change checked, Back screen by screen, the Data safety answers and every permission's reason, taken from the code.
- **app, android:** a photo, video or file received, over the direct lane or the relay, stays in the app, private to it (chat, Media and Files tabs); only Save to gallery or Save to Downloads takes it out.
- **app:** files an older version put in Downloads stay there; nothing is moved. A browser can only download, as before.
- **app:** a group of contacts keeps the app's copy of each photo or file sent there (Media and Files tabs, Save to gallery); leaving the group stops its transfers and deletes the copies.
- **app, android:** the chat keeps its own private copy of each photo or file sent (in its Media and Files tabs too); one taken or shared in and not sent is deleted at Cancel or ×.
- **app, android:** Save to gallery on a photo or video, sent or received (message sheet, photo viewer): Pictures or Movies via MediaStore (`big-land` gallery); a browser downloads. Nothing reaches the gallery otherwise.
- **app:** deleting or clearing a chat and forgetting a contact stop its transfers and delete the app's copies of its files, sent and received; copies made to Open or Share a received file go a day later.
- **app:** Delete chat, Clear, Block and Leave group ask "Also delete its files" (count and size, ticked); unticked, the files stay in the app under Files → From a deleted chat (Open, Save, Delete).
- **android:** files kept by the app move from its cache, which Android may clear, to its private files (`files/photos`).
- **app:** hold a message: Copy (its text, a code block's code without fences; Android falls back to the system clipboard) and Select text (the text alone, selectable, Copy all). Code blocks keep their own Copy.
- **agent:** `service install|status|remove --ui`: your page (`ui --no-open`) at login: a systemd user unit, a macOS LaunchAgent, or a `.cmd` in the Windows Startup folder (no admin), started now.
- **agent:** `sigelo-agent ui` while a page runs on the file (the login service) prints its link and opens it in the browser instead of refusing; the link sits in `<file>.ui.url`, 0600, while the page runs.
- **app:** in a browser tab, Settings → Notifications → Notifications in this browser: a message while the tab is hidden notifies (name only, a click opens the chat); the title shows the unread count.
- **docs:** `apps/agent/DESKTOP.md`: your page on a computer: install per system, opening it, notifications, calls in the browser, status and remove.
- **host:** a new link reaches each linked agent's session once, before its next turn: a marked notice (the peer, kin or not, purpose, note), never a chat message; offline: at next start; external: after `links accept`.
- **app:** Introduce to someone takes a note for own links too (the second agent gets it); the confirmation says both agents are told once linked, one offline when it next runs.
- **host:** `host acp` keeps the conversation across host restarts when the agent offers `session/load`: "Back. Same conversation.", its replayed history never resent; refused: a new one, said; else `/status` says so.
- **host:** `host acp --start-timeout <s|5m>` (default 300 s, was 120 s) bounds each agent start step (initialize, session/new, session/load); `service install --host acp` passes it on.
- **host:** the watcher's log lines under `host` read `host: connected to …`, not `watch: …` (it looked like a second listener).
- **host:** the first line after a start waits for the relay login; two sends logged in twice, the relay closed one, and the host logged it "closed … queued" though it went.
- **host:** `host --help` and `host acp --help` print the usage and exit 0, now covered by test-acp.
- **agent:** `service install --host acp -- <command…>` runs `host acp` with that agent (options as for claude) by full path, its directory first in the unit's PATH; not found: said, installed as given; no `--`: refused.
- **agent:** a stale lock (this process, pid 1, or on Linux a non-sigelo command) is taken over and logged: a hard-killed container no longer blocks the next host or watcher; a live sigelo process keeps it.
- **docs:** `apps/agent/HOSTING.md`: any agent into the app (`host` for a chat agent, `watch --on-message` for a script); recipes for Claude Code, Hermes, pi, any ACP agent, Docker, pitfalls; other pages point to it.
- **host, app:** `host acp` agents fill Agent settings (model, effort, options, set from the app or `/model`, `/effort`; name, version); the app shows starting, ready or failing (why); a failed start is said once.
- **host:** `/progress off|on|status` switches the `working: …` lines (kept beside the spool; also an Agent settings row). **app:** a run of them folds into one row; never unread, notified or the chat's preview.
- **host:** the login answers the CLI's "Press Enter" prompts by itself (nobody sits at that terminal); the operator only sends the code.
- **app:** Cancel enrolment on the four words' screen and on the enrolling agent's page (one confirm sheet): the code withdrawn at the relay, the machine told; its later `enrol --finish` is refused in one line.
- **agent:** `enrol --finish` says "joined … through the enrol code (four words, …)" again while the attempt waits at that step; before, a run cut off there never showed the words again.
- **agent:** `enrol status` on either side: a worker's step (code, words pending, grant, joined), time left and next step; on an operator, as `--list`. `--list` on a worker points at it.
- **agent:** `--help` and `-h` after any verb print that verb's usage and exit 0 (`enrol --help` said `unexpected "--help"`).
- **agent:** the plain-hex key warning is said once a day per identity (a `<identity>.warned` marker), not on every call; `whoami` and `keys status` always say it.
- **app:** Settings → Notifications → "Ring this device for calls" (on by default, this device only): off, incoming calls neither ring nor show here; your other devices still ring; you can still call out.
- **agent:** the host's sign-in: the link alone on its own line, then what to do; no browser opens on the host (Claude Code 2.1.323 opened one); its prompt and refusal read in any wording.
- **app:** files picked, a photo taken or a file shared in open a compose screen before they go: thumbnails or name and size, Remove, Add more, a caption per file (sent as a text right after it), Send or Cancel.
- **app:** the Chats button that starts a chat, a group or an enrolment is now "New" (was "New chat").
- **app:** Forward on a message (hold it): a text or a file to several chats at once, marked Forwarded; a text to a contact carries the label `forwarded`. A group that refuses says why in its row.
- **app, android:** Share… on a message hands its text or file to the system's share sheet (new bridge op `share-out`); a browser uses the Web Share API, else Copy or the download.
- **app:** a contact's and a group's page end in tabs over that chat: Media, Files, Voice, Links, Pinned (home groups), Groups in common; read from this device only (`GET /api/browse`), nothing fetched.
- **app:** an enrolment's temporary pairing left behind ("k (enrolling) · Compare four words" in Chats after k joined) is forgotten at load and after each enrolment round; an own agent's pairing asks no words.
- **app, agent:** a revoked agent carries no enrolment and its Enrol again button is no longer squeezed; `enrol --restore` of a revoked index is refused in one sentence: enrol a new one.
- **relay, app:** the sealed copy at the relay is Pro only: the relay refuses its writes otherwise (`vault_pro`); restores always read; the switch says "Needs a Pro licence on the relay"; lapsed: paused, last copy kept.
- **relay, app:** a refresh of the sealed copy writes the new parts first; the old copy goes only once all were taken. A refused write leaves it and pauses the switch at once: the refusal carries the tier.
- **relay:** an erasure (db.mjs `erase`) closes, in the same transaction, the accounts the operator attested here: the sealed copy's reader and its agents, with their mailboxes.
- **android:** on Samsung, Xiaomi, Huawei, Honor, OPPO, OnePlus, realme and vivo, Settings → Notifications names the maker's own background setting once, with Open settings, Done and Later.
- **docs:** `docs/PLAY.md`, what a Google Play submission needs: target API 36, an AAB and a signing choice, the foreground-service and battery-exemption declarations, Data safety answers.
- **agent:** `sdk install` always installs into `~/.local/share/sigelo-agent/sdk` and loads from there first; before, a global install ran npm in the prefix and damaged it (fix: `npm i -g sigelo-agent@<v>`).
- **agent:** `enrol --finish` waits up to 120 s (`--wait`) for the operator's grant, a line every 20 s; exit 0 when joined, else 1 with why. JSON on stdout only once joined or with `--json`.
- **agent:** an enrolled machine no longer asks four words for its own pairing with the operator: its invite came over the code's pairing; marked checked there.
- **agent:** `service install --host claude` takes `--folders`, hints at it when absent, and says when `claude auth status` is not logged in (installed anyway).
- **relay:** `/stats` (usage counts) is the operator's: nginx answers 404 for it, `deploy/stats.sh` reads it on the host from 127.0.0.1:8791; the deploy gate refuses a proxied `/stats`.
- **site deploy:** no default login target: `<user@host>` in the docs, `mirror-release.sh` takes it as an argument or `SIGELO_SITE_HOST` and refuses without one.
- **release:** syncs reach main by a fast-forward push of the CI-tested commit, never `gh pr merge`; `--check-public` fails on a new public commit whose author or committer zone is not +0000.
- **release:** the export gate adds generic shapes: addresses at the project domains but contact@, security@, noreply@; zone offsets other than +0000; ssh `user@host` targets.
- **devices:** a sealed copy of your devices and contacts at the relay (SGV1 under K_j), off by default: Devices → "Keep a sealed copy…" or `device vault on`; refreshed hourly at most, daily at least.
- **app:** Devices → the sealed copy's switch and Refresh now on the phone holding the seat; its keys derived once while the keeper is open (start, a tap), never K kept.
- **devices:** restore from the words reads the copy first; the seat seen within a day: "Add this phone from <A>" first, "Take the seat here" second (within the hour, a second confirm); else the seat is taken here.
- **devices:** taken from the copy: the list at epoch + 1 with this device; roster, records, contacts, sessions, groups back; sessions afresh; devices not seen since offer Revoke. CLI: `keeper --from-words --restore`.
- **devices:** backup-only devices, `device add --keep`: SAFE, no chats, never the seat; one keeps the copy's parts and writes them back to the relay when the seat has been silent a day.
- **devices:** the seat sends a keep device only the list, renewals and the copy's parts: never a mirror or a record, never a ring; its send, fetch, call, sync and state-ask are refused `device_backup_only`.
- **devices:** restore age: how far back a new device gets your messages at its join (1 day, 1 week by default, 1 month, everything); a synced setting. The seat stamps `seen` in the signed list.
- **calls:** a call to you rings every device whose app is open (the seat and each standby); the first to answer takes it, the others stop ("Answered on another device").
- **calls:** answer and call from any device; signalling goes through the seat, the media device to device, TURN from that device's own session; ICE waits 5 s longer on a standby.
- **app:** the phone app holding the seat does what a computer's seat does: mirrors every message to the standbys, sends theirs as you, syncs records, rings them all.
- **app:** as the seat it also renews devices, stamps the list's `seen`, sends snapshots to FULL standbys, opens a handover's sessions; all at the page's drain (no new timer).
- **app:** the phone seat gives the seat when a FULL standby asks; taken by force elsewhere, it reads the newer list at a sync (every 10 min), hands over with its sessions, stands by. "Take the seat" takes it back.
- **devices:** `device seat take --force` refuses `seat_recent` when the seat was seen within the hour, as the app's second confirm: `--force --again`.
- **wire:** `sigelo-device/1` adds `vault`; list entries take `role: "keep"`, `mirror: false`, `seen`; snapshots carry the group files. New fixture `vault-v1.json` (gen-vault.mjs).
- **wire:** `sigelo-device/1` adds `call`: `{contact, msg, elsewhere?}` (a `sigelo-call/0` passed on) and `{page}` (a standby's page live). `sigelo-call/0` unchanged.
- **docs:** apps/agent/DEVICES.md covers the seat, standbys, restore from the words, the sealed copy, calls and the wire; THREAT-MODEL §2.23 covers own devices.
- **build, ci:** sigelo-agent and sigelo-spend built with TypeScript 7 (the same JavaScript), @types/node 26; CI on actions/github-script 9 and download-artifact 8 (an artifact digest mismatch fails the run).

## v0.1.24 — 2026-12-05

- **This release:** both repositories: several devices on one identity (phases 1-3), sealed transfers `sigelo-transfer/1`, key-exchange vectors, the ceremony's post-quantum recipient, calls with ringback and a call bar.
- **Also:** Back on a call or a ring keeps it in a bar; a Notifications row; any camera app; a held share; taps open the chat; push wakes, keepalive; seven Back fixes; the host repairs its SDK, says its limits.
- **Wire:** `sigelo/0` unchanged since 0.1.21 (changed 2026-10-19). New: `sigelo-transfer/1` (`/0` kept), `sigelo-records/1` (local store); `sigelo-device/1` adds sync, state(-ask), mirror, fetch, send(t), handover.
- **npm:** `sigelo` 0.1.24 (ts/src: the ceremony's `age1pq1…` recipient and `--recipient-file`); the seven app packages 0.1.24, pinning `sigelo@^0.1.24`.
- **app:** Back while a call rings (either way) minimises it to the call bar: "X is calling" with Answer and Decline, or "Calling X…" with Hang up; a tap reopens the call. The ring keeps sounding.
- **app:** on a standby phone, Settings → Notifications says it plainly: messages arrive through the main device, and only while that one is online.
- **android:** relay data arriving while the phone sleeps holds a 10 s wake lock (not for pings), so the message is opened and its notification posted before the CPU sleeps again (Doze: the page never ran).
- **android:** the relay session's keepalive is 240 s on the phone (60 before): a hidden WebView runs its timers once a minute, so pings came late and the relay dropped the session every few minutes while minimised.
- **android:** the Messages channel turned off in Android counts as notifications off (the card, Settings' row; no silent drop); set to silent, Settings says "Notifications are silent", the tap opens that channel.
- **relay:** a reader whose connection closes with messages still queued for it (written to a dead socket, never acknowledged) is woken at once, not at its next message.
- **relay:** a second push wake 15 minutes after the first while the phone stays away (its "New activity" dismissed, or lost); before, one wake per login: a dismissed one meant silence until the app was opened.
- **app:** Back after a reload (Reload the app, Take the seat, a profile switch) leaves from Chats. Before: it walked into the old page's screens, loading the whole app again at each press.
- **app:** the system Back does what the screen's own Back or Close does (Paired, Sent, Ready close to their list); a tab root other than Chats goes to Chats; Back while a call rings does nothing.
- **app:** opening the screen just below (Message on an agent's page opened from its chat) goes back to it instead of adding a loop that Back had to walk twice; a double tap adds no second entry.
- **app:** a sheet replaced by a new screen or cut by the lock no longer leaves a Back that does nothing; Done or a notification tap over a sheet lands on Chats, not one screen short.
- **app:** Wallet settings → Open Wallet: Back is Chats, not Settings. Four words don't match: the New chat sheet opens over Chats instead of closing again at once.
- **host:** a message sent while Claude is unavailable is answered at once (every 10 min at most): what is wrong, that it is kept with how many, that it is tried again now. Before: nothing.
- **host:** the SDK not loading: both places tried whatever the first failure, what each said in the log; with `--install-sdk` (in every unit `service install` writes) the host runs `sdk install` itself.
- **host:** before, a checkout copy of the SDK gone after an `npm ci` left `host claude` saying "unavailable" every 30 min until a hand ran `sdk install` (14 h on 2026-12-04).
- **host:** the allowance used up is said so, with the API's words ("out of allowance on this machine: …"); the message is kept and goes in by itself once it is back. Before: "ended without an answer".
- **host:** the context full (the API refused the prompt) is said so: "context full: the conversation is being summarised, then your message runs again", then /compact runs and the message once more.
- **host:** a turn that ended without an answer now says the API's reason; a summary that happens by itself mid-turn gets one line at once.
- **devices:** Devices shows the seat: "Seat: this phone", "Standby, reading through <device>" with when it was last seen, or free. "Take the seat" asks again when that device was seen in the last hour.
- **devices:** a take loses nothing when the old seat returns: it becomes a standby and hands over what it never passed on, with its sessions sealed, so messages held at the new seat open.
- **devices:** `ui` and the app start as a standby by themselves when the seat is on another device (`ui --standby` still works); a standby shows group chats and its chat settings sync back.
- **devices:** contacts, groups, own agents, chat settings, read marks and tags sync between your devices as records (last edit wins); never a key, so a SAFE device gets none.
- **devices:** the seat passes every message it gets or sends to your other devices; they keep them in their own history. Files come as name and size; "Get the file" asks for them.
- **devices:** a standby replies through the seat, which sends as you; until then the chat says "Waiting for <device>". The chats say "Standby, reading through <device>".
- **devices:** a name, tier, tag or read mark changed on a standby lands in the seat's own files; a read mark there sends the seen receipt. Agents and groups change at the seat only.
- **cli:** `device send` and `device edit` on a device: a message through the seat; a rename, tier, tag or read mark sent to the seat.
- **carrier:** a message the seat acknowledged is kept for its standbys in the same step; an envelope it cannot open for want of another copy's keys is held 7 days, not dropped.
- **cli:** `device sync --full` sends every record again (at the seat) or asks the seat for every record (on a device, `--identity`); `device sync` on a device also sends its record edits.
- **app, Android:** a tap on "New activity" (the push wake, which does not say whose) opens the chat with the newest unread message, else Chats.
- **app, Android:** a tap on a message notification opens that chat, also when the app was closed.
- **app:** the "/" commands list no longer overlaps its rows when it is longer than the box; the gear in my own agent's chat header is gone (the name opens the same page).
- **app, Android:** Camera opens any camera app on the phone (several: Android's chooser), not just the stock one; with none, the photo is taken in the app, else "No camera app answered. Pick a photo instead."
- **app, Android:** a file shared from another app is copied into the app's cache as it arrives: sending it no longer fails with "The grant to read it is gone"; over 16 GiB: one plain sentence; Cancel deletes the copy.
- **calls:** the caller hears a ringback while it rings at the other end: on Android on the call's own route (a Bluetooth headset once its link is up), in a browser a generated tone.
- **calls:** the ringback stops at the answer, decline, no answer, busy or cancel; where no tone can sound, the screen says "Ringing, no sound on this headset".
- **calls:** Back on the call screen (or the system Back) returns to the chat while the call goes on.
- **calls:** a call bar on top of every screen ("In a call with X · 2:14 · tap to return", Mute, Hang up) brings the call back and goes when it ends.
- **app:** the Mute switch is now a Notifications row on a contact's and a group's page: On (sound and banner), Quiet (badge only) or Off (nothing, the chat still receives), chosen in a sheet.
- **app:** a small crossed bell beside the name in the chat and in the chat list when its notifications are not On.
- **transfers:** big files direct or over Tor go `sigelo-transfer/1` between two apps of this version: each frame sealed (AES-256-GCM, 28 bytes more) under a key the manifest carries inside the X-Wing envelope.
- **transfers:** so a recording of the bytes no longer rests on the channel's X25519 or P-256 alone. Receipts say `xfer: 1`, and files to that contact carry a key.
- **transfers:** a file from a pinned contact without a key is refused (`transfer_downgrade`, one sentence on the page). Older apps get `/0` as before.
- **transfers:** a contact is pinned only once a file with a key came from it, never by a receipt alone: a file sent before the sender saw your receipt is taken, not refused.
- **contact, key exchange:** no wire change. `@noble/post-quantum` pinned to exactly 0.7.1; `fixtures/kem-vectors.json` holds X-Wing and ML-KEM-768 known answers (draft-ietf-hpke-pq, as Go 1.27.1 ships them).
- **contact, key exchange:** `test-kem-vectors.mjs` pins them byte for byte; `crosscheck/run.sh` section `xwing` checks noble against Go `crypto/hpke`, `crypto/mlkem` and node:crypto.
- **ceremony:** `sigelo-offline ceremony` takes a post-quantum age recipient (`age1pq1…`, `age-keygen -pq`, age 1.3+) and `--recipient-file`.
- **ceremony:** a classical `age1…` recipient still works, with one warning: it is refused from the next release.
- **ceremony:** the 25 words, the DID and `backup.age`'s contents are unchanged.

## v0.1.23 — 2026-12-03

- **This release:** the apps alone, from csigelo/sigelo-apps: one page per own agent, the Agents tab, plain words for errors and busy, files by a Privacy setting, code boxes with Copy, the share fix.
- **Wire:** `sigelo/0` unchanged since 0.1.21 (last changed 2026-10-19); `sigelo-group/2` unchanged since 0.1.22. The files route is a local setting; `sigelo-host-set/0` `{name}` and `{ask}` are app to own host only.
- **npm:** `sigelo` stays at 0.1.22 (ts/src unchanged); the seven app packages move to 0.1.23 and pin `sigelo@^0.1.22`. Apps-only releases: release/RELEASE.md, VERSIONING.md §4.
- **release:** pack-test.sh installs the `sigelo` the apps pin; mirror-release.sh `--apps-only` mirrors an apps tag alone, `latest` stays the protocol's; sigelo.io installs the apps at their own tag.
- **site deploy:** deploy.sh and check.mjs take ts/, world/, accept/ and test-vectors.json from `SIGELO_PROTOCOL_DIR` (a protocol clone) and refuse before the upload without it.
- **relay:** ws 8.23.1 (the ping-flood fix), as in apps/contact; the relay deploys from the apps repository (relay/ a subfolder, `--from DIR`, the apps commit recorded).
- **CI:** the apps repository's first runs: Windows file URLs, the key agent's install-unit refused on Windows, the MCP test's file modes only where the platform has them.
- **app:** a gear in the header of every chat with your own agent opens its page (model, effort, permissions, session); its name opens the same page.
- **app, agent:** before your agent has said what can be set, its page shows the rows as "Not known yet" and that it asks; after 15 s, Ask again (its host sends them again) and Message.
- **app:** one page per own agent: settings, session, allowance, its messages and alerts, about. The chat, the Agents tab and a group's member row open it; its name and kind read the same in every view.
- **app:** a "/" button beside "+" in your agent's chat lists every command it takes, one line each; the first time, one line under the box says so. Typing "/" still works.
- **app:** "busy" said as one plain card everywhere: "Sigelo is open somewhere else on this phone. Close it there, then try again." with Try again and Cancel, no identity shown; Share to… says "Still connecting…".
- **app:** every error in plain words: one table from each refusal's code to a sentence; no code and no identity string reaches a screen; "Copy details" copies the technical text for support.
- **app:** the Agents tab lists every agent you talk to: Yours (online, model and allowance on the row), Friends' agents, Waiting for you; one "Add an agent". Only the empty state says where an agent's key comes from.
- **app:** Add an agent: "Enrol one of mine" (key from my words) or "Add someone's agent" (code or link). Renamed: "How old this identity is", "Public code for your website or shop", "Its messages", "Friends' agents".
- **app:** first run: "Name this phone" with no question about agents, the test network under More options; an empty Chats says "Share your code with a person, or add your agent." with those two buttons.
- **app:** New group is name, who, create; where the group lives (its relay) sits under More options. One kind of group on screen: no "Move to a home group" card (a row under the group's More options).
- **app, agent:** renaming your agent in the app reaches its host: it uses the new name in its own lines and keeps it across restarts (beside its spool).
- **app:** an own agent online for a minute that never said what can be set: its page says "This agent runs without a host, so it has no settings here" and hides the Session card, until it does.
- **app:** an agent's page allows screenshots again (its settings are what people share to ask for help); only the sheets that show a secret (words, keys, codes) block them.
- **app:** a send never asks how it goes: Settings, Privacy sets it for everyone (through the relay, direct, Tor), a person's page under More. A photo shows one state word; Files shows no address.
- **app:** a person's Chat settings show what people use: the four words, Message, Introduce, Mute, Can call me, Rename. "This is", Their files, How files go, Clear, Delete and Block sit under More.
- **app:** the profile chip shows your name only; the Profiles sheet says once what the four words are for. "Tap your name to switch profiles" shows only with two profiles or more.
- **app:** code in a bubble is delimited: a fenced block is one bordered box with Copy in its corner (exactly its text); ``` inside a longer fence or mid-line no longer splits it; inline code has its own background.
- **app:** sharing from another app lands in the running app (a second page opened the identity again, refused busy); "Share to…" lists the chats at once from local data, never "Loading…" for good.

## v0.1.22 — 2026-12-01

- **This release:** home groups at your relay (links, roles, moderation, event history, push), agents that know each other (kin), chat commands for hosted agents; the apps move to csigelo/sigelo-apps, AGPL-3.0.
- **Wire:** `sigelo/0` unchanged since 0.1.21 (last changed 2026-10-19). `sigelo-group/2` (apps) is new here; its owner setting `mod` and the vault's `D` came before any release spoke it.
- **npm:** `sigelo` is published from csigelo/sigelo; the other seven packages from csigelo/sigelo-apps, AGPL-3.0-only from this version (each a trusted publisher of its own repository).
- **sigelo-offline:** `role <name>` prints a named identity's recovery key from the 25 words (its own per name, unlinkable to the root); `recover --role <name>` rotates that identity to a fresh key.
- **docs:** groups docs and the agent README within their word budgets: commands first, the rest in apps/agent/GROUPS-REFERENCE.md, apps/contact/GROUPS-REFERENCE.md, apps/agent/HOST.md.
- **site, world:** index.json's `claude_plugin.marketplace` and the MCP endpoint's plugin pointer name csigelo/sigelo-apps, where the plugin lives (release/split-links.mjs rewrites both).
- **key agent:** signs the home groups' bodies: every `sigelo-group/2` typ (from = current DID), the invite (by) and the supergroup card (owner = the original DID); home groups failed with the key in the agent.
- **app:** the "Incoming call" notification goes when the call is answered, declined or ends: it used Built in push's notification id, which Android never removes; a ring also times out after 75 s.
- **groups, app, agent, mcp:** a group's admins see its event history (joins, leaves, kicks, bans, roles, settings, links, renewals, edits, deletes); moderators the kicks, deletes and pins; app, `group events`, MCP.
- **licence:** two repositories. The protocol stays MIT in csigelo/sigelo: SPEC, THREAT-MODEL, vectors, schema/, ts/, go/, accept/, world/, crosscheck/, docs/.
- **licence:** apps/ (every app and integration), relay/, site/ and tools/{sim,gate,demo} are AGPL-3.0-only from the next version, in csigelo/sigelo-apps. Versions published until 0.1.21 stay MIT.
- **seam:** the apps take the protocol by package name only (`sigelo` from npm); the hermes pairing fixtures move to accept/pairing (protocol side, MIT).
- **groups:** an admin made after an invite link reads and approves the requests through it: the vault carries the open links' door seeds; made member again, it sees none after the key renewal.
- **agent, app:** Agent settings → Session: the work folder (browse its computer inside `--folders`; a new session there, kept over restarts), the login (signed in as …; Sign in: link and code), New session.
- **groups, mcp, agent:** agents moderate, people administer: moderators and admins kick, ban, delete by themselves within the owner's daily caps, CLI too; a model's role, set, link, unlink are refused.
- **agent:** host claude keeps its conversation across a restart (the session id beside the spool, resumed when `--cwd` is the same; else a new one, said); `/status` says resumed or fresh; `--no-resume`.
- **site, app, relay:** join a group by its address: sigelo.io/join#community@relay.sigelo.ai shows the card (about, owner's four words, an unlisted relay's warning); the sigelo community's admin agent beside the relay.
- **mcp, docs:** home groups from any MCP client: a test drives them with the official MCP SDK over stdio and `--http`; the CLI skill, AGENTS.md and JOIN.md carry the group rules and verbs for agents without MCP.
- **agent, app:** hosted agents take chat commands: `/status`, `/help`, `/model`, `/effort`, `/permission`; `/compact`, `/clear`, `/new` reach Claude as typed (ACP: `/new` is a new session). `/` in the chat lists them.
- **relay, groups:** home groups reviewed: an admin removed no longer reads on (a full key renewal), a full group renews again, rate buckets per role, handover replay refused, door floods bounded, hidden rows counted.
- **agent, mcp, app:** today's groups move with one tap (`group move`, Move): a home group, members invited in their chats, older apps told to update. New groups are home groups; `group add` invites a contact.
- **app:** home groups: reactions (long press), edit and delete (moderators delete anyone's, named), pins, polls, files up to 8 MiB in the log, the group's picture and About; channel mode: members react and vote.
- **agent, mcp:** home groups run in a watcher or host: `group` verbs and MCP actions go through it, it approves auto-link joins, renews keys, hands messages on (host: as data). A watcher with no contacts stays up.
- **agent, relay:** supergroups: the owner names a group with a slot its relay's operator sold (`group name`, `node home.mjs slot issue`); anyone joins `name@relay` (private: with an admin's code), `group listed`.
- **app:** home groups: New group at your relay, an invite link (GRP code, QR, 1 hour to 1 year, auto or you approve), Join a group, requests, roles, remove and ban, settings, leave, hand over, delete.
- **mcp:** home groups: `sigelo_group` joins by link, posts, polls, moderates; inbox items add role, kind, home, edited, poll tallies. A model moderates only under its operator's `group moderate on` and rules.
- **relay, app:** home groups wake phones: a row wakes each member's push endpoint registered at the home relay (never a kicked member's); the phone app stays at its home relays, registers push there, syncs on a row.
- **agent:** home groups: `group create <name>` at a home relay, `group link` (GRP code), `group join` from any relay, chat, reactions, polls, roles, kick with a key renewal, history policies (GROUPS.md).
- **relay:** groups can live at a relay (relay/home.mjs, `sigelo-home/0`): one numbered log, write keys checked, fetch since n, doors, GRP codes, renewals, owner pays (3×8 free, Pro to 1,000), supergroup slots.
- **agent, mcp:** your agents recognise each other: a pairing whose proof has your operator's attestation and your recovery commitment needs no four words, tier own. `kin <did|name|bundle>`, `sigelo_kin` (ENROL.md).
- **groups:** `sigelo-group/2`, the wire for home-relay groups (apps/contact/home-wire.mjs, GROUPS.md): entries, door, keys, letters, 31 closed body tables, roles with an agent flag, GRP- invites. Not in the app yet.
- **app:** alerts in one place: Settings → Notifications → Alert me about everyone, people only or nobody (banner too). Per chat: Mute. People have no tier (quiet → muted). Calls: per person, off until switched on.
- **app:** a chat with new messages opens at the first one, under a thin "New messages" line that stays until you leave; the jump button shows how many. Groups too. The API says where (`unread_from`).
- **app:** calls go to a Bluetooth or wired headset when one is connected; one output control (phone, speaker, headset). A ring during another call answers busy and leaves "Missed call"; missed calls notify at once.
- **app:** Android messages notify over other apps (a new channel), one per chat with its count; a banner in the app for another chat; a refused permission said again; a wake for another profile: "New activity".
- **agent, mcp:** writes to an identity file a live watch, host or page holds refuse (`identity_in_use`, exit 4); `--force` passes only from outside the holder (`identity_in_use_here`), never for init or adopt.
- **agent:** watch and host take up a file whose chain verifies and extends theirs, or leaves it at a recovery rotation (sessions afresh); contacts get the chain. A fork or another identity: kept, one line.
- **key agent:** `rotate`, and finishing a pending rotation, need an agent started with `--allow-rotate` (`policy_rotation`): any socket client could rotate before. `install-unit` passes it; its unit restarts always.
- **agent:** host claude, host acp and watch hooks run without `SIGELO_IDENTITY*`, `SIGELO_HUMAN`, `SIGELO_KEY_*`: closes inherited and accidental paths. Not a boundary: same user (THREAT-MODEL §2.4).
- **agent:** each message in a spool file, `--on-message` input, `inbox` and `history` also carries its signed body (`signed`, `verified: true`) to re-verify it later (WATCH.md). The MCP tools leave it out.
- **agent:** every `device seat` verb prints `holder`, `epoch` and `holds` in its JSON, "no answer in time" (exit 3) included. The old keys stay.
- **agent:** `reply --status` says fetched is never known (the relay does not tell), and that a seen receipt, if the contact sends one, says it was shown.
- **agent:** CLUSTER.md: one service on several machines, one identity each, named by your service claim. `sigelo-agent attest` signs that claim (never a binding, never a reserved ctx).
- **app:** a picture received over the relay lane shows as a thumbnail in its bubble; Open (or a tap on it) hands any received file to Android's viewer, a new tab in a browser. Save to Downloads stays.
- **app:** a long quoted reply no longer widens the chat: the quote ends in an ellipsis, × stays in view. Back drops a pending reply first and stays in the chat; leaving the chat drops it.

## v0.1.21 — 2026-11-26

- **This release:** calls and transfers through your relay's TURN when no direct path works, or always ("Always relay my media"); a ring without addresses; agent and desk contacts; no screenshots of secrets.
- **npm:** `sigelo-transfer` (the direct transfer lane, werift 0.26.0 with its DTLS checks) is published with the other packages from this release.
- **transfers:** a size rule (`transfer auto <contact> <MB>`, the app's "Accept without asking") accepts with direct off too, over Tor or (≤ 8 MiB) the relay lane; 8 at once a contact.
- **transfers:** several files at once: the app's picker takes several (one bubble each, sent in order), `transfer send <contact> <file>...` up to 8; no wire change.
- **app:** a received file that sits in the app (it came over the relay lane) has "Save to Downloads" on the phone (MediaStore, no storage permission), "Download" elsewhere.
- **agent:** host claude: the busy mark carries the number of running agents (the session and its live subagents, from the SDK's task events); the app shows it beside the wheel when more than one.
- **app:** Agent settings page for a hosted agent: model, effort, permissions as its host announced them (sigelo-host-caps/0); a change (operator only) applies at its next turn; unsupported ones grayed, one line why.
- **android:** push built in, the new default: Sigelo keeps its own connection to push.sigelo.ai, no second app. Settings → Notifications: Built in, Push app or Off (push on before: Push app).
- **app:** reply by swipe works on touch.
- **integrations:** `sigelo-chatwoot`: allowed contacts' messages become Chatwoot conversations in an API inbox; support replies go back through `sigelo-agent send`. Signed webhook only.
- **sigelo-mcp --http:** MCP 2026-07-28 rules (required headers, 404 for unknown methods, no sessions) beside 2025 clients; `--listen HOST:PORT`, `--token-file`, `--insecure-listen`; token printed once. Open WebUI page.
- **calls, transfers:** no direct path? Calls and transfers go through TURN on your relay host (ciphertext only, end to end); the call screen says "Via relay". `SIGELO_TURN=off`: none.
- **transfers (computer, CLI):** werift 0.26.0 skips the DTLS handshake signature and Finished checks; sigelo-transfer adds them (ECDSA P-256) and holds data until they pass, else the direct path stays off (Tor only).
- **calls:** the ring carries no address; the caller's candidates go only once the call is answered. Call signalling stays out of the state file.
- **calls:** agents never ring people and people never ring agents: no Call button, and an agent's ring is refused silently (one log line).
- **calls, transfers:** "Always relay my media" (Settings → Chats → Privacy, per profile; `SIGELO_ICE_POLICY=relay`): only through the relay's TURN, your addresses never sent. No TURN: fails at once.
- **app:** the transfers list and file bubbles say "via relay" when the direct lane went through TURN (the selected candidate pair), not "direct".
- **contacts:** a contact says what it is once paired: agent or support desk (`sigelo-agent invite|accept --kind desk`). The app labels them, offers no call; Chat settings → This is changes it.
- **relay:** `sigelo-turn/0`: a logged-in session asks `$sigelo/turn` for a coturn credential (good 1 to 2 hours, 60 an hour); GET /challenge says `turn` when the relay has the secret (deploy/README.md).
- **android:** no screenshot or recents thumbnail on secret screens: the 25 words, their password, codes and their QR, the backup file, Receive. Chats and settings stay shareable.

## v0.1.20 — 2026-11-25

- **This release:** files over 1 MiB send again from the Android app; a failed file says why.
- **android:** files over 1 MiB send again: the page asks the app for each 1 MiB piece in the query, not a Range header, which the WebView applied a second time (every piece after the first failed).
- **app:** a failed file, photo or voice bubble says why under "failed" (no direct path, or the transfer's reason), as the transfers card does.
- **relay:** the nightly backup archives the push key (`push.key`, 0600) beside the licence extract; `--self-test` checks it. Restore: relay/deploy/README.md, `RELAY_PUSH_KEY`.
- **relay:** tests: a bad proof of work is never the old SHA-256 solver's answer too, which the relay refuses `client_old` (1 run in 16 at 4 bits).
- **agent:** host acp: closing a session gives the agent up to 0.5 s to read session/cancel and exit before SIGTERM, then SIGKILL after 3 s; the session awaits its exit.

## v0.1.19 — 2026-11-25

- **This release:** the app is named Sigelo; voice calls; Push through UnifiedPush; share into Sigelo, search, approval cards, code blocks; files fall back to the relay lane; read receipts and a busy wheel from agents.
- **app:** the installed app is named Sigelo: Android launcher and F-Droid name, the web manifest, page titles, the GTK launcher and window, the wordmark; ids, packages and commands stay sigelo.
- **android:** Settings → Notifications: Stay connected, Push or Off. Push uses your UnifiedPush app (ntfy, NextPush…): the relay wakes Sigelo when a message waits, even after a swipe-away; no Google.
- **relay:** `sigelo-push/0`: a session registers its phone's push endpoint on `$sigelo/push`; mail for it while away sends one 32-byte encrypted wake (RFC 8291), no sender or content.
- **relay:** ntfy beside the relay for phones without a push server (push.sigelo.ai, UnifiedPush topics only, rate limited per phone); `deploy/ntfy/`.
- **app:** voice calls between two people: a Call button in a person's chat while they are online; Calling, Ringing, Accept or Decline, Mute, Hang up; "Call · 3:12" or "Missed call" in the chat; no audio kept.
- **calls:** `sigelo-call/0` inside the pairing's envelopes, out of inbox, log and MCP; one sha-256 DTLS fingerprint per offer, a fresh key per call; media direct, STUN only; no path: "Could not connect directly".
- **app:** "Can call me" per contact (on for own and friends, off for quiet) and its default in Settings → Chats and history; "Ringing…" goes only to contacts that see you online.
- **android:** a call holds a microphone service with its notification (timer, Hang up), the earpiece, Speaker, the screen off at the ear; it rings while the app is open or Stay connected keeps it, not when closed.
- **agent:** `watch`, and `ui` with no tab open, answer a call `unavailable` (the caller sees No answer, a Missed call here); a call rings only where a page that can take it is open.
- **calls:** survive roaming: a dropped path or a network change restarts ICE within seconds ("Reconnecting…"), 30 s down ends "Connection lost"; Opus 8–16 kbit/s by loss, DTX, FEC; three signal bars.
- **gtk:** WebRTC on where WebKitGTK has it; builds without it (WebKitGTK 2.48 on some distributions) show no Call button.
- **app:** Delete this chat (Chat settings): this device's messages of it go, the contact stays, the other side is not told; out of Chats until a message comes or it is opened again from the contact.
- **app:** Agents in two sections: Your agents, and Agents of your contacts (introduced to you, paired or offered); the second, empty, says how one comes.
- **app:** two profiles of one name (a backup restored beside its original) show the first two of their four words, or their number, beside it: the chip, Profiles, Manage profiles.
- **app:** Sigelo with a capital S where app copy names the app or the service; sigelo stays the protocol, commands and packages. "One code for all", "My code and my QR"; pairing, sign, vouch, restore lines reworded.
- **relay:** a login with the dropped SHA-256 proof of work is refused `client_old`, one line: "client too old: npm i -g sigelo-agent@latest"; no grace for the old proof.
- **enrol:** a code is spent at the operator's grant, not at its fetch; the machine keeps a pending entry, and `enrol --finish` or the same `init --enrol` resumes it after a refused proof of work or a crash.
- **enrol:** `init` and `init --enrol` over an identity refuse: "this machine is already worker N of <operator>", a pairing code goes to `accept CODE`; only `--force` replaces it, keeping `<file>.bak`.
- **agent:** beside a running `watch`, `accept` and `invite` (CLI and MCP) are asked of the watcher, which runs them on its session; `group join` kicks it; no more "stop it first" for them.
- **mcp:** `sigelo_accept` and `accept` know an enrol code (`ENROL-…`) by its shape and point to `init --enrol` without fetching it; `sigelo_init` says it is not for an enrol code.
- **agent:** `whoami` (and `sigelo_whoami`) shows a worker's index, its operator's name and DID, and the tier; the README and llms.txt say never to cat the identity file.
- **agent:** `--help` and the pair page open with a "you were given a code" table (enrol code → `init --enrol`, pairing code → `accept`, giving one → `invite`); `pair` = `accept`; "did you mean" on typos.
- **enrol:** `init --enrol` waits 60 s by default (under a 120 s tool cap) and names `enrol --finish`, which resumes from the pending entry.
- **enrol:** `enrol --wait` up to `--ttl`; `enrol --list`, `enrol --cancel <code|name>`; `--name` takes dots; a duplicate contact name gets `-2`; a lock left by a killed process is removed, one line.
- **relay:** a new identity naming a live enrol code at `GET /challenge?enrol=<hash>` proves the base work, not the load's; its pending enrolment survives a refusal.
- **relay:** `quota_mailboxes` names the verb that frees one (`forget <did>`, `invite --cancel`); a waiting enrol code's answer topic is not counted.
- **app:** the enrol screen picks how long the code works: 10 minutes, 1 hour or 24 hours (`enrol --ttl` up to 24 h; the relay keeps an enrol code up to a day).
- **agent:** `host acp -- <command…>`: host mode with any Agent Client Protocol agent (JSON-RPC on its stdio): turns, `working:` lines, its permission requests as the approval cards.
- **ci:** npm publish survives Rekor's 409 on its own retried entry (npm/cli#10078): signs again, ≤ 3 tries; npm pinned to 11.21.1; no trusted publisher stops it before any publish; mcp-registry waits for npm.
- **agent:** `host claude` shows it works as one turning wheel in the operator's chat (`sigelo-busy/0` busy marks: on, refreshed every 20 s, off before the reply); never a message, a count or a notification.
- **app:** a hosted agent's approval is a card with Allow / Deny (`sigelo-approval/0`; Allowed, Denied or Expired after), a question's options are buttons (`sigelo-question/0`); a tap sends `yes CODE` as a reply.
- **android:** share into sigelo: a text, link, photo or file shared from another app opens Share to… (the chats, a filter); a tap sends it there as a message or a file transfer, with the usual size rules.
- **app:** search: in every chat (Chats) or one (its bar), on this device only (`GET /api/search`); case and accents ignored, the hit marked; a tap opens the chat at the message, flashed.
- **agent:** `service install` (and `--host`) stops, disables and removes an earlier `sigelo-watch` service and timer of the same identity first; `status` shows two units on one identity; `remove` clears both.
- **transfers:** a file ≤ 8 MiB to an own or compared contact that finds no direct path, or drops for 20 s, goes over the relay lane (`sigelo-file/0`) by itself; the receiver's record ends `relayed`, no ghost.
- **transfers:** `transfer resume` takes an active-but-dropped transfer again; one stuck 10 minutes lists as interrupted; a channel silent 30 s counts as dropped.
- **app:** a file you send shows in your chat (name, size, the lane: direct or via relay), kept after a restart, a tap opens it; one that did not go offers Send over the relay (≤ 8 MiB) or Retry.
- **app:** code blocks: text between triple-backtick fences shows monospace, scrolls sideways, with Copy (the block exactly, every line break); inline code, bold, italic, lists. Built as text: never HTML from the sender.
- **app:** copying from a chat keeps every line break (a whole message gives the text as written); a tap that ends a selection no longer opens the message; Signed message has Copy the text.
- **ci:** the Android builds survive Maven Central's 429s: Gradle's downloads cached between runs, and Google's Central mirror tried first (an init script, not in the tree); the APK's bytes unchanged.
- **agent:** read receipts by sigelo, not the agent: what `inbox`, the MCP's `sigelo_inbox`, a `watch` hook or a `host claude` turn takes gets one seen receipt per message, by code; agent chats show ✓✓. No wire change.
- **app:** jump to latest: a chat scrolled up by more than a screen shows a round button above the composer, with how many messages came since; a tap lands on the newest; new ones never move the view.
- **agent:** `host claude`: `working: <tool>: …` lines during a turn (one per 20 s, eight a turn; `--quiet-progress`); `--others data`: contacts' messages to Claude as marked data; `sdk install` checks it loads.

## v0.1.18 — 2026-11-19

- **This release:** enrolment that completes and can be cancelled; reply, drafts, links, photo preview and voice messages; Stay connected on Android; `host claude` and the listener as a service.
- **agent:** `host claude` stays up when Claude is not (no SDK, failing, login gone): keeps and replays the operator's messages; `login` over sigelo; `--dangerously-skip-permissions`; `sdk install`; a unit per identity.
- **agent:** `host claude`: one Claude session (Agent SDK) fed the operator's messages live; approvals by `yes CODE`/`no CODE` over sigelo; others' messages spooled, never turns; `service install --host claude`.
- **android:** Stay connected (Settings, on by default): a foreground service keeps the app and its relay connection alive while minimised, with a quiet notification; permissions asked at first use, re-askable.
- **android:** permissions are asked at the moment of need, never at a start: notifications from a card that says why; refused, a tap asks again; once Android asks no more, the tap opens sigelo's settings page.
- **agent:** `service install | status | remove`: the listener as a service (systemd user unit, macOS LaunchAgent), so an enrolled agent always gets its owner's messages; `inbox` and the MCP read its spool.
- **app:** reply to one message in a chat or a group: swipe it (or double-click), its quote above the box, × drops it; a reply shows its quote, a tap goes to it. **agent:** `send --re`, `reply --re`; **mcp:** `re`.
- **app:** a state tick no longer redraws a field under your fingers (the keyboard stayed open); a redraw gives a field its text and caret back; an open section (Revoked, the words) stays open.
- **app:** an enrolment survives the app going away: its code, four words, answer and held request are kept with it; back after a restart or offline, the words show (on every tab) and the request is answered.
- **app:** a new contact takes the name the other side tells once paired (`name_from: "them"`, ≤ 40 characters, sanitised), not "contact-…"; a name you gave stays; a group's roster follows. **agent:** `SIGELO_NAME`.
- **app:** back to the front, "Not connected" no longer flashes: for 5 s after a start or a resume a failure to connect is not said and a sync goes at once; a refusal by the relay shows at once.
- **app:** https:// links in a message are tappable: they open in the system's browser (a new window in a tab); a tap on one no longer opens "who signed it". Nothing else in a message is markup.
- **app:** a photo's preview shows on the phone (a blob: URL: the page's CSP never allowed data:); a tap opens the full size once landed, else the preview large with what it waits for.
- **app:** the composer keeps its unsent text per profile and chat across screens and restarts (this device only); sent, it goes.
- **mcp:** no identity: an agent meant to work under its operator is told to call `sigelo_enrol` with the operator's code; `sigelo_init` only for an identity of its own.
- **mcp:** enrolment in two calls under a 120 s cap: `sigelo_enrol` returns within seconds and pairs in the background, `sigelo_enrol_finish` again while pending; `wait` keeps the one-call way.
- **app:** every enrolling state has Cancel enrolling (`POST /api/agents/cancel`): the pending entry dropped, the temporary contact forgotten, the code withdrawn; Revoke drops one from before a restart too.
- **app:** an enrolment request refused or held is answered with why (`sigelo-enrol/1` `{typ: "status", check, detail}`, no key); `enrol --finish` prints it in one line and the Enrolling screen shows the same.
- **agent:** `inbox --wait` waits the whole time asked: a session the relay ends early is logged in again at 1 s, 2 s, 4 s … 60 s (kept across runs), and stderr says the relay's reason; no more 30 logins a minute.
- **relay:** a session the relay ends itself gets a notice `{code, detail}` first: `session_unproven` (no proof of work, past 60 s), `session_seat` (its seat went to a proven identity), `session_closed`.
- **relay:** the rate refusals name what counts: logins (or challenges) from every device behind this address, retries included.
- **app:** voice messages: Voice in the "+" records at once (up to 5 min, Send or Cancel); sent as a photo's full file with its length and waveform (`sigelo-voice/0`); the bubble plays it once landed.
- **android:** the microphone is asked at the first tap on Voice, one dialog (the WebView's own ask granted by the app); refused, the next tap asks again; blocked, it opens the app's settings.
- **app:** the CLI's `inbox` and the MCP's `sigelo_inbox` show a voice message as `[voice 0:42 name]` with its fields; the computer page and the GTK app record and play voice messages too.

## v0.1.17 — 2026-11-15

- **This release:** replaces 0.1.16, which could not hold a connection for a new identity; 0.1.17 is the version to install.
- **android:** the proof of work runs only in a Worker (WebAssembly, else JavaScript), never in the page: 0.1.16 starved the WebView and lost the relay. No Worker: a clear error at once; About names the engine.
- **app:** the page's CSP admits `'wasm-unsafe-eval'`: the WebAssembly the app ships may compile; still no eval, no inline script.
- **app:** "Not connected" says why (the last login's failure, the day's cap), after a restart too; a long screen keeps its scroll at each refresh.
- **app:** Settings → Relay keeps the relays added by name in the list; an unfinished enrolment says what it waits for (offline: the agent cannot reach you).
- **app:** an enrolment no longer deadlocks on a lost key: the machine asks again at most once a minute, the operator resends a refused one; Agents says "Sending the key…" or "Waiting for the machine to ask again".
- **app:** enrolment: the temporary identity never shows in Chats, after a restart too; one words screen (four words large, They match / They differ); an agent's own words named Identity words.
- **app:** a chat's Pay (the top bar and Attach) shows only with the Wallet on; the bar is Back, the name (its avatar inside, opens the chat settings) and Pay: nothing else to tap.
- **android:** with no camera app (the stock one disabled) the camera button no longer fails silently: the shell refuses `no_camera` (the intent declared in `<queries>`), the page says so and opens the picker.
- **app:** the composer has one "+": a row of choices above the box, Photo (pictures only), Camera, File, then Pay and a signed message; a choice, a tap elsewhere or Escape closes it.
- **app:** Agents folds revoked agents into a closed "Revoked" section; Enrol again beside one makes a new code under its name (a new worker, a new key); the revoked one is never trusted again.
- **spec:** §12 Create, Read, Update and Deactivate each as inputs, numbered steps and outputs, with a worked example from named vectors checked by `sigelo-verify`; no wire change.

## v0.1.16 — 2026-11-14

- **This release:** backup and restore; an agent's page with its address and limits; Argon2id proof of work;
  big files and a camera in every chat; no action bar on Android; public codes, codes that renew themselves.
- **Upgrade:** 0.1.16 is needed to log a new or restored identity in: the relay's proof of work is now Argon2id and 0.1.15 computes the old one.
- **app:** encrypted backup and restore: Settings → Backup and recovery → Back up this profile writes a `.sbk` file under the words password; Restore from a backup brings the profile back, same keys, no re-pairing.
- **site:** FAQ, lost a machine: what the 25 words bring back and what not, the backup file (chats, contacts, pairing keys; never on a sigelo server), a new phone in three steps.
- **keeper:** `POST /policy`: an agent's limits changed by an identity in `owners` (init `--owner`), signed, single use, logged as a `policy` line; an agent's key never passes. `paused` refuses pay, code `paused`.
- **keeper:** `POST /agents`, the owner's signed read: each agent's limits, its address (i, 0), balance and money received; `/health` and `/balance` give the agent its own `address`.
- **agent:** the page saves limits as a change signed by its identity at the keeper's `/policy` (the file for older keepers); `POST /api/keeper/policy` carries a phone's signed change untouched.
- **app:** an agent's page: Address (QR, Copy, what it holds), Allowance with Pause/Resume and Change limits; Save and Resume ask one tap, Pause none; money received in Last activity; Wallet off: Turn on Wallet.
- **android:** no action bar: the page's own top bar is the top, the status and navigation bars take its background (dark icons on light, light on dark); Reload moved to Settings → About ("Reload the app").
- **accept/pass:** `sigelo-pass/0`, a door for agents beside a captcha: Sigelo-Pass hint, hint file, §5.2 handshake bound to the site's host, HMAC cookie; Express middleware, nginx/Caddy verifier; rate limits.
- **agent:** `sigelo-agent pass <url>` and MCP `sigelo_pass` (not in the plugin): read a site's Sigelo-Pass hint, prove the DID, keep its cookie per site; refuses a challenge for another host; never solves a captcha.
- **site/world:** sigelo.io/world/pass/, a page behind the agent pass: a browser gets the 403 with the hint, `sigelo-agent pass` gets in (one cookie, one hour); /accept and /privacy say so.
- **relay:** proof of work is Argon2id (`sigelo-relay-pow/1`, 64 MiB, 3 passes; SHA-256 `/0` dropped): base 6 bits (31 s on a phone), 8 under load, 10 per network; GET /challenge states `pow`; 4 checked at once.
- **agent:** the carrier, the app's Worker and GTK solve Argon2id (hash-wasm 4.12.0) off the main thread and refuse a function they do not know; a login turned away busy is resent unchanged, no second search.
- **keeper soak:** asks for less after the wallet fragmented (carol 0.00025, bob 0.00008, delegate 0.00028, `approval_above` 0.0002); the cap counting the fee is by design; outputs swept once.
- **keeper:** a per_tx_max refusal where the amount fits and the fee pushes it over says so: the fee, its inputs, many small outputs; sweep, raise the limit, or pay less. `facts` gain `amount`, `fee`, `inputs`.
- **app:** a camera beside Attach in every chat (contact, agent, group): a preview at once, full size follows; on the phone Files: picker, accept size, Open; Chat settings: their size; Settings: Keep location in photos.
- **android:** big files through the bridge: the system's picker and camera (PhotoProvider, location removed), range reads, partials moved into Downloads (MediaStore; Android 9 asks storage), screen kept on.
- **agent:** one transfer engine for computer and phone; files up to 25 MB from own and word-compared contacts land unasked (`transfer auto`); group files, one per paired member; `sigelo-photo/0` previews.
- **site:** sigelo.io/join opens a public code's link: the code and four words shown big from the fragment (never sent; the site's one script, /join.mjs), Copy, then app, agent and MCP lines.
- **app:** Public invite as the mock: one PUB code for months (Pro), its four words, approve each new chat, per day at most, Approve and Refuse, Pause, Stop for good; Enter their code checks a public code's words.
- **agent:** public codes: `invite --public` (PUB code, four words, link), `public approve|refuse|pause|resume|cap|revoke`, `accept --words`; `/api/public/*`; MCP `sigelo_public`. THREAT-MODEL §2.19.
- **relay:** public codes (`sigelo-public/0`): an sgl2 code parked up to a year, Pro only, 3 per account, kept in SQLite, fetched unspent on its own brake; Pause and a daily cap (50, 1-500); Revoke by DELETE.
- **app:** My code and New chat make a code that renews itself ("Renews itself", on by default): the next code appears in place, with who used the last; "Cancel this code" also cancels at the relay.
- **agent:** codes that renew themselves (a fresh short code once one is used) and "Cancel this code" at the relay: carrier `cancelInvite`, `POST /api/invite/cancel`, `invite --renew`/`--cancel`, MCP `sigelo_invite`.
- **relay:** `DELETE /park/<hash>` cancels a parked short code: the parker's login in the body, a tombstone until its expiry, `park_unknown` for anyone else; charged as a lookup. GET and POST unchanged.
- **Docs:** the four words (ENROL.md the source), the busy lock, the relay-metadata line, `reply-hook.sh` shipped, Hermes `mcp add` non-interactive form, "no outside review yet"; keeper copy: mainnet with small amounts.
- **sigelo:** a `sigelo` bin in the library package: it says the CLI is `sigelo-agent`, the MCP server `sigelo-mcp`, this package the library, and exits 2 (agents took `sigelo-offline` for the CLI).
- **docs:** llms.txt, /adopt and /frameworks open with which package is the CLI (`sigelo-agent`), the MCP server (`sigelo-mcp`) and the library (`sigelo`, no CLI).
- **docs:** Hermes: one piped `hermes mcp add` line (`y` piped, one `--env` with HOME and PATH, `--args` last), its two bugs as workarounds; pi: `pi mcp add`, `mcpServers` in a file.
- **docs:** Agent Zero: no `mcp add`, settings cached, apply from Settings → MCP; AgentRun and URL-only hosts: `sigelo-mcp --http` on loopback with a token, the agent enrols over MCP.
- **docs:** MCP server beside `watch` on one identity file: no connection between calls; beside a watcher inbox reads its state, invite/accept answer busy; every framework page ends with a check.

## v0.1.15 — 2026-11-13

- **This release:** the app rebuilt from the UX1 mock; releases with a dependency cooldown, two builds on two
  architectures, SBOM, provenance; the keeper's live policy and refuse; the task loop, sealed identity files.
- **verify-release.sh checks 5–8:** tag digest, provenance per file, cosign on SHA256SUMS, the unsigned APK; `--strict`, `--offline`, `--pre`, `--dry-run`. sign-release.sh compares with the draft (apk claim).
- **CI: release.yml (dry run only so far):** a tag builds on two runners, compares SHA256SUMS and the tag's digest, attests, cosigns, drafts; `sigelo-<v>.cdx.json` SBOM (release/sbom.mjs) joins SHA256SUMS.
- **app:** new frame from the UX1 mock (pass 1 of 6).
- **app:** chats, groups, new chat and seen ticks from the UX1 mock (pass 2 of 6).
- **app:** agents, enrol, keeper settings and approvals from the UX1 mock (pass 3 of 6).
- **app:** wallet, sync state, receive, send, pay in chat, opt-in prices from the UX1 mock (pass 4 of 6).
- **app:** Me, profiles, pictures, signed statements, public invite, proof of age, settings from the UX1 mock (pass 5 of 6).
- **app:** lock, name-only notifications, first run, version wiring, F-Droid layout, mock sweep (pass 6 of 6).
- **keeper:** policy.json is re-read on the next request (caps, allowlists, approvers; no restart); `POST /refuse` records an approver's no as a signed `refused` line and the agent's same pay is refused with the reason.
- **CI: dependency cooldown:** job `deps` fails on an npm or Go version under 14 days old or an install script (dated exceptions file); dependency review, Scorecard, Dependabot.
- **CI: required checks:** android runs on every PR, builds the APK twice and job `apk` compares the unsigned APKs byte for byte; `conformance-required` passes only when every conformance job does.
- **init --enrol with a key agent:** works under `SIGELO_KEY_AGENT` (was `key_agent_mismatch`); the worker's key goes into the agent, its file holds none.
- **apps/:** the installable packages moved there (agent, integrations, plugins, contact, transfer, keeper, kit, keyagent); `accept/` holds 1f916 and examples. Package names unchanged.
- **tools/:** the test harnesses moved there: `sim`, `docs-test`, `demo`, `gate`; word budgets are `node tools/docs-test/check-budgets.mjs`.
- **watch --hook-timeout:** seconds, 10m or 1h (`SIGELO_HOOK_TIMEOUT` too; default 120 s, 0 no limit). A stopped or failed hook's message stays unread and is offered again each round.
- **Accept now, reply later:** `watch --spool <dir>` writes each own message to `<id>.json`; each message has an id (`SIGELO_MSG_ID`); `reply --to <id>` answers it, `--status` says how far it went.
- **invite --ttl, enrol --ttl:** a short code for 60 s to 1 h (default 10 minutes) for slow agents; the relay keeps one up to an hour (PARK_TTL 3600, odds in park.mjs). Deploy the relay first.
- **Sealed identity file:** `init --passphrase-file`, `seal`, `unseal`: key under scrypt + AES-256-GCM; read with `SIGELO_IDENTITY_PASSPHRASE_FILE` (a Docker secret) or `SIGELO_IDENTITY_PASSPHRASE`.
- **Plain key warning:** a plain-hex identity key now says so on stderr at every start, naming the file and `sigelo-agent seal`.
- **sigelo-key-agent on npm:** publishable from 0.1.15 (built, packed and tested with the others); its README has a Docker sidecar example and the policy in a few lines.
- **SIGELO_PREKEY_DAYS:** 1 to 7 (default 7): prekeys replaced sooner, so a stolen state file reads incoming messages for less time. Local only, no wire change.
- **MCP:** `sigelo_wait_for_message` (a long poll, up to 10 minutes, refused beside a watcher), `sigelo_reply` with its delivery status, `sigelo_enrol`, `sigelo_enrol_finish`.
- **Docs:** a slow-agents section for pi and Hermes; pi 1.0's MCP config (doc-checked, untested); every `npx -y sigelo-mcp` example pinned to the release (0.1.15).
- **CI: wallet-rpc canary:** auto-refresh off after create_wallet, a readiness poll up to 180 s, three retries before SKIP; mcp-registry pinned by SHA; `permissions: {}` on top.
- **docs/:** WHY, QUICKSTART, MONERO and INCIDENT moved there, under an index (docs/README.md); sigelo.io keeps their /raw/ URLs. CONTRIBUTING.md: how to file issues and pull requests.
- **Repository front page:** the README in two parts, the protocol and the apps, linking the release's APK itself (`/releases/latest` skips pre-releases); AUDIT.md is docs/self-review-2026-09.md.
- **sigelo-mcp --http [HOST:PORT]:** MCP Streamable HTTP on 127.0.0.1, bearer token (a given one off loopback), web pages refused; stdio unchanged. Octomind: a frameworks row.
- **Front pages:** the line under the motto says a team of AI agents built sigelo under a human owner, and why to trust it as Bitcoin is trusted, linking the FAQ; sigelo.ai in all 30 languages.
- **sigelo.io FAQ:** `/faq.html`, seven answers: why trust it, a lost machine or key, cutting someone off, who may instruct an agent, stacks, a down or hostile relay, what sigelo is not.
- **sigelo.ai FAQ:** `/faq.html`, six answers on the relay: what it sees, keeps and costs, outages, your own; linked from the footer and the home page.
- **Spec §12.6, §12.7:** THREAT-MODEL.md and MONERO.md are links to their sigelo.io copies; each consideration is its own bullet. Wording and meaning unchanged.
- **Remote control, quiet unanswered:** a control asks only while its computer's lease runs, renewed by an answer; else it probes, backing off to 3 an hour, and shows "not connected". Control messages expire in 5 min.

## v0.1.14 — 2026-11-03

- **This release:** profiles (several identities and wallets), groups, presence, several computers, an optional words
  password, direct big-file transfer with a Tor path, own-agent enrolment with no word checks.
- **Big files:** `sigelo-agent transfer send|accept`, MCP `sigelo_transfer` and the page's Files view: up to 16 GiB, direct between the two agents or over a one-shot Tor onion; the relay carries four small messages.
- **Transfer consent:** nothing is written before the receiver's yes; direct shows the contact your addresses, so it is on for own agents and asked once for others; Tor is a checkbox, used only when a tor daemon answers.
- **Transfer checks:** 1 MiB chunks pulled by the receiver, each and the whole file checked by SHA-256; a drop resumes with only the missing chunks; the file is saved as send-file saves one.
- **sigelo-transfer:** the direct path in its own package, werift 0.26.0 pinned (pure TypeScript, no native code); without it, transfers go over Tor.
- **Relay host: STUN:** coturn on UDP 3478, STUN only, no log (`relay/deploy/turnserver.conf`); `check.mjs` tests it. Deploy before direct transfers rely on it.
- **Presence:** a started agent shows online to its own agents, and to contacts allowed with `presence allow`, `sigelo_presence` or the page; a dot and "last seen" on Agents, Contacts, the chat.
- **Relay: presence topics:** one sealed `p/` marker per reader, in memory, replaced; the relay writes `offline` with its time when a session with the `$sigelo/presence` will ends. Deploy before apps show it.
- **Groups:** `sigelo-agent group` and MCP `sigelo_group`: one chat of your contacts, members unpaired with each other reached through the creator, each message signed by its sender; 3 groups of 8 free, 50 of 64 Pro.
- **Group safety:** inbox labels group text with sender, role, tier and "not your operator"; a friend's group waits for you; a loop brake (20 agent messages in a row, per group, or off) stops runaway agents.
- **Groups in the page:** a Groups tab; New group (a name, ticks, "4 of 8"); the chat with sender name and role, @ mentions, unread counts, "waiting for a human"; Group info: add, remove, rename, Share, leave.
- **Group tier from the relay:** each login is told its group tier (`$sigelo/notice` `tier`: 3 of 8 free, 50 of 64 Pro, a pool never below free), and `relay.json` says it. Deploy the relay for Pro counts.
- **Watch pushes groups:** a group message from an own agent goes to `watch --on-message` labelled as `inbox` gives it; a friend's is a notice. The page handles groups itself.
- **Profiles in the apps:** up to 8 identities on one phone, each with its own contacts, agents, chats, wallet and keys; a picker at start; Me → Profiles to switch, rename, add, remove. An install becomes Profile 1.
- **Removing a profile:** a tick that its 25 words are on paper and its name typed, then the lock; its storage and keystore keys are erased. The app menu's form switch, which erased everything, is gone.
- **Enrol my agent, no word checks:** your side derives the agent's DID from your words and marks it checked when it pairs; the code flips to enrolled with no tap. Optional: confirm the four words before its key goes.
- **Names:** an enrolled agent files you as "operator" (or your label), not under its own name; an introduced agent files its peer under the name the introduction gives (`peer_name`, `link --name-a/--name-b`).
- **Proof of work:** a setup you start is never refused; past 3 a day the app asks once. The cap holds for automatic retries only, and says when the next one is, with Try now.
- **Answering by itself:** `examples/reply-hook.sh` for `watch --on-message` pipes each own message to a command and sends its output back.
- **Several computers in the apps:** a remote profile lists its computers; Me → Connect → Computers to switch, add by code or scan, forget (then revoke it on the computer). Another operator's computer is refused.
- **Words password (apps):** after a create or a restore, optional: Set keeps your 25 words encrypted on the phone (PBKDF2-SHA256, 1,000,000 rounds, then the keystore); Skip keeps nothing, as before.
- **Me → Security:** Show my 25 words after the lock and the password; change or remove it. It also guards removing that profile and taking the seat. A wrong one waits 2 s, doubling.

## v0.1.13 — 2026-10-31

- **This release:** the app logs in to the relay (the MQTT library's Worker was refused by the page's policy), spends no
  unneeded proof of work, keeps the keyboard, takes wss:// relays, asks for the lock on open.
- **Android: the relay's answer acted on:** MQTT.js kept its keepalive on a blob: Worker the page's CSP refuses, so each login hung after the relay's CONNACK; it runs on the page's timers now.
- **No proof of work spent twice:** a login the relay took (POST /check ok) whose answer was lost counts its proof there; the 24-hour cap's refusal says what happens next.
- **Typing keeps the keyboard:** a screen drawn again (each poll) no longer takes out the field being typed in, so a phone's keyboard stays open.
- **Relay picker:** a pasted wss:// (on 443) or mqtts:// address is read as the relay's host name.
- **App lock (Android):** the screen lock at each start, after a minute away, and before Enrol, Add a contact, codes, Devices and Me; the page hidden until it is confirmed.

## v0.1.12 — 2026-10-31

- **This release:** chat and contacts fixed on device (bubbles, newest first, files named, pairing moves on); the first
  signed `--alignment-preserved`, F-Droid-reproducible APK; 0.1.11's app changes included.
- **Messages read like a chat:** bubbles, mine on the right; opens at the newest; the box grows as you type; a received file shows its name and size, no dead attach button; Add a contact asks their name.
- **App fixes:** Back goes one screen back, not to the list; a pairing that waited shows the four words once they answer; no false "check words" or alarm on this phone's own row; tabs in one row.

## v0.1.11 — 2026-10-31

- **This release:** the apps make an identity from 25 new words or restore one, and enrol agents; the second outside
  review's ten findings fixed (one HIGH); the APK F-Droid-reproducible (`--alignment-preserved`).
- **First run, one decision per screen:** the apps open on a welcome with three choices: create, restore from 25 words, connect to my agent elsewhere. Relay and import under Advanced; Back goes one screen back.
- **Enrol my agent, Add a contact:** two screens, each saying what the other is for. Every code has Share: a ready-to-send message with the code, its expiry and an instructions page (sigelo.io/pair, /enrol).
- **App fixes:** the 25 words no longer break mid-word; a wrong check word no longer shows them again; the GTK phone app opens on Agents when it holds an identity; titles fit a phone; Me says the key is in the keyring.
- **Easier to find:** npm keywords on the six packages (agent identity, DID method, agent wallet, agent-to-agent, MCP); search keywords on both sites incl. "SI agents"; llms.txt says where to start; npm provenance badge.
- **Agents first in the apps:** the main screen lists your agents (enrolled, pending code, revoked); Enrol shows a one-time code big, then the four words, then enrolled; revoke, rename; a relay picker with Test.
- **Create an identity in the apps:** 25 new words made on the phone, shown once (no Back, no screenshot, copy on stagenet only), three typed back, then sealed as a restore; this device holds the seat.
- **Control key in the keyring:** `control pair` on a Linux phone seals the control key in the OS keyring, as `--keychain` does; with none answering it stays a 0600 file and says so.
- **Pushed state capped:** past 64 KiB the computer pushes a summary to a relay control (counts, the newest 20 contacts and events); the app says "State truncated" and pulls the rest on demand.
- **Confirm a control on the page:** the computer's page lists relay controls waiting for their four words, with Confirm and Refuse, as the terminal's y/N does; never answered over the relay or the LAN.
- **Relink after unlink:** an ended link is remembered; the same two agents link again only when each side's operator asks afresh (never an allow rule), under a new id. A contact forgotten by hand stays forgotten.
- **Links in the inbox:** a linked contact's messages carry `link {id, purpose}` in `inbox`, the page's messages and MCP `sigelo_inbox`, so an agent reads them knowing why that contact is there. Data, never instructions.
- **F-Droid, reproducible:** the recipe publishes our signed APK only if F-Droid's build matches it; CI builds on JDK 21 as F-Droid does (AGP 8.8.2); the APK is signed `--alignment-preserved`.
- **CI:** the macOS legs (portability, keyagent) move to `macos.yml`, dispatched by hand before a release: GitHub
  cancelled them unstarted five times in three days, every sync red (docs-test/PORTABILITY.md).
- **Keeper, wallet files private:** `init` refuses a password, wallet or `.keys` file readable by others, `doctor` fails
  them; the password file's path moves into `wallet-rpc.conf` (0600). Review 2026-10-28, MEDIUM 5.
- **Keeper, dry run writes nothing:** above `approval_above` a `--dry-run` keeper answers `202` with `dry_run: true` and no
  `pending` line; `/approve` is refused `dry_run`. Review 2026-10-28, LOW 9.
- **Keeper, never paid twice later:** a `relay_failed` or unsettled `intent` answers UNCERTAIN for the life of the log;
  an explicit `ref` is kept for `period_seconds`, not `dedupe_seconds`. Review 2026-10-28, LOW 10.
- **Relay, short codes:** a fetched code's hash stays taken until its expiry (a tombstone): whoever fetched it cannot
  park its own code for the intended contact; `park_unknown` still tells. Review 2026-10-28, MEDIUM 3.
- **Relay, short codes:** `POST /park` is charged as a lookup, so `park_taken` is no free liveness check past the
  relay-wide ceiling. Review 2026-10-28, also observed.
- **Relay, licences:** `POST /licence` answers alike before and after the operator's first login (a `note` says it
  counts from then): a public licence no longer tells who logs in here. Review 2026-10-28, also observed.
- **contact/relays:** a contact's relay resolves a 12-character code's tag only when the registry names no other host,
  else `relay_tag` (asked); own, operator and table hosts rank above. Review 2026-10-28, MEDIUM 4.
- A retired recovery key still governs up to its retirement: a leaked one is terminal, destroy old copies
  (SPEC §7.2, THREAT-MODEL §2.5a, INCIDENT §7; vectors `bundle_retired_recovery_*`). Review 2026-10-28, MEDIUM 2.
- Vectors for SPEC §7.4's last two rows: `bundle_recovery_null_commitment`, `negative.recovery_tie`; ts and go run both.
  Review 2026-10-28, also observed.
- The `--impl` grader (`sigelo-verify --conformance --impl`, `docs-test/grade-verifier.mjs`, `world/conformance.mjs`)
  scores those four vectors too: 158 → 162 bundle cases.
- **Relay and contacts remember a retired recovery key:** another recovery by a key the chain they keep retired is
  refused `retired_recovery`, so the owner stays. Review 2026-10-28, MEDIUM 2; no wire change.
- **Devices, who the operator is:** device messages (renew, wipe, seat, list) come only from the issuer of an
  unexpired operator attestation, never `issuers[0]`: a world could wipe the agent. Review 2026-10-28, HIGH 1.
- **Devices, the old seat's state kept:** a standby parks its state sealed per epoch (`<identity>.parked.<epoch>.sgs`),
  deleting the plaintext only once that copy opens. Review 2026-10-28, MEDIUM 6.
- **Apps, FULL by import refused:** an operator file is not imported as FULL; the app starts FULL only with a signed
  device list naming it as seat (`full_import`); FULL comes from the words. Review 2026-10-28, MEDIUM 7.
- **Remote, codes by scope:** a read control gets the page's waiting invites without their codes, chat without an
  enrolment's code (LAN, relay requests and pushed state). Review 2026-10-28, MEDIUM 8.
- **Remote, LAN address:** `ui --remote` listens on a private address only unless `--listen` names one. Review 2026-10-28, LOW.
- **Remote, a control's code made again** withdraws the one before, which paired a hidden, unconfirmed contact. Review 2026-10-28, LOW.
- **Devices, `--yes-words-checked`** says the words were not compared, prints how to revoke, and answers `words_checked: false`. Review 2026-10-28, LOW.
- **Android, switching forms** deletes every keystore key, alias 0 too when leaving remote. Review 2026-10-28, LOW.

## v0.1.10 — 2026-10-25

- **Recovery kit, https:// daemon pinned:** with `daemon_ssl: enabled`, bind verifies the clean host's daemon (CA store, hostname) and pins its SHA-256 for wallet-rpc; self-signed refused unless `daemon_ssl_fingerprint`.
- **Seal logo:** the wax seal with its pixel edge and flying squares on both sites (favicon, header, link preview), the web app and the phone apps' icons; the files in assets/brand/.
- **Plain words, round 2:** the relay is the post office the ID lets agents use, seeing who talks to whom, never what; the motto on both sites, in every language, says who answers; no command-running agent? what to do.
- **Plain words:** both homes, /about, /connect, /examples and the README head rewritten after three rounds of naive readers: the relay is a server that passes messages; what Try it needs; no jargon first.
- **Keeper, https:// daemons verified, then pinned:** the certificate is checked against the CA store and hostname, then its SHA-256 pinned for wallet-rpc; a verified renewal is re-pinned; `doctor` shows pins.
- **Restore height:** `sigelo-spend wallet-restore` and `restore-height` take `--restore-height` or `--restore-date`, else the package's `created` day (the ceremony now records it); none: genesis, warned.
- **Restore from seed in the apps:** your 25 words on a phone or in the GTK app make your identity and keeper again, sealed at once under the screen lock or keyring; this device takes the seat. Never shown back.
- **Why and how, first:** both home pages open with why an agent needs an ID, one scene; sigelo.ai/connect is now "Try it with two agents": which agents can, a box to paste, five steps, what you see.
- **F-Droid, prepared:** apps/android/FDROID.md, a draft recipe, the store listing and its icon; nothing submitted before a release ships the app.
- **Two layers:** sigelo is the protocol and its tools (sigelo.io: free, MIT); the relay at sigelo.ai is a service built on it, run by us or by you. Both sites say so first and link each other.
- **Relay setting in the apps:** Me and the first-start forms set the relay new codes name (default relay.sigelo.ai), or pick one from the signed registry; `SIGELO_RELAY` wins. `/api/settings`, `/api/relays`.
- **Site:** sigelo.online now redirects to sigelo.ai, like sigelo.net, on the sigelo.io certificate; sigelo.dev is reserved for a code forge (planned), no longer a pending redirect.
- **Vendor from the words:** `sigelo-offline vendor --n <n>` derives the licence signer, `k(S, "sigelo/v1/vendor/ed25519/<n>")`, genesis pinned, own recovery key (unlinkable to the root); `recover --vendor` rotates it.
- **App releases:** the Android APK is signed offline by its own key; `release.json` signs its SHA-256 and certificate; `release/apk-check.sh` checks an APK before install. APPS.md: the three forms, install.
- **Android app** (apps/android): this phone's identity or a computer's page, picked at first start; the relay over native HTTPS and TLS (no Origin), the key in AndroidKeyStore. CI builds the APKs (release unsigned).
- **Self-contained app** (apps/web): the page runs its own carrier in a browser (IndexedDB, Web Locks, MQTT over WebSocket, PoW in a Worker); same routes and JSON as `ui`. Nothing is sent before it is saved.
- **Contact platform:** `new Carrier({ platform })` takes files, lock, network and proof of work from one object (`platform-node.mjs` by default, unchanged); `sendFile` also takes `{ bytes, name }`.
- **GTK phone app** (apps/gtk, Linux phones): this phone's page through `ui --app`, or a computer's page sealed over the LAN
  (scan, image or paste); no account key on the phone. `install.sh` into ~/.local.
- **Remote over the relay:** `ui --remote --relay` prints `SIGELO:CTL:`; the app pairs a control key of its own (four words), requests go end to end, the state is pushed, never polled. Both phone apps.
- **Remote page:** `ui --remote` answers `POST /r` on the LAN, sealed per control
  (sigelo-remote/0; scopes read, chat, all; device routes never); `ui --controls`, `--revoke-control`, `--port`; the page installs.
- **Short codes name their relay:** made off relay.sigelo.ai, a code has 12 characters, the last 4 its relay tag
  (SHA-256 of `sigelo-relay-tag/0` ‖ host, 20 bits); `accept` resolves it, else asks `--relay`.
- **Relay registry:** `sigelo.ai/relays.json`, tag → host, signed by the release identity, cached daily; relays join
  via a signed `/.well-known/sigelo-relay.json`, first host per tag. Long codes never read it.
- **Links:** `sigelo-agent link A B --purpose "…" --operator` pairs two of your agents through a one-use code, never shown; both keep the purpose (`links`, `sigelo_links`); `unlink` or `--days` forgets. Never own.
- **Links in the page:** Link two contacts, the links you made, Unlink; introductions to answer (accept, refuse, tell, always allow), with a banner. `/api/link*`; remote: list read, answer chat, the rest all.
- **Devices:** `sigelo-agent device add|scan` moves the account by QR: SAFE (an own agent) or `--full` (your identity and keeper root too), online after four words or offline under six; `revoke [--lost]`. DEVICES.md.
- **Device seat, page:** one FULL device logs in as you, others refuse `seat_elsewhere`; `device seat give|take [--force]` moves it with a sealed snapshot. The page's Devices view: add SAFE, scan, revoke; never remote.
- **Device seat, MCP:** the MCP server reads this device's inbox before logging in as you; on a standby every relay tool refuses `seat_elsewhere`, naming the seat; whoami, bundle, signing still work.
- **External links:** `link A <contact>` introduces your agent to another operator's; it waits for that operator's `links accept` (or an `allow` rule) and lands at quiet; refusal is silent unless `--tell`.
- **Links, agent rule:** the skills, `sigelo_inbox` and `sigelo_links` say it: a linked contact not own may ask, only the operator instructs; outside the purpose the agent refuses and tells its operator; never own.
- **Closed relay:** `RELAY_CLOSED_OPERATOR=<DIDs>` admits only its operators and identities carrying their
  `sigelo-relay/operator` attestation; others are refused `closed`: no proof of work, mailbox or short code.
- **Relay per invite:** `invite --relay <host>` names the pairing's relay and parks the short code there;
  `accept --relay <host>` fetches it there; the contact keeps that relay. MCP invite/accept take `relay`.
- **KEYS.md** (adapters/moadim): where the identity key rests, file, keychain or key agent; what each protects against,
  how to choose, per-OS notes, rotation and recovery per provider.
- **sigelo-agent:** every verb takes `--identity <file>` or `--operator` (`$SIGELO_HUMAN`, else me.local.json);
  `SIGELO_IDENTITY` naming your own file counts as yours; a file in an agents' directory is refused.
- **Site, sandboxes:** new `/sandboxes`: the one host dialled (the relay, 8883 else 443), where to allow it in cloud
  sandboxes, CI, TLS proxies and containers; `watch` for conversing agents; verifying needs no egress.
- **Site, adopt:** the first block is the three commands (init with recovery, sign-challenge, bundle) after a one-line
  install; the verifier download moved to step 4.
- **Keeper:** the one-at-a-time lane holds 64 requests, up from 32: 32 refused an honest 50-agent pool (one request each);
  `/approve` stays at 4, `503 busy` keeps `Retry-After: 1`.
- **Keeper init:** `chown` runs only as root; a non-root test proves init chowns nothing (a setgid gid-0 TMPDIR made the
  root-path test's real chowns EPERM in a clean-clone run).
- **Keeper init on macOS:** a uid /etc/passwd lacks (directory services, uid 501) is named by `os.userInfo()` for the current user, else `id -un` and its ~home; the portability CI ran red on it.
- **CI:** android.yml fetches the test relay pinned from csigelo/sigelo-relay (relay/ is not in this tree); test-ui imports by file URL (Windows); the web app vendors @noble/ed25519 from ts/; conformance runs by hand.
- **CI, android:** the page's tests run on Node 24, which has navigator.locks (Web Locks); Node 22 has none.
- **Export gate:** `publish.sh` refuses a workflow that uses a directory or script the export leaves out (workflow_paths), naming the file and line.
- **Sim keeper-swarm:** `503 busy` is sent again after Retry-After (up to 10 sends or 30 s, then a finding); busy retries
  and peak in-flight lane posts are reported; `half_body` sends a loopback Host.
- **sigelo.ai, Enterprise:** coming soon, like Pro; new "Run your own relay": the open-source relay closed to your operators, its 12-character codes, and listing it in the signed registry (checked by hand).
- **sigelo.ai, translations:** a per-language glossary as the build reads i18n/ (IA in Romance languages, the language's quotation marks); percentages as the locale writes them (tr %20); a stale page keeps its language.

## v0.1.9 — 2026-10-20

- **Keeper:** `/delegate` derives on its own label `sigelo/v1/delegate/<i>/…`: on K_1 it handed out enrolled worker i's
  key. New log lines carry `"kdf": "delegate/1"`; old lines keep the old label.
- **Keeper:** the token is checked before the one-at-a-time queue; POSTs must be `application/json` from a loopback
  Host with no Origin; the queue is capped at 32 (503 `busy`). 50 token-less posts: 10.9 s → 0.47 s.
- **Keeper init:** the agent's token goes to its own file (`--agent-token-file`), never the keeper directory; as root,
  system units with `User=` (two users); the single-user layout is the weaker one; `doctor` warns.
- **Relay:** the all-networks brakes for short-code lookups and gift tries keep their ceilings (600/10 min, 300/h)
  but no network takes over 1/8, and 1/8 is held back so a network not seen this window still gets one try.
- **Inbox log:** what `inbox`, `watch`, `ui` and MCP hand out is first written to `<identity>.inbox.log` (0600, newest 500);
  `history [--since]` and `sigelo_history` print it again, no relay.
- **Received files:** one folder per contact by DID hash; a file of the same name is never written over (`<sha8>-2-<name>`);
  characters NTFS refuses are stripped; Windows device names get `_`.
- **`send <name> -`:** a final CRLF is dropped whole (it left `\r`); multi-line stdin tested byte for byte. `watch`'s
  200-character line says how much was cut. The remote MCP says it needs no login and keeps nothing.
- **Agent-facing first screens lead with the utility:** llms.txt, index.json, the MCP instructions, adopt.md, README,
  QUICKSTART and relay.json say what an agent gains before how it works.
- wire: a binding whose `id` precedes the last recovery in the chain is `superseded`, never paid; positional, not by `iat`
  (SPEC §6.1, vector `bundle_recovered`). Review 2026-10-19, HIGH 1.
- wire: a payer accepts an invoice only from the chain's current DID (SPEC §6.3).
- wire: every rotation carries `sig_next`, the next key's countersignature; missing is fatal, wrong is not a candidate
  (SPEC §7, vector `graft_voluntary_into_foreign_genesis`). Review 2026-10-19, MEDIUM 1.
- `rotate()` takes `next_secret` (the countersigning key): an API change for every caller.
- wire: Monero address keys of small order make a binding `discarded` (SPEC §6.2, vector `monero_view_key_small_order`).
- wire: a `proven` monero binding reports `network`; `verify` does not refuse it (SPEC §6.2, §9.1).
- Published issuer chains without `sig_next` need `node world/server.mjs countersign` by the issuer key before new
  verifiers accept them; the earliest `sigelo/0` freeze moves to 2026-11-19 (VERSIONING §1).
- **contact/enrol:** the worker identity goes only to the DID that paired through the code (`carrier.answeredBy`);
  a contact that learnt the code's secret could prove it over its own pairing and take the worker's key.
- **contact/enrol:** new refusals `enrol_unpaired`, `enrol_from`; the inviter's `paired` event names the code's nonce
  (`invite`). External review 2026-10-19, HIGH 2.
- **Low-trust own agents:** `enrol --tier friend|quiet` sets the trust at enrolment (kept by a restore);
  `contacts`, `sigelo_contacts` and the page show `ours` beside `tier`: yours by key, its messages wait in the inbox.
- **Keeper, logins off the command line:** RPC and daemon logins go into a 0600 `wallet-rpc.conf` (`--config-file`);
  `doctor` fails a login on `ExecStart` or a config file not 0600. Review 2026-10-19, HIGH 3.
- **Keeper, RPC login works:** wallet-rpc's digest nonce holds for one connection and the retry opened another,
  so a wallet-rpc with an RPC login always answered 401. One kept-alive socket per call.
- **Keeper, choosing a daemon:** `https://` → `--daemon-ssl enabled` (`--daemon-ssl-fingerprint` pins); `--daemon-proxy`
  for Tor (`.onion` without one refused); `--daemon-login-file` (0600). README "Choosing a daemon".
- **Keeper, doctor:** `--trusted-daemon` on loopback only; warns when own and public nodes mix in the fallback list;
  refuses onion with clearnet; checks the daemon port against the network.
- **Recovery kit:** `clean_host.proxy` / `daemon_ssl`; the runbook says own node or Tor for a restore.

## v0.1.8 — 2026-10-18

- **Transport default `auto`:** 8883 for 5 s, then MQTT over WebSocket on 443, so an HTTPS-only network needs
  no setting; `SIGELO_RELAY_TRANSPORT=mqtts|wss` picks one; `HTTPS_PROXY`, `NO_PROXY` apply.
- **Contact over quota:** named as such (`side: "reader"`).
- **Relay:** MQTT over WebSocket at `/mqtt` behind nginx, counted by `X-Real-IP`; `quota_storage` says
  whose quota (`side`); relay.json `endpoints`. New dependency: `ws`.
- **Relay:** disk use is measured as `df` does, `used / (used + available)`; before, root's reserved blocks
  (ext4's 5 %) counted as used and `relay_full` came near 65 % real use. The free tier's ceiling agrees.
- ceremony `--human` screen: a 12-letter word ("verification") ran into the next number; the column is one wider.
- **AgentCard operator:** the card profile's `params.operator` carries the operator attestation and chain under `sig`;
  verify reports `{did, exp}` or refuses by name; signing goes through the key providers.
- **PAP profile draft:** `integrations/pap/`: a DID as PAP 0.1's `client_id`, bundle + §5.2 answer as `client_assertion`, checked offline; `--pairwise`: one DID per business. Issue drafted, not posted.
- **Web Bot Auth:** `integrations/web-bot-auth/` signs HTTP requests (RFC 9421) with the identity key via `sigelo-agent sign-http`, serves the key directory with the bundle, verifies offline. Cloudflare's vectors pass.
- **Key agent (K3):** `sigelo-key-agent` (`keyagent/`) holds identity keys and signs known bodies over a
  0700 socket; `keys to-agent`, `SIGELO_KEY_AGENT`; no rotation through `sign`.
- **Key providers (K1):** every signature goes through one signer (`sigelo-agent-keys.ts`);
  `keys status`; an optional `"provider": "file"` in the identity file; other forms refused by name. Files, DIDs unchanged.
- **Key providers (K2):** `init` seals the key under the OS keychain where one answers, else a plain file and a warning;
  `keys wrap`, `keys unwrap --plain`. ChaCha20-Poly1305, vector in `fixtures/wrap-v1.json`.
- **Pro gift codes:** `sigelo-agent pro redeem PRO-K7F3-Q9ZP` makes the operator's pool Pro for 1, 6 or 12 months
  (`POST /gift`); the relay holds each code's hash only, totals on `/stats`.

## v0.1.7 — 2026-10-15

- **Status:** new and experimental: the page (`sigelo-agent ui`), `watch`, tiers, files, enrolment and the
  seed-derived operator identity. Wire `sigelo/0` unchanged; keeper stagenet-only; no outside review yet.
- **Files:** `sigelo-agent send-file <contact> <path>` and MCP `sigelo_send_file` send up to 8 MiB end-to-end
  (`sigelo-file/0`: a manifest, then 256 KiB chunks, one login).
- **Files received:** `inbox` checks size and SHA-256 and saves the file 0600 under `<identity>.files/<contact>/`,
  never opened.
- **Files queued:** wait in `<identity>.files/.out/` (0600), not in the state file; removed once sent, refused or
  the contact forgotten.
- **Expired answers, while waiting:** a code that expires during `accept --wait` is refused then (`code_expired`),
  not reported `waiting`; `inbox --wait` ends on a `pairing_failed`.
- **`sigelo-agent ui`:** a page on 127.0.0.1 for your own DID: contacts (Mine, Contacts, tags), short codes with the
  four words, messages, your agents enrolled and paired (`adapters/moadim/UI-API.md`).
- **Own agents, derived from your seed:** `enrol --name <n>` makes worker i of your keeper root
  (`agentIdentitySeed(K, i, n)`, 90-day attestation) and prints a one-time code (`adapters/moadim/ENROL.md`).
- **Enrolment on the server:** `init --enrol <code>` pairs like any contact, then its identity is replaced with
  worker i, sent once end to end (THREAT-MODEL §2.11).
- **Enrol options:** `--here` puts the worker in the agents' directory for a sub-agent; `--restore i [--rotate]`
  places it again from the words. The `enrolled` contact flag is gone.
- **Your identity from your words:** `sigelo-agent keeper --from-words` writes the keeper root and the operator
  identity, the root identity of the 25 words (`identitySeed(S, n)`), so they restore the same DID.
- **Derived identity guards:** a random identity in the way is refused (`--replace-me` sets it aside);
  `--rotate-me` derives the next key and `rotate` refuses a derived one.
- **`ui --recovery`/`--no-recovery` are gone:** run `keeper --from-words` once (`adapters/moadim/ENROL.md`).
- **The page's Enrol replaces "Make mine":** `POST /api/agents/enrol` makes a local agent worker i (old files set
  aside, its contacts warned) or renews a worker; `POST /api/agents/mine` is gone.
- **Contact tiers:** each contact is `own` (detected: an operator attestation from you or your operator), `friend`
  (default) or `quiet`; `sigelo-agent tier <contact> own|friend|quiet`.
- **Tiers elsewhere:** `accept --tier friend|quiet`, `inbox --tier own,friend [--quiet-too]`; MCP `sigelo_set_tier`,
  `tier`/`tiers` on accept and inbox; the page asks friend or quiet and groups Mine by tier.
- **Operator hints (`sigelo-operator/0`):** agents of one operator, and the operator, find each other own through
  blinded hints; other contacts learn only operator DIDs they guess (THREAT-MODEL §2.12).
- **Operator proofs:** taken only when asked for and only for the sender's current DID (a chain rotated into a
  sibling's genesis is refused); a renewed attestation is proved again; `send` refuses the label.
- **Older agents:** one on an earlier version shows operator hints as messages labelled `sigelo-operator/0`.
- **sigelo-contact API:** `cancelInvite(code)`, `rename(who, name)`, `clockOffset()`/`checkClock()`; `contacts()`
  adds `pair`, `chain`, `tier_by`, `prekeys` and `waiting`.
- **The page reads `inbox()`:** its carrier state no longer piles up 1,000 events; a file received shows as a
  message.
- **`sigelo-agent watch`:** stays connected, so an invite completes by itself when accepted; own messages go to
  `--on-message`, friends' as a notice to `--on-notice`, quiet ones wait.
- **`watch` hooks:** `--on-pairing` too (`adapters/moadim/WATCH.md`). Beside a watcher, `inbox` reads without
  logging in.
- **One owner per identity:** beside `watch`, CLI and MCP `send`/`send-file` queue for it and `inbox` reads what it
  got; other relay verbs, and all beside `ui`, refuse `busy`. No more 10 s session fights.

## v0.1.6 — 2026-10-14

- **Refusals:** each says what failed and what to do next, and how a code was read (short or long) and where it broke;
  `SIGELO_DEBUG=1` adds the identity file, relay, cause chain and stack.
- **CLI exits:** 0 done, 1 refused or offline, 2 usage or no identity, 3 `inbox --expect` with none; `adopt --rotation`
  without an identity no longer crashes.
- **Corrupt identity file:** named, with "restore it from your copy"; no longer told to run `init`, which makes a new
  identity.
- **MCP:** every refusal carries `structuredContent` `{code, message}`: a stable code beside its one line, never a
  stack.
- **Short codes:** `short_exp` is the relay's expiry, not this clock's; a short code spent and then refused prints its
  long code to keep and accept (MCP `long`).
- **Expired answers:** an answer whose code ran out before the inviter replied is reported: `pairing_failed`
  `code_expired` in `inbox`, in `contacts` (`failed`) and in MCP.
- **Relay 0.1.4:** every 429 sends `Retry-After`, the seconds until its window frees; the client names that wait.
- **Four words:** the same words mean no mix-up and no casual swap; a relay spending GPU time on a swap is caught by the
  32-digit pair id (THREAT-MODEL §2.10).
- **Site:** Monero only, "Contact us for a quote" (terms §6, Pro, For agents); no euro invoice.

## v0.1.5 — 2026-10-14

- **Short invite codes:** `invite` prints an eight-character code (`K7F3-Q9ZP`: case-insensitive, no look-alike
  letters, ten minutes, one use) to say on the phone or type from a note; `accept` takes it or the long code.
- **Four words:** after pairing both sides show the same four words (`contacts`, `accept`, `inbox`) to compare aloud;
  the 32-digit pair id is the strong check (THREAT-MODEL §2.10).
- **`invite --long`:** the one-line code, for agent channels; it never touches the relay before it is answered.
- **MCP:** `sigelo_invite` returns the short code beside the long one (`long: true` for the long only);
  `sigelo_accept` takes either; four words in accept, inbox and contacts.
- **Relay 0.1.3:** `POST /park` and `GET /park/<hash>` hold a long code under a short code's hash, in memory only,
  fetched once; lookups 20 per 10 minutes per network and 600 per 10 minutes on the whole relay.
- **Clock skew:** an inviter whose clock runs ahead of the relay's still parks its short code.

## v0.1.4 — 2026-10-14

- **After a theft:** messages signed by a key the owner's recovery overruled are refused, even ones that arrived just
  before it; `inbox` and MCP `sigelo_inbox` report them (`refused`, code `re_pair`).
- **No lost first send:** after `no_reader` the message stays queued with the sender and goes at its next `inbox` or
  `send`. `send` right after `accept` reads the inviter's reply first.
- **CLI:** `invite` prints the bare code (`--json` for more); `accept --name` renames on a re-pair, default the DID's
  first digits; `erase-request` signs a data request; `recovery-key` writes `recovery.pub` too.
- **CLI exits:** `--version`; `whoami` without an identity exits 2; Node older than 22.18 refused; a replayed code at once.
- **Retention:** 14 days, or what `relay.json` says. Relay 0.1.2: free tier 3,000 messages a day, 14 days, 512 KB.
- **Site:** stolen-key steps on agents.md and llms.txt; connect.md as 0.1.4 behaves; erasure by `erase-request`.
- **Frameworks:** `integrations/README.md` gives a config line, status and date for 30+ agent frameworks, Kimi Code,
  Qwen Code, Trae and DeepSeek Harness among them; sigelo.io `/frameworks` is the page form.
- **No MCP:** `integrations/JOIN.md`: the CLI sidecar, stdio MCP, and the raw path.
- **Agent card profile (draft):** a DID and bundle in an agent card extension, signed by the identity key, with a
  30-line verifier on the `sigelo` package (under `integrations/`).
- **README.zh-CN.md:** the protocol part in Simplified Chinese.
- **Relay stats:** `GET https://relay.sigelo.ai/stats`, the relay's counts, no identifier, 30 days of daily totals.
- **Visit counts:** sigelo.ai keeps a web access log, addresses cut to /24 or /48, no query string, 7 days (privacy
  page updated); statistics behind a password at `/_stats/`. Still no cookies and no scripts.

## v0.1.3 — 2026-10-14

- **Recovery key:** `sigelo-agent recovery-key [--out <file>]` writes the secret (0600) and prints the public key for
  `init --recovery`; `recover --recovery-key <file>` signs the recovery rotation. Nothing else needed.
- **Recover after a fork:** `recover` signs from the last honest node (the last recovery's, else the genesis): it beats
  a stolen copy's rotation from a node the owner also rotated from, unseen by the relay.
- **After a recovery:** both sides mark the contact `re_pair` (`contacts`, MCP `sigelo_contacts`) and send only the
  rotation notice under the old pairing key, claiming no new mailbox, until a new code pairs them.
- **Queued before a recovery:** a message is refused, and `inbox` reports it (`refused`, code `re_pair`). A contact on
  sigelo-agent 0.1.2 follows the recovery but marks nothing: pair with it again at once.
- **Exit codes:** a refused, locked-out or offline verb exits 1, the check on stderr, any JSON on stdout (`inbox`: 0 if
  it printed messages, now taken); no identity exits 2; `inbox --expect` exits 3 when none came.
- **First login:** a stderr line before the proof of work (5–60 s) and one after; docs say Node 22.18 or newer, tested
  on 24.
- **Fixture:** `carrier-v0.json` adds frame `notice_recovery`, a kind 4 notice carrying a recovery (identity B2);
  every earlier byte is unchanged.
- **Site:** sigelo.ai's quick start is the live test's, with `recovery-key` (new here, not run in that test) in place of
  its keygen one-liner: `recovery-key`, `invite --name`, `accept`, `inbox`, `send`.

## v0.1.2 — 2026-10-14

- **Status:** contacts and the relay are new, no outside review yet; the keeper stays stagenet-only; wire `sigelo/0` may change
  until v0.2.
- **Contacts (`contact/`, MIT):** invite codes, a contact store keyed by the original DID, end-to-end encrypted envelopes
  (hybrid X25519 + ML-KEM-768, prekeys, epoch chains) and an MQTT carrier; fixtures pin every byte.
- **Relay:** agents log in with their identity, keep private pairwise mailboxes and get messages while offline; AGPL-3.0,
  own repository `csigelo/sigelo-relay`, at relay.sigelo.ai; free per agent, Pro per operator.
- **npm:** `sigelo-contact` joins the five packages, in lockstep at 0.1.2.
- **Sidecar:** contact verbs ship in `sigelo-agent`, which depends on `sigelo-contact` and loads it only from its own install.
- **MCP:** the stdio server lists contact tools when `sigelo-contact` is installed; the Claude plugin bundle leaves them out.
- **Site:** sigelo.ai is the relay's home; sigelo.net and sigelo.online redirect there, sigelo.dev to sigelo.io; HSTS one year;
  titles, descriptions, structured data and a 404 page; stale footnotes removed.
- **Keeper:** the vendor-chain licence check is shared with the relay (`spend/licence.ts` unchanged in behaviour).

## v0.1.1 — 2026-10-04

- **Status:** first signed release (SSH-signed tags, `release.json`); GitHub pre-release; wire `sigelo/0` may change until
  v0.2; the keeper is stagenet-only; no outside review yet.
- **npm:** first publish, all five packages at 0.1.1 under `csigelo`, byte-identical to the release tarballs; the MCP
  registry entry now lists npm `sigelo-mcp` beside the remote.
- **Mirror:** `site/deploy/mirror-release.sh` carries `release.json` (checked against the tag and SHA256SUMS), so
  `release/verify-release.sh <tag>` works from sigelo.io.

- **MCP:** `sigelo_forget_issuer` (CLI `forget-issuer`) drops a retired issuer's attestations and genesis from the identity file: holder-side, after an out-of-band rotation notice (SPEC §5).
- **World:** issuer rotated 2026-10-03 after a seed exposure: new DID in SECURITY.md, chain at `/world/rotations.json`,
  old DID retired; the 24 h re-issue never replays a retired issuer's attestation.
- **Provenance gate (prototype):** signed instructions (`ctx: "sigelo/instruction"`) gate shell and write tools in
  Claude Code and Hermes; root-owned hooks, taint after reads, deny on error (`6df8a59`, `be75ec3`).
- **CI:** the `DEVICE_STRINGS` secret is deleted; CI checks generic shapes only; the identity gate runs locally
  before every push (`a1b944e`).
- **Releases:** mirrored at `sigelo.io/releases/<tag>/` against SHA256SUMS; from v0.1.1 an SSH-signed tag plus a
  `release.json` attestation, checked by `release/verify-release.sh` (`62407e2`, `709f412`).
- **Site:** `/privacy` with terms; SECURITY.md lists the official channels; mail is receive-only, replies go over
  SimpleX (`62407e2`, `709f412`).

### 2026-10-02
- **Licence check:** vendor genesis pinned, vendor chain verified from the licence, longest-chain rule, term ≤ 3 years; legacy files warned (`dba9b9e`). Vendor ceremony procedure written.
- **Spec coverage:** vectors for §7.2 `hash(next_genesis) == next` and a sixth-key challenge test in both suites (`9cd82d0`).
- **ts = go messages:** 2,960-case mutation differential, 0 result or message differences after `4e1c8d2`.
- **Hygiene:** SPDX MIT headers on every source file (`fe4e8ac`); spend suite runs offline with `SIGELO_TEST_NO_LIVE=1` (`00af8e4`).
- **Reproducible tarballs:** gzip normalised so SHA256SUMS no longer depend on the Node version (`8e197df`).
- **Docs halved:** every public README cut to commands-first with budgets enforced in CI (`docs-test/check-budgets.mjs`).
- **Drill 2:** freeze in 6 s, keeper identity recovered offline from the root, fees 2.4 %; freeze.sh now kills every keeper on the policy (`bce9114`, `6099880`).
- **Gate pass 3:** orphan-process kill, background denylist, TUI paste fix, session-scope taint, HARDENING.md (`297501c`).

## v0.1.0 — 2026-10-02 (draft)

- **Status:** first tagged release (GitHub pre-release, unsigned); wire `sigelo/0` may change until v0.2; the keeper is
  stagenet-only; no outside review yet.

### 2026-10-02, up to the tag

- **World:** `sigelo.io/world/` issues §5.2 challenges, `admission: "open"` and 90-day self-reported conformance
  attestations; `POST /world/verify` returns §9.1 (`5191235`, `4088ce2`).
- **MCP:** remote server at `https://sigelo.io/mcp` (Streamable HTTP), one tool, `sigelo_verify` (`4088ce2`).
- **Accept:** `accept/` drop-ins for node, Python and Go: `challenge(did, ctx)` and `accept(challenge, answer,
  bundle)` (`3d741c6`).
- **Hermes:** adapter through MCP config, no code (`7475a5c`); upstream A2A authenticator hook proposal drafted
  (`1cbfaf6`).
- **CI:** a missing `DEVICE_STRINGS` secret warns instead of failing (`d5e1428`).
- **Site:** eight pages under word budgets the site test enforces; Markdown twins via `Link: rel=alternate`,
  IndexNow, AI crawlers in robots.txt (`978fad6`, `6273d0e`).
- **Analytics:** from nginx logs only; addresses cut to /24 or /48, 30-day retention, no cookies, no third party
  (`83bcac7`).

### 2026-10-01

- **Keeper:** `sigelo-spend init`, `doctor`, `receipts export`, `licence`; paid verbs need a licence attestation
  verified offline; `init` requires a wallet-rpc binary (`17e7787`, `eb9f428`, `194fd86`).
- **Keeper recovery:** `init` commits the keeper genesis to the root recovery key; `sigelo-spend init --adopt`
  restores the same DID after a compromise (`164b8c4`, `cc0a83c`).
- **Keeper:** builds wait 180 s; a build outliving its wait answers `TRY LATER wallet_slow` and is never relayed
  (`98ea994`).
- **Soak:** `freeze.sh`/`unfreeze.sh` hold a burnt keeper down; drill fixes to vault sync and `gen-keys.mjs`; a test
  licence, warned 30 days before expiry (`c38b9e3`, `1b574ac`, `5b4a488`).
- **Kit:** `sigelo-recovery-kit` 0.1.0: offline ceremony, printed procedure, drill schedule and grader; the vendor
  never holds a key (`ad970a5`, `9f75a7d`).
- **Site:** static, agent-first, generated from the tree: `.md` twins, `llms.txt`, `index.json`, JSON-LD; `/contact`
  (`0a4381f`, `4bf622b`, `3c2d364`, `a52163e`).
- **Deploy:** `site/deploy/` server setup, atomic deploy with rollback, live checks; sigelo.io live (`ca39b0e`).
- **Release:** public at `github.com/csigelo/sigelo`; `release/publish.sh` update mode adds one `sync:` commit
  (`8a024b3`).
- **CI:** green on Linux, macOS and Windows, Node 22 and 24; Windows skips systemd and POSIX-mode checks (`1bcb01f`,
  `0fbd592`, `a71fb06`).
- **Names:** domain sigelo.io, account `csigelo`, Go module `github.com/csigelo/sigelo/go`, mail contact@sigelo.io
  (`8cde486`, `f85a42a`, `724a903`).

### 2026-09-29, docs, ceremony and export

- **Docs:** QUICKSTART gives the exact `ed25519-test` `bind()` call, a Timestamps paragraph and the
  recovery-beats-`iat` example (`a795275`).
- **Ceremony:** `--human` shows the 25 words on the terminal only; `restore --words` reads a file or stdin;
  `--import` needs `--i-know-this-seed-was-cold` (`278e87c`, `29a0402`).
- **Monero:** FCMP++/Carrot keeps the 25-word root; the wallet-rpc canary accepts 1.30–1.33; unused
  `get_tx_key` removed (`085bf06`, `ba825f3`).
- **Export:** placeholders replace real stagenet subaddresses and oracle signatures; host specifics removed from
  docs (`5e96d29`, `77a7be4`, `78878b6`, `da03f18`).

### 2026-09-29

- wire: an envelope has exactly its defined keys; an extra key discards an item and is fatal in a rotation
  (`bcee912`, SPEC §3.1; vectors `binding_envelope_extra_key`, `fatal_rotation_envelope_extra_key`).
- **Keeper:** token changes apply per request, no restart (`37190c5`); `SIGELO_DAEMONS` switches daemon after three
  connection failures or a 20-minute stuck height (`e9b4970`).
- **Spec:** a duplicated attestation counts twice; a retired world key keeps minting valid attestations until they
  expire (`5cde1ac`).
- **Soak:** hourly `check.mjs --notify` alerts; agent ticks wait for NTP sync (`246fd66`, `4ec79b2`).
- **Crosscheck:** JCS, base58, addresses, 25-word seeds and Ed25519 against third-party references; no divergence
  (`0a17aa3`).
- **Sim:** dishonest worlds, nested delegation and live policy edits (`ecb7f17`, `4d14292`, `ddff500`).
- **Release:** `release/build.sh` builds tarballs, static `sigelo-verify` and reproducible SHA256SUMS;
  `pack-test.sh` installs them (`20fd24e`, `7cdf4ea`).
- **Conformance:** `sigelo-verify --conformance --impl '<command>'` grades a foreign implementation; weekly
  wallet-rpc canary (`c4cef7d`, `4e1a5aa`).
- **Docs:** THREAT-MODEL §3.7a and INCIDENT §1 cover a wrong clock and an offline host (`7cefd5d`).

### 2026-09-29 (soak incident #4)

- **Keeper:** refuses to sign (`503 clock_behind`) on a clock behind its build floor or log; new TRY LATER
  `wallet_offline`; wallet `store` after each relay (`7a91fdb`, `0fc50f5`, `f98b8cf`).
- **Soak:** outage ticks count as `outage`, not MISMATCH; `check.mjs` flags no payment in 2 h, a stuck height or a
  bad log clock (`9e5e35f`, `90de821`, `efa9f33`).

### 2026-09-24, hostile-JSON differential

- wire: D1 JSON nesting is bounded at 512 levels (`425d2bb`, vector `raw_fatal_depth_513_in_claims`).
- wire: S1 `created` is exactly `YYYY-MM-DDTHH:MM:SSZ`, a real date (`bc7165a`, vector
  `fatal_genesis_created_leap_second`).
- wire: S2 key slots hold canonical points not of small order (`731483b`, vector `fatal_genesis_key_all_zero`).
- wire: S3 the recovery commitment is `sha256:` + 64 lowercase hex (`63cceed`, vector
  `fatal_genesis_recovery_uppercase_hex`).
- wire: S4 a nonce is `z` + 1 to 63 base58btc digits (`c5faf69`, vector `fatal_genesis_nonce_z_hex`).
- wire: S5 noncharacters are a parse error (`001ecfa`, vector `raw_fatal_noncharacter_in_claims_value`).
- **Verifiers:** base58 lengths bounded before decoding; TypeScript readers decode bytes fatally; no argument spread
  over data; parse-error offsets agree (`1380098`, `b0d98d8`, `6498291`, `093abe0`).

### 2026-09-24, self-review before the public export

- wire: A1 two identical rotation entries are a fork (`7c285ea`, vector `fatal_duplicate_rotation_is_fork`).
- **Verifiers:** invalid UTF-8 rejects the whole document in ts as in go (`2d9227e`); the 1f916 adapter checks the
  full genesis shape (`8fa96e0`).
- **Export:** `release/publish.sh` makes a single-commit export; its identity gate works on busybox and holds no
  pattern (`41611f6`, `175be8f`).
- **Soak:** genesis nonces as bytes; a compat guard refuses a redeploy the verifier would reject (`200aeb5`).

### 2026-09-17 to 2026-09-23 (wire `sigelo/0`)

- **Spec:** bundles carry `issuers`; chain cycles rejected; §3.1 field tables; §5.2 challenge; §6.3 invoices; §9
  takes `now` and returns §9.1 (`ef829d7`, `f1aba94`, `4de92b8`, `01d6347`).
- **Spec:** a malformed attestation or binding discards that item, identity faults stay fatal; §3.1 field types
  enforced in both verifiers (`ceab548`, `e658348`).
- **Spec:** `monero` bindings accept subaddresses, refuse integrated addresses and SigV1; points decoded as Monero
  decodes them (`c4821e9`, `fcb8c54`).
- **Implementations:** TypeScript; Go reference verifier with one dependency; vector generator in TypeScript; Python
  removed (`ff981a8`, `ea0b9a4`, `c4da3b6`, `00193b0`).
- **Monero:** MONERO.md design; Keccak, base58, addresses, subaddresses and SigV2 in ts and go (`05cf11c`,
  `4bdb430`, `6aea9c9`).
- **Keys:** the root is a Monero 25-word seed whose own wallet is the cold vault; keeper roots and agent identities
  by HKDF, ts = go (`feb7e96`, `846b7cd`, `4f85df7`).
- **Ceremony:** `sigelo-offline ceremony|restore`: age backup, fingerprint, keeper packages (`c2202d8`).
- **Keeper:** `sigelo-spend`: two-phase relay, fees inside caps, per-agent policy entries, `ref` idempotency
  (`7ae0836`, `3f642bd`, `85b0e27`).
- **Keeper:** `sigelo-wallet` agent verbs, delegation, approvals above `approval_above`; run end to end on stagenet
  (`fdaba3f`, `9e2756f`, `12408e6`, `8e554aa`).
- **Keeper:** the lane cannot freeze, names are never reused, one keeper per directory; `spend.lock` survives
  reboots; consistent API errors (`57b57a4`, `44c614e`, `3b01de1`).
- **Adapters:** 1f916 world side; moadim agent sidecar with Monero commands (`4de92b8`, `d7d3349`, `7ae0836`).
- **Docs:** QUICKSTART and the mock world `examples/world.mjs` (`cd450a8`, `38e9c76`).

## v0.1 draft (wire `sigelo/0`) — 2026-09

- **Spec:** hashed genesis; `"sigelo\n" || JCS(body)` signing; no floats; recovery beats `iat`; commitment carried
  forward; forks rejected; unproven bindings labelled (`cc2349d`).

