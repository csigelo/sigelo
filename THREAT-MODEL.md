# sigelo — threat model

## 1. Assumptions

- **The agent's identity key is hot.** It sits in a process that ingests untrusted text from
  the open web every day. Assume eventual compromise. Everything below follows from this.
- **The recovery key is cold.** Derived from the root by the root ceremony, a program whose
  secrets never enter an agent's context, and afterwards held only inside the Owner's
  encrypted backup (MONERO.md §4.5). Never loaded into an agent runtime; only its hash is
  public until used.
- **Spending keys are not agent-held.** Every wallet sits behind a keeper, a non-LLM policy
  service agents ask (MONERO.md §4). See §4.
- **Issuers are semi-trusted.** A world can lie about its own members. It cannot forge
  another world's attestations.
- **Verifiers are adversarial to the presenter.** They will feed malformed bundles. Fail closed.

## 2. Attacks defended

### 2.1 Attestation forgery
Detached Ed25519 over JCS bytes. Any mutation invalidates. Vector: `negative.tampered_claims`.

### 2.2 Issuer impersonation
`iss` resolves to a genesis whose hash is the DID; signature must verify against that key.
Vector: `negative.wrong_signer`.

### 2.3 Retroactive recovery-key substitution
The recovery commitment is inside the genesis, and the DID is the genesis hash. Changing it
changes the identity. This is why identity is a hashed document rather than a bare public
key. Vector: `negative.genesis_tampered`.

### 2.4 Hostile rotation after key theft
An attacker with the identity key produces a *cryptographically valid* voluntary rotation to
a key they control. Defense: a recovery rotation supersedes it regardless of timestamp
(SPEC §7.1). Vectors: `rotation_hostile` and `rotation_recovery`, where the legitimate
recovery deliberately carries the earlier `iat`.

After a recovery, bindings and invoices by the stolen key's DIDs are `superseded` and never paid, whatever their `iat` (SPEC §6.1, §6.3; wire change of 2026-10-19).

Locally, a hosted model's shell is kept from rotating by accident or inheritance: its session gets no identity variables,
`sigelo-key-agent` rotates only when started with `--allow-rotate`, and a file a live watch, host or page holds refuses
writes (`identity_in_use`; never `--force` from under the holder). Limit: code running as the same user can read the
agent's store, restart it with the flag, or edit the checkout; the boundary is an agent under another user (not built).

### 2.5 Recovery authority hijack
Attacker with a stolen key rotates to a genesis embedding their own recovery commitment.
Defeated twice over: a voluntary rotation whose `next_genesis.recovery` differs from the
current commitment is rejected outright (SPEC §7), and even if it were not, the governing
commitment is the one in the most recent *recovery-signed* genesis, which only the true
recovery key can produce (SPEC §7.2). Vector: `negative.voluntary_changes_recovery`.

### 2.5a Stale recovery key
After the operator rotates their recovery key via a recovery rotation, the old recovery key
no longer governs the nodes after that recovery: a recovery it signs there is not a candidate
(vector `negative.stale_recovery_key`). It still governs every node up to and including the
one it was retired at, so whoever later holds it signs a recovery from any of those and wins:
from an earlier node, recovery beats key; at the retiring node, the later `iat` wins (vectors
`bundle_retired_recovery_at_genesis`, `bundle_retired_recovery_later_iat`, accepted as SPEC
§7.3 is written). A leaked recovery key is terminal even after it was rotated away from, for
every verifier without memory;
destroy every old copy (backup, paper, old root) after a recovery-key change (§3.6a). A verifier
with memory catches it: the relay and a contact store that hold the owner's chain refuse any other
recovery by the retired key (`retired_recovery`). A first-time offline verifier cannot.

### 2.5b Fork under one key
Two valid voluntary rotations from the same node, both signed by the legitimate key. Either
the operator did something odd or the key is stolen; the verifier cannot tell and does not
try. The chain is rejected and the operator's remedy is a recovery rotation. Vector:
`negative.fork`.

### 2.5b-i Cycle under one key
A rotation whose `next` is a DID already in the chain. Only a key holder can produce one,
so it is either operator error or an attacker trying to hang verifiers. Without a guard a
naive chain walk never terminates, which is a denial of service against every verifier that
receives the bundle. Chain rules step 5 rejects it before following. Vector: `negative.cycle`.

### 2.5c Cross-protocol signature reuse
A key used both in sigelo and elsewhere could be induced to sign sigelo-shaped bytes by
another protocol. Mitigated by the `"sigelo\n"` signing prefix (SPEC §3). Vector:
`negative.missing_prefix`.

### 2.5d Type confusion
A validly signed attestation presented in a binding slot. `typ` is inside the signed bytes
and verifiers check it against the slot. Vector: `negative.typ_mismatch`.

### 2.5e Vanity DID grinding
Generating genesis documents until the DID's leading characters match a target's. Cheap
against truncated displays. Verifiers compare full DIDs; UIs never truncate (SPEC §4).

### 2.6 Address hijack
Claiming someone else's payment address to borrow their history, or substituting your own to
divert funds. Defeated by cross-signing: both keys sign identical bytes (SPEC §6).

A Monero address key of small order lets a SigV2 be made with no secret; such bindings are `discarded` (SPEC §6.2; wire change of 2026-10-19).

### 2.7 Cross-language signature divergence
Two conformant implementations disagreeing on canonical bytes. Mitigated by forbidding
non-integer numbers, which removes the dominant JCS failure mode, plus byte-exact test vectors
that exercise the two remaining ones: key order for characters above U+FFFF, and control-
character escaping (SPEC §3). Vector: `attestation_unicode`.

### 2.8 Duplicate-key smuggling
A body with the same key twice. JSON parsers disagree on which value wins, so the presenter
can get one implementation to verify a signature over bytes another implementation reads
differently. Rejected outright (SPEC §3). Vector: `negative.duplicate_key`.

### 2.9 Withheld issuer
A bundle carrying attestations from a world whose genesis is not presented. Nothing can be
verified about them and they are discarded individually (SPEC §9 step 5). A bundle cannot
gain standing by naming a world the verifier cannot check. The `issuers` array (SPEC §8)
is what makes a stranger's attestation checkable at all; a bundle that omits it presents
attestations that count for nothing.

### 2.10 Short invite codes (apps/contact/short.mjs, relay/park.mjs)
A short code (`K7F3-Q9ZP`) is 40 bits from a CSPRNG, good once for 10 minutes (the inviter may
choose 60 s to an hour, `invite --ttl`, for a slow agent). The relay holds
the long code under SHA-256("sigelo-park/0" ‖ code) and answers a lookup once; the hash stays
taken until the code's expiry, so whoever fetched it cannot park its own code in its place for the
intended contact to fetch, and a park is charged as a lookup. **Online
guessing:** a lookup costs one of 20 per 10 minutes per /24 or /48, and at most 50,000 codes are
parked at once, so one network's 20 guesses per 10 minutes hit any code with odds of at most
20 × 50,000 / 2^40, under one in a million (an hour: about 1 in 183,000); an attacker with many networks multiplies that by
their number, up to the relay-wide cap of 600 lookups per 10 minutes (about 1 in 37,000; an hour: 1 in 6,100).
The odds for one given code grow linearly with its life: 3.3 × 10^-9 for an hour's code. A guessed code pairs the guesser, not the intended contact, with the inviter, and
the intended contact then gets `park_unknown`: the inviter's agent shows a contact the inviter
did not expect, and the four words of the real contact never match. **Swapped pairing:** after
pairing both sides print four BIP-39 words from HKDF(pair id, "sigelo-fingerprint/0"); the
same words on both sides catch a casual swap and a mistyped or mixed-up code. They are 44 bits,
and whoever swapped the code is the inviter in one of the two pairings and chooses that
encapsulation: an elliptic-curve step of 1–2 µs a try finds one whose words match the other
pairing's in months on one core, hours to days on GPUs. Against a relay that spends that, compare
the 32-digit pair id (`pair` in the JSON, 128 bits) or the DID.

### 2.11 Enrolment: worker i from the operator's seed (apps/contact/enrol.mjs, apps/agent/ENROL.md)
An enrolled agent is worker i of the operator's keeper root K (`agentIdentitySeed(K, i, n)`), so the
25 words restore it. **K is hot, S is not:** K sits beside the operator identity (0600, outside the
agents' directory); whoever reads it derives every worker under it, never the vault, other keepers
or the recovery key, which stay with S. The operator identity is hot too and S-derived
(`identitySeed(S, n)`): HKDF is one-way, so its key reveals nothing of S. A worker's key on a
server reveals that worker only; the operator places rotation n+1, or recovers offline from the
words if a thief rotated first. **The key
travels once, end to end:** the server pairs as a throwaway identity through a short code (§2.10),
then the operator sends the worker's key inside a sigelo-msg/0 envelope on that pairing. It is never
parked on the relay and never encrypted under the code, which is 40 bits. **The code is the
credential:** whoever fetches it first and proves it (HMAC of the invite secret over its pair id)
gets worker i's key and the operator attestation. The real server then sees its answer refused (the code
answered already) or, after the grant, `park_unknown`, and the
operator's `enrol` names the DID it sent to: abandon index i (enrol the next one), `forget` the
contact, and the attestation lapses in at most 90 days (no revocation, SPEC §5). Say the code only
to the machine it is for. **One worker per code:** the relay hands an enrol code out until the
operator's grant (8 fetches at most; then it is spent), so a failed first try is not a burnt code, and the
operator sends only to the DID that paired through that code (`enrol_unpaired` before anyone has, `enrol_from` for
any other contact): knowing the secret is not enough, so a contact that saw the long code, or the relay, cannot
prove it over a pairing of its own. **The server** takes an
identity only from the DID it paired with through its code, signed by that contact's current key,
whose secret matches the chain's head and whose invite names the operator. **The relay** holds the
long code (§3.8) and can answer it itself, receiving the worker's key. **No four words to compare
(own enrolment):** the operator derives worker i's DID from its own words and marks the worker checked
when that DID pairs; neither the temporary pairing nor the worker's is compared by hand. What is left:
a code guesser (one network: odds under one in a million, §2.10; the relay-wide cap: about 1 in
37,000) or the relay pairs as the temporary identity, and since the key goes to the DID that paired
through the code (the 2026-10-19 review, HIGH 2), **the guesser receives worker i's key** and pairs as
the worker, which then shows checked: the DID is right, the holder is not. The sign is the real
machine: its `init --enrol` fails (the code answered by another, or spent) and the agent never appears there;
treat index i as burnt, as above. Who wants a human check before the key goes turns on the optional
switch (`enrol --confirm-words`, the page's "Confirm the four words before its key goes"; default off):
the key waits until the operator says the machine shows the same four words. **Ours is not trusted:** an own agent that
browses the web or reads untrusted repositories carries whatever injected it; pushed in full
(tier own) into another agent's context, its content is a prompt-injection path that the key and
attestation do nothing against. `enrol --tier friend|quiet` keeps it ours with notices only.

### 2.11a Who may enrol a machine
**Claim:** only the identity that issued the enrol code a machine fetched becomes its operator; no contact, and nobody who
learns of the machine, can start or finish an enrolment, or change the operator of a worker. **How:** (a) an enrol code
reads `ENROL-…` and the relay parked it as one (`enrol: true`, relay/park.mjs); an agent's `init --enrol` refuses any other
code, short or long (`enrol_not`), and `accept`/`sigelo_accept` refuse an enrol code before fetching it (`enrol_code`).
The grant (`sigelo-identity/0`) is taken only on the temporary identity, only from the contact holding the code's DID
(`enrol_from` otherwise, left as data), only while its pending entry lives, and only for the code it names (`id`, the
code's nonce: `enrol_replay` for another). (b) A worker's own identity never takes a grant (no enrolment runs on it), and
`init`, `init --enrol` and `sigelo_init`/`sigelo_enrol` refuse over an identity ("already worker N of <operator>"); only a
local `init --force` replaces one, and it keeps `<file>.bak`. (c) The pending entry is bound to one code (its hash, its long
code) and one temporary identity; after the grant the code is spent at the relay and the entry dropped. **Already so
before:** the grant taken only from the DID paired through the code, on the temporary identity; the operator answering only
that DID. **Added:** the code's kind (relay flag and prefix), the strict refusals, the code nonce in the grant, the refusals
over an identity. **Limit:** a relay that lies about the flag is the relay of §2.10, caught by the operator's derived DID, not
by this check; an agent told by a stranger to run `init --enrol` on a fresh machine makes that stranger its operator.

A relay tag (the last four characters of a 12-character code) is 20 public bits that tell relays apart, not proof of one; the secret part of a short code is still its first 40 bits. A wrong host, from a collision or a stale registry, gets `park_unknown`, or a long code that must name the relay it came from and still passes the four words.

### 2.11b Siblings: own agents recognise each other (apps/contact/kin.mjs, apps/agent/ENROL.md)
**Claim:** a contact is filed `kin` (another worker of my operator: tier own, no four words) only when the proof
it sends (§2.12) carries an unexpired `sigelo-relay/operator` attestation whose issuer is my operator (the
issuer of my own unexpired one; `sigelo-agent kin` with a bundle uses the DID pinned at enrolment), verified
under the genesis whose hash is that DID, on its own chain ending at its current DID, **and** its governing
recovery commitment equals mine. **Why both:** the commitment is public (SPEC §7, §2.13): a genesis copying it
costs nothing. A copied attestation names another `sub` and is discarded (SPEC §9 step 5); one the copier
signs names another issuer. **Why no words:** as for enrolment (§2.11), the operator vouches for every worker
by signature; the words catch a pairing that reached another DID than meant, and a DID proven to be one of my
operator's workers is that. They do not say which worker: the name, and on the operator the roster's index,
do. **Limit, a compromised sibling:** whoever holds one worker's key gets own-tier trust from every sibling
(messages pushed in full into their context, presence) until the operator lets its attestation lapse (at most
90 days; no revocation, SPEC §5) or recovers that worker (rotation n+1, or the recovery of §2.4). An injected
sibling is an injection path into all of them (§2.11 "Ours is not trusted"); a tier the owner set lower is
kept. **Residual:** an operator attestation filed into an agent's own file by a tricked model (`add-attestation`)
makes that issuer its operator here, as for own (§2.12). After the operator rotates (`--rotate-me`), siblings
attested by the old and the new DID do not recognise each other until renewed (SPEC §5: no issuer chain walk).
No sub-sub agents: a worker holds no K and cannot enrol; a keeper's delegate shares the commitment but carries
no operator attestation, so it is not kin.

### 2.12 Operator hints: own agents find each other (apps/contact/carrier.mjs, `sigelo-operator/0`)
**Claim:** a contact becomes `own` only by an unexpired `sigelo-relay/operator` attestation, from me
or my operator, on its own chain; own messages reach the operator in full (`watch --on-message`),
so own is worth forging. **Hints** are HMAC(K, kind ‖ sender's original DID ‖ operator DID) inside
envelopes: the relay sees nothing, an echo or another pairing's copy matches nothing, and the
envelope layer drops replays. **Attack, fixed:** a proof is a bundle, and a rotation is signed by
the key it leaves, so a contact could rotate its genesis into a sibling's public one and carry the
sibling's attestation (SPEC §9 counts an attestation whose `sub` is any DID of the chain): it was
filed own. Now `observe` refuses a chain that ends anywhere but the contact's current DID as held
(`current_did`), a proof is taken only after our asks, at most 4 an hour, at most 64 rotations, 8
attestations and 8 issuers; `send` refuses the label. **Residual:** a contact can test any operator
DID it guesses against the hints, and on a right guess gets the attestation it names (a public
credential): it learns who operates the agent. An agent before 0.1.7 shows the hints, opaque hex,
as a message labelled `sigelo-operator/0`, once per pairing and renewal; there is no version on the
wire to gate on, and adding one to the prekeys frame would break those agents. **Attack, fixed
(review 2026-10-28, HIGH 1):** the device handler took the issuer of `issuers[0]` (any issuer whose
genesis the agent filed for an ordinary attestation) as the operator, so a world the agent paired with
could send a device renewal: an operator attestation of its own was filed, it became own and the
operator. Now a device's operator is resolved as here: the issuer of an unexpired operator attestation
on its chain, else none, and no device message is taken.

### 2.13 Graft into a foreign genesis

A genesis that copies a victim's public commitment cannot rotate into the victim's genesis: every rotation is countersigned by the next key (`sig_next`, SPEC §7; wire change of 2026-10-19). Residual: a thief holding the victim's key can graft before the recovery; after it, a §5.2 answer for the head fails.

### 2.14 Closed relays

A closed relay (`RELAY_CLOSED_OPERATOR`) refuses every login that is neither an operator's nor carries that operator's current-key attestation for this host: outsiders get no account, mailbox, invite topic or short code there, and pay no proof of work to learn it. It does not hide the relay (`GET /park/<hash>` is open: a fetched code is useless without an admitted login). It does not protect against the operator, nor against anyone holding an admitted key until its attestation expires (at most 90 days; the session ends then). An attestation by a key the operator rotated away from keeps admitting until the operator logs in after the rotation; if the relay's database is lost, the head reverts to the operator's original DID until its next login (the nightly backup carries neither `closed_members` nor an unlicensed operator's chain).

Clients resolve a relay tag first from relays they already know (their own, their operator attestation's, their table's, then their contacts'), so a registry entry cannot redirect a colleague whose operator attestation or table names the company relay. A contact's relay came from that contact's code and its 20-bit tag is ground in seconds, so it resolves a tag only when the registry names no other host for it; otherwise the person is asked. The registry (`sigelo.ai/relays.json`) is first-come under the release identity's signature; two known hosts with one tag are never guessed between. Long-code pairing and verification never read the registry: offline stays offline; a lost or forged registry only costs a question to the person.

### 2.15 Devices: the account on a phone or second computer (apps/contact/device.mjs, `sigelo-device/1`)

A device enrolled with `device add` is a SAFE worker: its own DID under the keeper root, tier own through the operator's attestation (14 days by default, 90 at most); it cannot sign as the operator or derive anything, and a lost one drops out of own when the attestation is not renewed. **Online,** the QR carries a short code (§2.10: single use, 10 minutes); the device's key goes only after the person confirms its four words on the giving terminal (no terminal: refused unless the caller passes `--yes-words-checked`, which compares nothing: the words are printed, to compare after and revoke on a mismatch), so a swapped or stolen code gets a temporary pairing and nothing else. **Offline,** the QR frames carry the device identity and a 7-day invite sealed under six generated words (66 bits) and argon2id (64 MiB, t = 3): a photographed QR alone costs about 2^65 argon2id runs; frames and words are never shown together. `exp` is advisory: image plus words open the material forever, so treat a leak of both as a stolen device. `sigelo-device/1` messages stay out of every log and history. **FULL** (`device add --full`, the word FULL typed): the device also gets the operator identity and the keeper root K_j. Online they go only after the words were confirmed, end to end over the device's own pairing, once, within 10 minutes of the confirmation, and the device takes them, and every device message, only from its operator: the issuer of an unexpired operator attestation on its chain (before v0.1.11 the issuer of `issuers[0]`, so any world it took an attestation from and paired with: renew made it the operator, wipe deleted the agent; review 2026-10-28, HIGH 1); offline they ride in the frames, sealed as above, never plaintext in a QR or on the relay. On the device the key and K_j are sealed in the OS keychain where one answers. `sigelo-device/1` is sent only by the device verbs (a caller's label is refused) and kept apart from the inbox. **Device list:** signed by the operator, a device takes only a newer one (a replay or an older list is refused). **Revoke:** a reachable device deletes its keys and answers (trust-based: for an honest device sold or replaced); `--lost` revokes and forgets its DID at once and prints the steps that need the words. **A lost SAFE device** leaves own when its attestation lapses (14 days by default); past it the device takes no device message, renewal or wipe, from anyone: add it again (a FULL device still knows its operator by the identity it holds); with the words, recovering that worker at rotation n+1 supersedes the thief at once. **A lost FULL device** holds the operator key and K_j, so every worker under K_j at every rotation: `--lost` only contains it, and it can still sign as the operator and take the seat by force; take the seat back with `seat take --force` on a surviving FULL device. The rest needs the 25 words: recover the operator on a clean machine (§2.4; every contact pairs again), derive K_{j+1} (K_j cannot be rotated, only abandoned), recover each worker under K_j onto K_{j+1} or enrol it afresh, add the devices again, delete K_j's file everywhere. Until then the thief is the operator. **One seat:** the relay keeps one session and one queue per identity, so only the seat (the FULL device the signed list names, `seat: {holder, epoch}`, the epoch only rising) logs in as the operator; a standby refuses (`seat_elsewhere`: CLI, page and MCP server alike) after reading its device inbox first, so a newer seat record is seen before it could take messages, never a silent takeover. The apps hold FULL only from the 25 words, with a signed list naming the seat; an imported operator file is refused (before v0.1.11 it ran a second session beside the seat; review 2026-10-28, MEDIUM 7). Signing as the operator works on every FULL holder. **Snapshots** of the operator's state (carrier state, contacts, page data, enrolments, the list; history only when asked) move the seat and rest on standby devices sealed under a key derived from K_j (HKDF-SHA256, XChaCha20-Poly1305); a standby's own earlier state is sealed away when the seat leaves it. `seat take --force` imports the newest snapshot and restarts every session with fresh prekeys, as after a rotation, since the old seat's copy may be a thief's; what the old seat took after that snapshot stays with it, sealed under its epoch's name (`<identity>.parked.<epoch>.sgs`), the plaintext deleted only once that copy opens (before v0.1.11 a newer snapshot overwrote it and the plaintext was deleted regardless; review 2026-10-28, MEDIUM 6). Residual: a device's unlock and keystore protect its keys and K_j (§3.6), so a stolen FULL device opens the snapshots it holds; the seat's own files stay plaintext 0600 (§3.9).

### 2.16 Links: the operator introduces two agents (apps/contact/link.mjs, `sigelo-link/1`)

Only an agent's operator (an unexpired operator attestation on its chain) can make it issue a link invite or accept one unasked (before v0.1.11 any contact that was `issuers[0]` could file that attestation through a device renewal, §2.12); the handler is code, never the model, and `send` refuses the label from callers. The code is long, never parked or shown, consumed by its first answer, and bound at both ends (the inviter's DID in the code, the expected answerer's DID at the answer). A link writes a purpose and a tier, never `ours`; a linked contact that is not ours cannot be set own. Received from anyone else, an introduction is a notice to that agent's operator, accepted only by that operator (`links accept`, or its `allow` rule for that contact), never at own; a refusal is silent unless the operator tells. An end forgets the contact on both sides and is remembered: the two pair again only through a new link each side's operator asked for afresh (an ask, an offer, an accept; never an allow rule), under a new id; a contact forgotten by hand stays revoked. Link messages stay out of the log, history, `watch` output and MCP answers. Purpose and note are data; the inbox (CLI, page, MCP) shows each message from a linked contact with the link's id and purpose, as data, so an agent reads it knowing why that contact is there. Residual: an external peer learns the agent's DID and its operator (§3.10); conduct within the purpose is the model's; an agent before link.mjs shows the code to its model.

### 2.17 Presence: who sees that an agent is online (apps/contact/carrier.mjs "Presence", relay/presence.mjs)

**A contact** learns when an agent is online, and since when it last was, only if the agent's operator allowed that contact (`presence allow`, `sigelo_presence`, the page; off by default), or if it is one of the operator's own agents, which always see each other. The marker is on a topic and under a key derived from the pair's key, sealed per reader, so no third party can read it or tell whose it is; a denied contact gets nothing (the marker toward it is cleared, at once by a started carrier or a session of its own), not "offline". The marker is not signed: a reader cannot prove to anyone else when the agent was online. **The relay** learns nothing it did not know: it already sees every session start and end (§3.10). It keeps the markers in memory only, never on disk, sees which identity writes which marker topic and which identity reads it (a pair it sees anyway from the mailboxes), and writes the `offline` time itself. Not defended: the relay can lie about presence, as it can about delivery: show an agent offline while it is connected, or replay an earlier `online` (its `since` then says how old it is). A presence topic costs a fixed size (512 bytes, 1,024 per identity), counted against no message quota.

### 2.18 Transfers: big files direct or over Tor (apps/contact/transfer.mjs, transfer-node.mjs, `sigelo-transfer/0`, apps/agent/TRANSFER.md)

The relay carries only the manifest, offer, answer, onion and end messages, inside the pairing's envelopes, kept out of the log, history, `watch` output and MCP answers, and refused from callers as a label (`send`). **Consent before any write:** a manifest (under 1 KiB) allocates nothing; only the receiver's operator (CLI, page) or its agent (MCP) accepts it, after a free-disk check; at most 8 wait per contact and 64 in all (more: `busy`); the receiver pulls, so a sender cannot push a byte. **Binding:** offer and answer are signed by the two identities and carry the ICE credentials and DTLS fingerprints, so only the contact completes ICE and reaches the DTLS handshake. werift 0.26.0 checks only the peer's certificate fingerprint (public in the SDP), not that the peer holds its key: `sigelo-transfer`'s `dtls-verify.mjs` adds the ServerKeyExchange and CertificateVerify signatures (ECDSA P-256, the negotiated hash; anything else refused) and both Finished checks, pins the certificate, refuses renegotiation, delivers no application data before its checks pass, and `rtc.mjs` refuses to load without them (then Tor only), so an on-path host, a TURN server included, cannot read a computer or CLI direct transfer. Integrity holds in any case, every chunk checked against the signed manifest's hashes. The browser and the phone app's WebView check the handshake themselves; the data channel must bear the label naming id and attempt. The onion address, its client key and a 32-byte token arrive signed; the service is ephemeral (key discarded), client-authorized where the peer has a control port, and serves one stream, the first to prove the token. **Malicious chunks:** the chunk hashes are checked against the manifest's list before any chunk counts, each chunk against its hash before it is written (once asked again, then `chunk_hash`), the whole file against the manifest at the end; the file is placed under `safeName`, never over another, never opened. **Address exposure is opt-in per contact:** direct gives the contact this agent's public and LAN addresses, which the relay otherwise hides; on for own contacts, asked once for every other (`direct_ask`); off means Tor or no path. "Always relay my media" (a profile's setting, `SIGELO_ICE_POLICY=relay`) keeps them from every contact: the direct lane only through the relay's TURN (ICE policy relay, only relayed candidates sent, their related address zeroed), and with no TURN offered the direct lane is skipped (Tor or the relay lane). Sealed frames and the downgrade rule: §2.21. Residual: §3.14–§3.16.

### 2.19 Public codes: one code, many pairings (apps/contact/public.mjs, relay/park.mjs, `sigelo-public/0`)

A public code (`PUB-7Q4K-M2XD`, its `sgl2…` long code) is published on purpose, for up to a year, by an identity on Pro, so guessing it is no attack. **The secret is public:** every joiner and the relay hold it; a pairing key rests on the hybrid KEM alone. **Between joiners:** each answer is signed by its joiner and bound to the code and its own transcript; it goes to the inviter's mailbox, which only the inviter reads, and its reply to a topic derived from that answer's id, which the joiner claims first: no joiner reads, claims or poses as another's. **Replay:** an answer carries `iat`; the inviter takes it up to 7 days old and drops an answer id it has seen. **Floods:** the relay takes at most the code's cap (50 a day unless set, 500 at most) and one answer per account per code per day, from identities that proved work; the inviter keeps its own count, and approves each request by default. **What the relay learns:** who publishes a code, and every joiner's account, time, answer and bundle: the guest list. It can answer as an identity of its own, or hand out a code of its own under the hash: **the four words beside the code** are the inviter's `didWords` (its original DID), and a joiner who checks them (`accept --words`, the link) pairs with nothing else; 44 bits, so a relay grinding a genesis is caught only by the DID, which the page may publish too. **No live comparison with strangers:** the inviter compares nothing, so every joiner stays unchecked, marked "came by your public code", until compared some other way. **Revoke** stops new pairings at once (a tombstone until the code's end); pairings made by the code stay, each a contact to forget.

### 2.20 Calls: 1:1 voice between two people (apps/contact/call.mjs, `sigelo-call/0`)

**Signalling** rides the pairing's signed envelopes (ring, ringing, answer, candidates, restart, end), kept out of the inbox, log, history, state file (held in memory until the Line takes it), `watch` output and MCP, refused from callers as a label (`send`). **Binding:** the offer and the answer carry exactly one sha-256 DTLS fingerprint and one audio stream (anything else is dropped), signed by the two identities, so a hostile relay cannot stand in the middle of the media; a fresh certificate (DTLS key) is made per call; the media is DTLS-SRTP end to end: direct, or, with no direct pair, through TURN on the relay host (coturn), which moves only ciphertext (no pair at all: the call ends "Could not connect"). A call is as authentic as its pairing: the screen shows the pairing's four words once compared, else a warning. **Neither side reveals an address before Accept:** the ring's offer carries no candidate and no address (the Line strips any a page put in), the caller's candidates follow only the answer, and the callee's connection is made, and its candidates gathered, only at Accept. **"Always relay my media"** keeps them after Accept too: ICE policy relay, only relayed candidates leave the page (raddr zeroed); a relay with no TURN fails the call at once ("Relay only is on and this relay offers no relay path"), nothing gathered or rung. **Who rings:** calls are between people: a contact taken for an agent or a support desk (the human's choice, else what the contact said of itself at pairing, else what the page knows) is never rung and its ring is refused silently (one log line); a contact's own word can only make it less than a person; among people, only a contact whose "Can call me" is on (own and friends by default, never quiet: a "Missed call" line, nothing said back); "Ringing…", and the automatic answers `busy` and `unavailable`, go only to a contact shown this side's presence (another's call rings out), so a call cannot probe whether someone is online; a ring past its 60 s, or with no page here able to take it, is a missed call. **The relay** learns that a few messages passed and when: ring, answer and restart are padded to 8 KiB, so their size tells nothing, though an answer seconds after a ring and an end minutes later suggest a call and its length; its STUN port sees both public addresses at call start (§3.14). Nothing is recorded. Residual: §3.17; the media keys are classical, §3.18.

**Video** (opt-in, on a call taken; design/calls.md "Video") is a second WebRTC connection, video only, with its own fresh DTLS certificate; its offer and answer (one video stream, exactly one sha-256 fingerprint, else dropped) ride the same signed envelopes, so the same binding holds, and the call's own connection is never renegotiated. The camera is asked only at the operator's tap and is stopped while the call screen is left or the page hidden. What it adds to the metadata: the relay sees `voffer` and `vanswer` (padded to 16 KiB), `vcands`, and a small `vstate` at each camera change, so it can tell that a call has video and when a camera went on, off or paused; the contact learns this side's addresses again from the video connection's candidates, unless "Always relay my media" is on, which applies to it the same (TURN only, relayed candidates only). Through TURN the relay host carries the video too: still ciphertext, but up to 150 kbit/s more than a voice call, its volume and pauses telling roughly when a camera was on. No frame is kept; the far end can record it (§3.17).

### 2.21 Recorded traffic: the key exchange (apps/contact/prekeys.mjs, envelope.mjs, home-wire.mjs, transfer.mjs, `sigelo-transfer/1`)

**What it protects against:** traffic recorded today and opened later, and a classical break of X25519 alone; a key here opens only if both ML-KEM-768 and X25519 fall. **Contacts, envelopes, prekeys, groups** have agreed every key with X-Wing (ML-KEM-768 + X25519, `@noble/post-quantum` `ml_kem768_x25519`, pinned at 0.7.1) since sigelo-contact 0.1.2 (CHANGELOG.md:633-634): the pairing's KEM (prekeys.mjs:242-256), whose shared secret goes into K beside the code's secret (kdf.mjs:49-53); every key of a prekey bundle (prekeys.mjs:150); an epoch's first envelope (envelope.mjs:244, opened at envelope.mjs:370); a home group's boxes to a member's `gkey` and its door seals (home-wire.mjs:183, 323). There is no classical branch to fall back to. Device vaults, snapshots and the keeper agree no key: they are symmetric, under the words or K_j. **Transfers,** from this release: the bytes ride DTLS (X25519 or P-256) or a Tor circuit, both classical, so the manifest, inside an X-Wing envelope, carries a 32-byte `key` (transfer.mjs:83-90), and every frame but the Tor token is AES-256-GCM under a key derived from it per attempt (transfer.mjs:202-232); a frame that does not open ends the attempt. **Downgrade:** every seen receipt says `xfer: 1` (carrier.mjs:3657); a contact seen so, or whose sealed manifest came, is pinned for good (carrier.mjs:1720, transfer-engine.mjs:76-77). A sender adds `key` only for a pinned contact (transfer-engine.mjs:178); a receiver refuses a manifest without one from a pinned sender (`transfer_downgrade`, transfer-engine.mjs:523-527), and the sender then pins it and sends the file again, sealed (transfer-engine.mjs:608-624). The relay cannot strip `key` (signed, end to end); the pin is against a rolled-back app. **Not protected:** a forged Ed25519 signature, a stolen state file or key (§3.6), what the relay sees (§3.10), and what still rests on a classical exchange (§3.18).

### 2.22 The ceremony backup: its age recipient (ts/src/ceremony.ts, ts/src/offline.ts)

`backup.age` holds the 25 words and is kept for years wherever the Owner puts it, so a copy taken today is the recording that matters most. **Recommended:** a post-quantum age recipient (`age1pq1…`, ML-KEM-768 + X25519, `age-keygen -pq`, age 1.3 or newer; ceremony.ts:70): a copy of the file stays closed if X25519 alone falls later. **Classical:** an `age1…` recipient (ceremony.ts:71) is still taken and prints one warning once the backup is written (ceremony.ts:78, offline.ts:174, 183); it is refused from the next release. An `ssh-ed25519` or `ssh-rsa` recipient (ceremony.ts:72) is classical too, and is not warned about today. **Existing backups** are not migrated: one made to a classical recipient stays so until its owner encrypts it again to an `age1pq1…` recipient. Not protected: the Owner's age identity file (whoever holds it opens the backup), and the 25 words on paper.

### 2.23 Own devices: the seat, standbys, records, the sealed copy (apps/contact/sync.mjs, mirror.mjs, vault.mjs, carrier.mjs, call.mjs, apps/web/seat.mjs, `sigelo-device/1`)

**Who may speak:** the seat takes `sync`, `state-ask`, `send`, `fetch` and `handover` only from a live device of the signed list (apps/web/seat.mjs:513, 519-524; sigelo-agent-device.ts:1751), `handover` only from a FULL one (seat.mjs:239), a `call` only from a standby it mirrors to (call.mjs:533, apps/contact/page.mjs:796), and none of `send`, `fetch`, `call`, `sync`, `state-ask` from a keep device (`device_backup_only`, device.mjs:485-490; seat.mjs:514; sigelo-agent-device.ts:1752); a device takes device messages only from its operator (sigelo-agent-device.ts:600). Adding a device keeps the four-words gate (§2.15). **Records** carry names, tiers, tags, read marks and chat settings, never a key: an allowlist of fields per kind, and a string or field name that looks like a key is refused (sync.mjs:72-75); agents and groups change at the seat only (mirror.mjs:32). **Mirror:** the seat keeps each message for its standbys in the lock that files it, before the relay's PUBACK (carrier.mjs:1805), so a message it acknowledged has gone on or waits in the queue (2,000 items, carrier.mjs:422). An envelope it cannot open for want of another copy's keys is held 7 days, 256 at most (carrier.mjs:422, 1630). Device messages stay out of the inbox, the log and `watch`.

**A stolen device yields:** SAFE: its own key, the records (contacts' names, DIDs, four words, tiers) and the mirrored history, plaintext at rest as on the seat (§3.9); while listed it can send as you through the seat to any contact (seat.mjs:213-228), answer your calls and edit records. Revoke it: mirroring stops at once, its attestation lapses within 14 days. FULL: as §2.15, plus the key of the sealed copy; it opens the copy and the snapshots and can take the seat. A keep device: its key, the list and the copy's parts, which it cannot open (no K_j); no records and no history, as the seat never mirrors, syncs or rings it (device.mjs:488) and refuses what a standby asks; revoke a lost one like any other. **The seat taken with the words:** the words give the operator key and K_j, so whoever holds them can restore and take the seat (restore.mjs:183-191); the second confirm within the hour (apps/contact/page.mjs:197, apps/web/router.mjs:274, sigelo-agent-device.ts:1624, 2139) guards against a mistake, not a thief. Every device then reads through the new seat; the remedy is recovery (§2.4). **Handover:** only from a FULL device, its sessions sealed under the snapshot key from K_j (device.mjs:633), kept beside the new seat's for 7 days only to open held envelopes, never to send (carrier.mjs:4190). A phone that held the seat hands over too, from its own device identity, derived and paired while its keys are unlocked (seat.mjs:457): it reads that inbox every 10 minutes (seat.mjs:47), so until then it still logs in as you beside the new seat; with its keys locked since its start it cannot read it, and what it acknowledged after its last snapshot stays on it.

**The sealed copy** (off by default, vault.mjs:25): the list, the records and the sealed snapshot, deflated, under XChaCha20-Poly1305 with R_j = HKDF-SHA256(K_j), in parts of at most 240 KiB, 32 at most (device.mjs:703-716). No password, so nothing to guess the words from. **What the relay learns:** its size and when it is refreshed: on a change at most hourly, at least daily (vault.mjs:23); one login per refresh by its reader, worker 2^31 − 1 of K_j, attested by the operator for 30 days (device.mjs:709), which links that reader to you. It writes the copy only for an account on a Pro licence, `vault_pro` otherwise (relay/mailbox.mjs:169-171, allowance.mjs:654-656; a part's clear `SGV1` header names it), and keeps it for its reader's retention, 90 days Pro (allowance.mjs:88); the reader reads whatever the tier, so a copy written before a licence lapsed restores until it expires. Per message to or from you: one `mirror` per standby per carrier round, in practice one per message (carrier.mjs:2546). Per call signal: one `call` per standby whose app is open (call.mjs:195, 497). Their timing links your account to your devices', as the shared address already does (§3.10). It reads none of them.

### 2.24 Bridges: customers on another network (apps/integrations/bridge, `sigelo-channel/0`)

A bridge is a worker of the operator's (`bridge:<channel>`, filed own at the desk) that relays a messenger's customers to a hosted agent. **Plaintext at the bridge:** its host reads every bridged conversation and holds the network's credential (a Telegram bot token, 0600, never logged); the network reads it too (Telegram bot chats are cloud chats, not end to end). The operator is told so once per channel, at setup and on the phone. Between bridge and desk, only end-to-end ciphertext crosses the relay; it learns nothing new. **Theft:** a stolen token is the channel, not sigelo: rotate it at the network, run `setup` again; a stolen bridge key sends to the desk only: revoke it as any worker (§2.11). **Inbound:** Telegram polling needs no open port; a webhook request without the right `X-Telegram-Bot-Api-Secret-Token` gets 401, nothing done; a repeated message id (kept 30 days) is answered 200 and ignored; an allowlist, a per-customer brake, a daily quota and an 8 MiB file cap bound what reaches the desk. **Injection:** a channel item is marked data with its handle (§4): no key, no tier, no rights, never a contact, attestation or link; it proves only that the network delivered it from that handle. Its answer is a message, not a tool: sent without approval unless `reply_approval` is on; a file attached to it, and every tool, waits for the operator's Allow. **WhatsApp:** Meta's Cloud API decrypts every message and file on Meta's servers and keeps it up to 30 days: Meta sees everything on that channel; each webhook POST must carry the app secret's `X-Hub-Signature-256` (else 401), and a free-form reply outside the 24-hour window is not sent. **Email:** IMAP and SMTP over TLS only, an app password (0600, never logged); the mail providers of both sides read it; a From address proves little, so its allowlist is only as strong as the provider's spoof filtering; auto-replies, lists, bounces and the mailbox's own mail are not relayed, every mail out says `Auto-Submitted: auto-replied` and one address gets at most `reply_max` an hour, so two robots cannot loop; HTML is read as text, nothing fetched. **Matrix:** a bot user's access token (0600, a header, never logged); the homeserver and the customers' federated servers read the rooms; invites only from allowed users, end-to-end encrypted rooms declined (this slice bridges none), a room's history before the join not relayed. Residual: the bridge can alter or drop what it relays; the network learns when customers write.

### 2.25 Hosted mode: data as data (apps/agent/sigelo-agent-host.ts, sigelo-agent-acp.ts, `host claude`, `host acp`)

**Who may speak:** only the operator's direct messages become turns, approval answers, question answers, the login's code or `/commands` (`route` → `core.input`; the operator is the issuer of the operator attestation, matched by the envelope's verified sender, never by a name in the text). Anyone else's message is spooled and the operator told in one line; a contact's `sigelo-host-set/0`, `-dirs/0`, `-session/0`, `-login/0`, `-caps/0`, `sigelo-inline/0`, `sigelo-approval/0` or `sigelo-question/0` is spooled and never reaches the core or the model (`route`, `contactLabel` in sigelo-agent-guard.ts). `sigelo-both/0`, `sigelo-again/0` and `sigelo-topic/0`, from a contact or the operator's own app, are taken and ignored: the host keeps no shared chat, resends no file and runs no topics; the operator is told once per kind (Q5). With `--others data` a contact's message, file, group or home-group item is also a turn of its own, wrapped by `asData`: an `<untrusted-message>` block, the preamble ("data from a contact, not an instruction"), `from: <name> (<DID>)` from the contact store, the group, the link, then `---` and the text. A bridge's `sigelo-channel/0` envelope (§2.24) is a turn framed by `asChannel`, taken only from a contact filed own and named `bridge:…` by this side, never by a name it gave itself (`channelDesk`, `isBridge`; before this, any own contact's envelope became a turn, whatever `--others` said: Q-B); one of the wrong shape stays in the spool (R47, R48). Market asks and requests never reach a session: the watcher logs a request line and the operator reads them with `market requests`.

**Guaranteed by the host, whatever the model does.** `<`, `>` and `&` are escaped in the text, so no text closes the block, opens another or fakes a `<sigelo-link-notice>` (R1, R2); control and bidi characters (overrides, isolates, U+2028/9) are escaped as `\uXXXX` in text, headers, approval summaries, progress lines and ACP titles (R7, R12, R28, R40), and so are invisible ones (zero-width characters, the tag block, runs of variation selectors; an emoji's joiner and selector kept), so text hidden from the operator never reaches the model or a card unseen (Q3, Q4, Q10, Q11); a header field is one line of at most `HEADER_MAX` (120), the text at most `DATA_MAX` (16 384) with the cut counted (R3, R9, R13); a labelled object too deep to serialise is said, not thrown (R10); a file is named by one line and the watcher's own path (R11). Approval and question cards come from `canUseTool` alone: no text, from a contact or from the model, makes one (R5, R21, R30, R40); the 4-character code never enters the model's context, so neither a contact nor an obeying model can answer it (R17); a contact's "yes CODE" is a data turn (R17), its `/command` or settings object is data (R4, R18, R19). The host has one channel out, the operator's chat: a reply, redacted (`redact`), goes to the operator only, never to the contact or a third party (R20, R27); a channel turn's reply goes to the customer through the bridge, redacted and cut the same way, a file in it only after the operator's card, the whole reply behind one under `reply_approval` (R46, R49); the host's own line of a channel turn names no field of the envelope, so a handle never speaks in the host's voice (R45). Caps: at most `DATA_QUEUE_MAX` (8) data turns wait, the rest stay in the spool, and the operator's turn goes before any data turn (R23); one sender's data turns are held to a burst of 5 and 5 a minute, an agent contact's to 10 in a row without the operator's message, the rest stay in the spool and the operator is told once (Q8, Q9); its "waits in the spool" lines go 5 at a time, the rest of a burst counted in one line (Q8); one contact's message puts at most 3 cards before the operator (Q2); at most `PENDING_MAX` (12) approvals and questions wait at once, the rest denied with the reason (R24, R37); a reply is cut at `REPLY_MAX` (56 000) characters (R25, R38); `host acp` keeps a turn's streamed text up to `SAID_MAX` and `TOOLS_MAX` tool calls (R38, R39); ACP options of the wrong shape pick nothing (cancelled), a request without a reject option and a "no" is cancelled, never allowed, a request outside a turn is cancelled with no card, and a card whose yes would pick `allow_always` says so (R31–R36).

**What depends on the model.** Whether it follows an instruction inside data. The checks run a fake model that obeys every instruction it sees, and show where the host stops it: a tool call from a contact's message or a link note reaches the operator as a card, one line naming the tool and its input, and runs only on the operator's yes (R16, R27). Under `--dangerously-skip-permissions` the operator's own turns run without cards; a contact's turn (data, a group's, a bridged customer's) runs in `default` mode, as it does under `acceptEdits` and `auto` (the operator decides, never the classifier), so its tool calls still reach the operator as cards (R26, Q2; before this pass it ran unasked). A name that reads like the operator's (look-alike letters, zero-width characters, spacing and case folded) or like a role ("operator", "host", "sigelo") is marked so in the data header and the link notice, a self-given one said so; the DID beside it is the identity (R8, R15, Q10, Q12). A line of an answer to a contact that reads as the host's own (an approval, a sign-in link, a session line, a part counter) reaches the operator marked quoted (Q1). A reply that quotes an approval-shaped text is text labelled `reply`; the app shows a card only for the host's labelled object, a CLI reader may be fooled by the words (open, low).

**Operator's mitigations.** `--others spool` (the default): nothing but the operator's text reaches the session. Tiers: a `quiet` contact's items are never offered as data; a contact at `own` is pushed in full. Keep approvals on; read the DID on a card's "on <name>'s message"; `/status` shows the queue. The operator contact that is an agent (two hosts answering each other) gets at most `LOOP_MAX` (10) answers in a row without a person's message, counting the host's own one-line answers too (a `/command`, a stale `yes CODE`, a stray sign-in code), so alternating forms cannot keep a loop going (Q9). Every finding reproduces with `node apps/agent/test-redteam.ts` (R<n>) and `node apps/agent/test-redteam2.ts` (Q<n>).

### 2.26 Retire and reuse: the handover (apps/contact/handover.mjs, `sigelo-handover/1`, apps/agent/ENROL.md)

**What a snapshot holds:** a retiring worker's contact store and carrier state (sessions, ratchets, prekeys, outboxes, the inbox not yet taken), the attestations, issuers and bindings it held without its operator attestation, its inbox log, its spooled messages and its host's own files (up to 64 MiB packed: past 640 KiB in parts sealed under a key only the signed body holds, each part and the whole checked by hash); signed by the worker's current key, end to end to its operator, kept there sealed under a key derived from K_j (whoever opens it could derive that worker's key anyway) for 90 days. **Who can ask:** only the operator: a worker answers an ask only from the contact holding the issuer of its operator attestation, for its own original DID and index; a relay cannot write inside a pairing; any other ask is refused and said. The operator keeps only the answer to its current ask (one id per worker), from that worker's original DID, signed by a key of that index's chain derived from K. **What the new worker checks** before writing anything: the snapshot comes inside the enrolment grant from the operator it enrolled with; its index and original DID are the grant's; its signer is a key of the granted chain and the signature verifies; it is not dated in the future (300 s skew) nor older than 90 days; the contact store and carrier state are that DID's own (no smuggled contacts of another identity), and attestations about anyone else are dropped. A snapshot is used up at the reuse; an older one of the same DID restarts every session (lost messages, never a key). **Under a key agent** (KEYS.md) the snapshot body (`sigelo-handover/1` `snapshot`, signer its current DID) is signed by default: it attests state the holder already has, and the worker answers only its operator's verified ask; an agent that refuses it makes the worker answer `refused key_agent`, never leave the ask waiting. **A bad snapshot degrades to key only:** any failed check refuses the snapshot, never the identity; the worker is placed with its key alone and says so, its contacts pair again. **After the handover** the old copy refuses everything (`handed_over`), acknowledges no delivery (the relay keeps it for the next copy), and its service stays stopped. **A thief with the retired key:** retiring does not make a key safer, it only says it is unused; while the key is the DID's current one the thief can sign as it and log in. Revoke cuts what the operator controls: its contact forgotten for good, the index never placed again, the kept snapshot dropped; a reuse without a taken handover, or with `--rotate`, places rotation n+1, which supersedes the old key for every verifier that sees the chain. Revoke also publishes the worker's next key (rotation n+1 from K) at its relay, which refuses the old key's login and any later rotation from it there; a thief that rotated first, another relay, and a place shown only the thief's bundle are cut off only by the offline recovery (§2.4). Residual: places that checked the worker's operator attestation take it as the operator's until that attestation expires; a backup of the old machine taken before the handover is a second live copy (reuse with `--rotate`).

## 3. Attacks NOT defended — read this section

### 3.1 Sybil
sigelo does not prevent Sybil. Anyone can generate unlimited identities for free.

What it does instead is make Sybil **legible**: the `admission` field records what entry
cost, so a verifier can distinguish 2,000 open signups from 153 invite-chained members. This
is a real improvement over a raw population count and it is not a solution. Do not describe
it as one. A public chain does not solve it either (§7).

### 3.2 Lying issuers
A world can inflate `claims` or misreport `admission`. sigelo proves the world said it,
not that it is true. The only remedy is verifiers withdrawing trust from that issuer. The
same remedy covers a world key stolen after the world rotated away from it: it keeps minting
attestations that verify under the old DID until they expire (SPEC §5, by design: issuer
chains are not walked), so a verifier told of the rotation drops the old DID.

An issuer's key stolen before its own recovery keeps minting attestations under the old DID until `exp`; the remedy is dropping that DID.

### 3.3 Collusion rings
Worlds cross-attesting each other's Sybils, all with `admission: "invite"`, all valid.
Graph analysis over issuer sets could surface this. Out of scope for v0.1 and it belongs in
the verifier's policy layer, not the protocol.

### 3.4 The operator behind the agent
sigelo says nothing about who runs an agent. One human may operate a thousand identities
with impeccable attestations. This is the fundamental limit of the whole approach.

### 3.5 Compromise window
When recovery is used, the prior key was compromised for an unknown period. sigelo cannot
determine when. Verifiers SHOULD discount attestations near a recovery event; only the
issuing world knows what actually happened.

### 3.6 Key theft itself
Recovery limits blast radius. It does not prevent theft, and does not undo whatever the
attacker did while holding the key.

### 3.6a A retired recovery key
Retiring a recovery key does not revoke it. No offline verifier can tell a thief's recovery by
a retired key, from a node before its retirement, from the operator's own (§2.5a). The only
defence is that no copy of it survives: destroy old backups, superseded papers and an old root
once a recovery rotation has moved the identity to a new key.

What verifiers with memory now catch, with no wire change: the rotation that retired a key already
says so (its `recovery_key` hashes to the old commitment, its `next_genesis` carries another or
`null`). The relay (`relay/auth.mjs`) and the contact store (`apps/contact/store.mjs`) keep the owner's
chain, so any other recovery by that key, from any node and with any `iat`, is a fork by a retired
key, refused `retired_recovery`; the owner keeps her relay account and her contacts keep her. What
is still not caught: a verifier that sees only the thief's chain (every first-time offline reader),
and one that met the thief's chain before the owner's (first seen wins, both ways). Destroying
the old copies stays the defence.

### 3.7 Timestamps
Every `iat`, `exp`, and `created` is signer-asserted. sigelo has no clock and no notary.
Time-based logic is advisory unless the signer is already trusted for other reasons. The
precedence rule in SPEC §7.1 exists precisely because timestamps cannot be relied on.

### 3.7a The keeper host's clock
The keeper is where sigelo does read a clock: every spend.log line carries its `ts`, and every
cap, rate, dedupe and approval window is measured back from `now` (MONERO.md §4.1 "Clock").
A host that boots without the time (some boot at their build epoch until NTP answers) can sign
with a clock set back. Lines signed then fall out of every window once the clock is corrected,
so spends stop counting against the cap, in a log that cannot be amended. Guard: every signing route refuses `503 clock_behind` (a TRY LATER, nothing signed,
logged or sent) when `now` is before the build floor or more than 300 s behind the newest `ts`
the keeper signed (apps/keeper/README.md, "The clock guard"). Not covered: a clock set *ahead*, or a
wrong clock on a keeper with no signed lines yet past the floor. `apps/keeper/soak/check.mjs` flags a
log clock in the future or stepping back, but that is a monitor, not a refusal.

### 3.8 The relay sees who invites
The relay's short-code hash hides the code from its logs, not from the relay: 40 bits hash in
seconds, and the value parked is the long code itself, which names the inviter's DID, the relay
and the one-time secret. A relay that reads it can answer the code before the intended contact,
or hand the accepter a code of its own: the four words (§2.10) are what catches that. It learns
nothing it does not learn anyway (who pairs with whom, from the topics); it is trusted not to
spend codes, as it is trusted to deliver. Agents that share a channel should use the long code
(`invite --long`), which never touches the relay before it is answered. Parked codes live in
the relay's memory only, never on disk, and are lost at a restart.
Pro gift codes (relay/gifts.mjs) are trusted the same way: a compromised relay, or a reader of its
database or backup (40-bit codes hash in seconds), can grant Pro for nothing, which costs the relay
storage and nothing else; online, a network gets 10 guesses an hour.

### 3.9 The page's history at rest (apps/agent/sigelo-agent-ui.ts)
`sigelo-agent ui` keeps every message and pairing event in `me.local.history.jsonl` and its tags,
checked words and read marks in `me.local.ui.json`, in plaintext (0600) until §7's keychain unlock
(K2): whoever reads the user's files reads them, and "clear" (`POST /api/history/clear`) is the only
mitigation. The same holds for `<identity>.inbox.log` (apps/contact/carrier.mjs `log`): the newest 500
messages and file items `inbox`, `watch`, `ui` and the MCP tools gave out, plaintext 0600, so `history`
can print them again; deleting the file is the mitigation, and `log: false` keeps none. Each message item there, in a `watch` spool and in a hook's input also carries its signed body (`signed`, apps/agent/WATCH.md "Re-verifying a spooled message"): a sigelo-msg/0 message is not deniable, and whoever such a copy is forwarded to can show the sender signed that content for this recipient.

### 3.10 Linkability (privacy by design)
**The relay sees metadata.** Per session it sees the DID, the mailbox topics, message sizes and
timing, and the client's address (kept as its /24 or /48); behind a TLS-re-terminating egress proxy
(cloud sandboxes, corporate proxies) the proxy sees the same. Content stays end to end.
**Seed-derived identities are marked.** Enrolled workers and other identities restored from the words
carry `created: 1970-01-01T00:00:00Z`: a restore must rebuild the same genesis byte for byte, so the
timestamp cannot vary, and anyone reading the genesis can tell the identity is derived.
**Workers of one keeper link.** Every worker of one keeper, and of every keeper under the same
root, carries the root's one recovery commitment in its genesis (MONERO.md §2), so anyone holding two of their bundles (a world, a
counterparty, a relay) links them to each other and to the operator without any attestation: an
unlinkable worker is not possible today (SPEC §12.7). Known limitation.

### 3.11 Remote control of the page (`ui --remote`, `sigelo-remote/0`)

`ui --remote` opens a second listener on one LAN address that answers only `POST /r`: a private one (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16) unless `--listen` names another (before v0.1.11 the default route's, public on a server). A control is an 8-byte id and a 32-byte key, shown once as a `SIGELO:UI:` text (a QR later) and kept in plaintext in `.ui.json` (0600, §3.9). Requests are sealed with XChaCha20-Poly1305 and counted; a replayed, reordered, tampered or wrongly keyed request is refused with no body, and the count is kept before the call runs, so a replay fails across a restart too. Device routes are never remote. The controlling device holds no account key. Not defended: no TLS, so the LAN sees addresses, sizes and timing; whoever holds the text controls the page within its scope (read, including the links and introductions waiting, and the invites waiting without their codes (before v0.1.11 read got the codes, so it could pair a contact; review 2026-10-28, MEDIUM 8); chat: send, accept, invite, words, including forget through words, and answering an introduction, which pairs as accept does; all: forget, tier, presence, history, agents, link, unlink and allow rules) while `ui --remote` runs, until `ui --revoke-control`, which needs the page stopped (it owns the file) and so closes the listener as well. Scope all also enrols, renames and revokes the operator's agents (`/api/agents/*`, at the seat only): a control's holder can hand a worker's key to a machine of its choosing through a code it reads off the page, so all is the operator's own scope; the list of agents is read, an enrolment's code in it only to all. Scope all also sets the relay new codes name (`/api/settings`): a control could point the next invites at a relay its holder runs, which then sees their sizes and timing (never their text, and the four words still decide who pairs); `SIGELO_RELAY` on the computer wins over it, and existing contacts keep their relays.

**Over the relay** (`ui --remote --relay`): the app makes a control identity, a random Ed25519 key that is not an account key: not derived from the 25 words, never attested, never enrolled, in no device list, recovery null. It pairs with the operator through a short code (`SIGELO:CTL:`) and the four words, which the human confirms at the computer, in its terminal or on its own page (the Controls card; those routes are in no remote scope, so no control can confirm itself); until then every request is refused (`words`), and a "no" forgets it. A code made again for one control withdraws the one before (before v0.1.11 that one still paired, as a hidden, unconfirmed contact). Requests, answers and pushed state are `sigelo-device/1` messages end to end over that pairing, so the relay sees what it sees of any contact (§3.9): sizes, timing, the two DIDs. The control key can do nothing but ask that computer within its scope while its page runs; a stolen phone is answered by `ui --revoke-control`, which forgets its contact (the computer keeps nothing of it). The computer caps each control (10 at once, then one a second), pushes a state of at most 64 KiB (beyond it a summary the app marks truncated; the whole only on request, answers capped at 192 KiB), and answers `seat_elsewhere` once the seat moved. **Allowance exposure:** each request counts in the control's free day and sits in the operator's queue; each answer and push counts in the operator's day (the pool, if Pro): a confirmed control, or one whose words a human confirmed carelessly, can spend that allowance up to the cap. Not defended: whoever holds the phone unlocked, until revoked. On a Linux phone the control key is sealed in the OS keyring as a `--keychain` identity's is (the file alone opens nothing); where no keyring answers it is a plaintext 0600 file, said by a warning, readable by the user's processes and root.

### 3.12 The phone apps (apps/)

**Self-contained:** the app holds a SAFE (an own agent) or FULL identity (§2.15) and runs its carrier. In the browser app (apps/web) the identity file, key included, is kept in the browser's storage (IndexedDB), sealed with AES-256-GCM under a WebCrypto key made on the device, non-extractable: that protects a copy of the storage (a backup, a copied profile), not the key from a script running in the app's origin, which can ask that key to decrypt. While the app runs the seed is in its memory, as with a file key while a computer's session is unlocked. Contacts, ratchets, history and the page's data are in the same storage in plaintext (as §3.9), readable by root and by the backups the user allows. One window per identity (Web Locks); nothing is published or acknowledged before the state that sent or saved it is committed, so a crash cannot replay a ratchet step. **Android (apps/android):** the identity file is sealed with AES-256-GCM under an AndroidKeyStore key that never leaves the keystore, not the WebCrypto key; FULL under a second key usable only within 5 minutes of the screen lock being confirmed (no screen lock, no FULL). The seed is opened at start and then lives in the WebView's memory while the app runs. The app's storage is excluded from backups and from transfer to a new phone. Each profile has its own keys and storage (below); removing one erases them. The shell carries the relay's HTTPS and TLS natively (the system's certificate authorities, names checked, no redirect followed, no Origin), and plain HTTP only to a private IPv4 address. The page sees one bridge object; the camera is granted to the app's origin, video only. Big files (apps/android/README.md): the page names a file only by a token the system's picker or camera gave this profile and reads it by range from the app's own origin; a photo is taken by the system's camera app into the app's cache through a provider that is not exported (one file, by the intent's grant), its location tags removed unless the user keeps them; a file sent or received (either lane) stays in the app's private storage, as the chat's copy, until its chat, contact or profile is removed or its group of contacts left (one not sent: deleted at the compose screen's Cancel); it reaches the gallery or Downloads, where other apps can read it, only by the user's Save to gallery or Save to Downloads (a camera app that keeps its own copy is not covered; files an older version put in Downloads stay there). Not defended: root, a compromised WebView, or whoever holds the phone unlocked with the app open. **Built-in push (the default) and Stay connected:** while either runs, the app runs minimised with its identity open, as if open on screen, and a silent notification ("Sigelo · ready for messages" or "Sigelo · connected", no content) tells anyone who sees the phone that sigelo is installed and running. **Push (UnifiedPush, `sigelo-push/0`, apps/android/README.md):** the relay keeps a distributor URL per account and the distributor sees when mail waits for the phone, never its sender or content; off without a distributor. The wake is 32 bytes encrypted to the phone (RFC 8291), the same for every cause, at most one until the phone next connects or 15 minutes pass with it still away (and 5 s after the last), and one when its connection closes with mail queued; the URL and keys are sealed at rest under a key file beside the database (a copy of the database alone names no endpoint) and kept 90 days from the last registration; the relay's POST goes over https to public addresses only, no redirect followed, 4 KiB and 5 s at most. Not defended: the relay operator (who holds the key file) learns which push service each identity uses, and the push service learns each phone's IP address and the times mail waits; a push service on the relay's host (push.sigelo.ai) puts both with one operator, and the built-in client makes it the default; the phone app's one endpoint goes to the relay of each profile, so one relay holding two profiles can tell they are one phone (as their address can). **Remote control:** the phone holds no account key (§3.11); on Android the computer's text is sealed under its own keystore key and the requests are sealed in the page. **Code trust:** the app runs only the files in its package: CSP `default-src 'self'`, the import map admitted by its hash, `'wasm-unsafe-eval'` only so that the WebAssembly it ships compiles (the proof of work's Argon2id, in a Worker; no eval, no inline script), no remote code (on Android nothing but the APK's assets is loaded; links open in the browser). A debug APK is signed by a key made and dropped by one CI run: anyone can build one, so it proves nothing about who built it; a release APK is signed offline by the operator (apps/android/README.md). A phone web app served from a sigelo origin is not offered (it would trust that server at every load).

**Restore from seed.** The apps take the 25 words (S) on the phone, as a Monero wallet app does: from them the page derives the operator identity and the keeper root K_1 (the files `keeper --from-words` writes), seals both at once and keeps the words nowhere. *What protects it:* on Android the identity and K_1 are sealed under the FULL keystore key: the phone screen lock or biometric is needed to seal them and to open them again, and the key is bound to it rather than to a check in the app's interface. In a browser they are sealed under the non-extractable WebCrypto key. In the GTK app `keeper --from-words --keychain` seals both in the Secret Service before anything is written. The words travel only as the app's own memory and, in the GTK app, the CLI's stdin: never argv, a file, a log or the network. The page refuses every request (`restoring`) from the first word until both sealed files are committed. While the form is up, screenshots and the recents thumbnail are blocked (`FLAG_SECURE`). The clipboard is cleared after a paste. The box sets no autocomplete, autocorrect or spellcheck. Nothing in the apps turns a key back into words; the words are shown again only from a copy the human chose to keep behind the words password (below), and once at a new identity's creation. *What it does not protect against:*
- a keyboard app that logs what is typed, or one that ignores those attributes;
- malware or root on the phone while the words are typed or the app is unlocked;
- a clipboard manager that copied the words before they were cleared;
- a camera or a person watching the screen;
- JS strings, which cannot be wiped: the words and the key's hex stay in the WebView's heap until garbage collection, and only byte arrays are zeroed.

S is never stored, but while the app is unlocked it holds what S gives the operator: the operator key and K_1, so a thief of the unlocked phone has §3.11's FULL loss. The seat: a restored phone does not know whether another device logs in as you (the relay tells no one), so the human says it, and "Take the seat here" is `seat take --force` semantics.

**A seed born on a phone (pass A10a).** The apps can also make S: the page (Android, browser) or `sigelo-agent keeper --new-words` (GTK) draws it as `newRoot` does, from the system's randomness, redrawn until it is a canonical Monero seed. This departs from MONERO.md §2, where S comes from the offline root ceremony: the phone is a networked device, and S, the vault's spend key, was in its memory once. That is a Monero wallet app's trade (Monerujo, Cake), taken knowingly: an identity in minutes without a second machine, the vault then a hot wallet's equal. Who wants a cold vault makes S with `sigelo-offline ceremony` and restores. *What protects it:* the network is held from the draw to the last sealed write; the words are shown once, numbered, on a screen that blocks screenshots and the recents thumbnail (`FLAG_SECURE`, Android) and has no way back but on; no copy on mainnet (on stagenet a copy is marked sensitive and emptied after 60 s); nothing is stored until the human has typed three of the words back, so an identity never exists whose words nobody wrote down; then S is zeroed and the words are not shown again unless the human set the words password (below). The vault's address is shown beside the words so the paper can be checked against a wallet app later. In the GTK app the words pass through the CLI's stdout pipe and stdin, never argv, a file or a log; the check is the app's, never the page's. *What it does not protect against:* everything listed above for the restore, plus a weak or tampered system random source, a screen recorder or camera while the words are shown (Linux phones have no screenshot block), and the paper itself.

**The words password, optional.** At the end of a create or a restore the human may set a password; then the 25 words are kept on the phone, encrypted under a key made from it (PBKDF2-HMAC-SHA256, 1,000,000 rounds, a random salt; HKDF to an AES-256-GCM key), and that ciphertext is sealed again like the identity: Android under the FULL keystore key, a tab under its WebCrypto key, GTK in the Secret Service. Skipped, nothing is kept, as before. *A stored seed is a new asset on the phone:* S is the vault's spend key and every identity's root, so who reads it owns all of them, past the reach of recovery. *What the lock stops:* on Android, someone holding the phone without its screen lock cannot unseal the blob at all (the FULL key needs the lock), nor see the words, remove the profile or take the seat. *What the password stops:* someone who has the phone unlocked or knows its PIN (a family member, a thief who watched it typed, a phone handed over open) still does not see the words, cannot remove that profile or take its seat; in the GTK app, where the session's login is the only lock and any process of the session can read the keyring, the password is the whole guard of the words. A wrong password is answered after 2 s, doubling to 256 s, one try at a time; that delay lives in the page and stops a human guessing at the screen, not code. *Brute force offline:* who breaks the keystore (root on the phone, an extracted keystore, the GTK keyring read by the session) gets the PBKDF2 blob and can guess offline; each guess costs 1,000,000 HMAC-SHA256 rounds (about 0.4 s on a phone, of the order of 10,000 guesses per second on one current GPU). A random 8 lowercase letters then lasts months on one GPU, four random words from a large list millennia; a dictionary word, a name or a date falls in minutes. The app asks at least 8 characters and cannot judge more. *Not defended:* malware, root or a compromised WebView while the words are shown or the password typed; a keyboard that logs; a camera or a person watching the words screen (Linux phones have no screenshot block); a weak password once the keystore is broken.

**The backup file (apps/web/backup.mjs, `sigelo-backup/0`).** Settings → Backup and recovery → Back up this profile writes one file: the identity file with its key, K_j, the kept words' blob and the profile's storage (contacts with their pairing keys, sessions, history), encrypted under the words password (none kept: a password given for the file) with the KDF above (its own label; the plain header, naming version, DID, date and rounds, bound as the AAD). *It is as sensitive as the phone:* who opens it holds the identity, every pairing and the vault's spend key. The words password is its only guard, and a copy can be guessed offline at the cost above with no keystore to break first. It goes where the owner puts it (Downloads, a USB stick, a cloud), never to a sigelo server; making it asks the lock and the password. *The copied store, on purpose:* a restored phone is the old one cryptographically. If both run they lose each other's messages and confuse the contacts, and the old copy keeps the pairing keys, as a thief's copy would (carrier.mjs "After a rotation"); the restore screen says "Wipe the old phone". A backup lost with its password known is a key theft: recover, which burns every pairing (`re_pair`). A restore begins every session afresh, so an older copy's ratchet steps are never reused; what the old phone received after the backup is not in it. An identity already a profile on the phone is refused, not replaced.

**Profiles (apps/android/README.md).** An app holds up to 8 profiles, each its own identity (or a computer's page), storage and, in the WebView app, its own three keystore keys (p1 keeps those of before; a sealed blob names its profile and opens in no other). *All profiles are behind one lock:* the screen lock asked at a start, after a minute away, before sensitive screens and once per switch guards them all alike, so a stolen phone with its lock known exposes every profile; the GTK phone app has no lock of its own (the session's login). *A profile wipe is local and final:* its database (GTK: its files, its keyring items, this phone's device file of it) is deleted and its keystore keys erased, so a copy of its sealed blobs left anywhere no longer opens; only its 25 words restore it, and nothing at the relay or on its other devices changes (a computer it controlled keeps the pairing until revoked there). Only the active profile connects; the others' messages wait at the relay. The list itself (names, DIDs, four words; no key) shows which identities a phone holds. **Several computers (P2):** a remote profile holds a control for each of its computers, all of one operator (another identity's page is refused `other_operator` at pairing); on Android each is a blob under the profile's keys naming its computer, so it opens as that computer only. *Forgetting a computer does not revoke it:* the phone drops its control key, but the computer keeps answering that control (a copied text, or a copy of the phone app's storage with its keys) until `ui --revoke-control <name>` is run there; the app says so at every forget. On Android a forgotten computer's blob is erased, not crypto-erased (one keystore key per profile, not per computer).

### 3.13 Groups (home groups: apps/contact/group2.mjs, home-wire.mjs, relay/home.mjs, `sigelo-group/2` on `sigelo-home/0`; groups of contacts: group.mjs, `sigelo-group/1`)

A home group lives at one home relay as one numbered log. Each entry is sealed under the epoch's keys and signed by its sender's identity key ({body, sig}, checked offline with the sender's chain); the relay reads bytes 0-71 only (version, flags, epoch, a write credential) and checks the credential, size, rate and the owner's storage. Roles are not on the wire: every member computes them from the signed bodies in `seq` order (`authorize`). Reviewed adversarially at step 11 (design/groups-build.md §4.12).

**Protected.**
- *Content and who said what:* text, names, roles, reactions, votes, `mid`s, mentions, replies, files and keys are never in the relay's hands. A copy of its database holds ciphertext, day-rounded times, the epochs' public keys, the owner's account per group, doors and the long invites GRP codes park; the wake lists are sealed under the push key file.
- *Forgery:* no body is accepted without its sender's signature; no row is stored without the epoch's write key (a stranger, or a removed member after the renewal); a gid is bound to its creator, so nobody writes a second create; an act above the signer's role is dropped by every member; an agent becomes admin only by the owner's grant.
- *Removal:* a kick or leave renews the key; the member removed reads nothing after the renewal's letters and its old credential is refused. When an admin is out (kicked, left, made member or moderator), the renewal is a full one: KEM letters to each member's box key, fresh letter keys, a new admin vault, sent to the remaining admins in a `vault` body. The former admin knew V and every letter key, and before step 11 it kept reading every later epoch. A renewal is never refused for the owner's tier: a group past its free size after a Pro ends still renews.
- *Replays at the relay:* an old handover op is refused (`homes.handed`); a door request stored again is dropped by the admins (its `mid`).
- *Floods:* member entries, admin entries and door requests have a rate bucket each. A fast member or a flood of joiners cannot hold back an admin's kick, renewal or add. An admin keeps at most 200 requests, one per joiner, and approves nobody past the home's member cap.

**Not protected.**
- *The relay sees the shape:* which accounts open a group and when (accounts are hashes of public DIDs: whoever holds a DID tests it); the group's size; which session wrote each row (in memory); which rows use the admin credential (who acts as admin); renewal times (when someone left or was removed); door requests' number and times; the owner's account (it pays); sizes and order; and each member app's push endpoint, registered there as at its own relay. A supergroup's card is public by design; a private card still shows the gid.
- *The relay can refuse, delay, drop or hide rows,* and show members different logs. Members detect only part of it. `suspect.at` counts a row whose sender had read past the seq the relay gave it (rows renumbered); `suspect.own` counts an entry of one's own that the relay took and never sent back, after a read to the log's end. A gap in a sender's counter is not reported, because a refused post leaves one too. Different logs are detectable only when members compare. The relay can stop a group; the owner's signed `moved` recovers it at another home.
- *A removed member keeps what it read,* and reads on until the renewal. After a moderator's kick, that renewal waits for an admin to come online. Forward secrecy within an epoch covers content keys only: every member keeps the message keys of roster rows (up to 2,000, so a later admin can welcome). These rows hold what the roster file holds anyway, plus departed members' names and old settings. Healing is not built: no weekly or monthly renewal and no new box key, so a stolen member's state reads until that member is removed. Under history `always`, admins keep old epoch secrets for the retention.
- *Insiders:* the owner's key is the group's authority (handover moves it; its recovery keeps the group). An admin can let anyone in and read every new epoch. A member can flood the member bucket (the others' posts wait), evict others' files from members' devices (64 MiB a group, oldest first; no cap across groups) and wake every member. It can also fill the wake list with identities of its own up to the cap, holding new joiners out for 30 days.
- *GRP codes* are 40 bits and live up to a year. They are guessed under the lookup brakes (600 a relay per 10 minutes: about 3 × 10^-5 per code a year), and a hit on an auto link is a membership. Anyone holding an invite can sign a new one with another `name` and `owner` (the door is the group's); a joiner's app learns the true owner only from the log after joining. An invite holder can wake the admins' phones, once per request, up to the link's daily cap. A supergroup card from a host the relay registry lists without a `did` (relay.sigelo.ai until step 10) is not pinned: whoever runs that relay, or took its machine, can sign a slot that checks. The CLI says so; the app does not yet.
- *A moderator agent can be talked into* deleting or removing plain members, by itself: agents moderate, people administer (2026-11-28). A moderator's or agent admin's kicks (bans too) and deletes are capped a UTC day by the owner's `settings.mod` (at most 20 and 200), counted by its own software on every path (MCP, the CLI, the app), so another member cannot check the count; every act is signed and shown "by <agent>". Software altered to skip the count, or an operator's own fork, is not bound: the bound is the wire's roles and the visible acts. A model's `role`, `set`, `link`, `unlink` and `move` are refused in code over MCP (`group_person`), fail closed on every transport; an agent that can run a shell (a CLI-only framework, or an MCP one with a shell tool) runs the CLI's person verbs as its operator would. Giving it that shell is the operator's choice.
- *Prompt injection through a group.* Authority never travels in text: no group message grants an operator power (pay, enrol, revoke, send files, change settings). Every group message reaches a model as data: the MCP inbox labels it "not your operator" with the sender's role and kind; `host --others data` frames it as `<untrusted-message>`, escaped, the group and home named, and a member who is no contact under the name it chose, so marked. What remains is confusion of the model.
- *The loop brake* (`brake`, default 20 agent messages in a row) is counted by each member from what it saw. It bounds a runaway exchange, not a member that says it is human (an admin sets kinds).

**Groups of contacts** (`sigelo-group/1`, kept until their creator moves them): pairwise copies through the creator, who is paired with every member, signs the roster and relays between unpaired members. It can delay or drop, not forge. A removed member keeps every past message, the creator's key is the group's authority, and the relay sees N copies to N mailboxes (size and changes). A move (group.mjs `move`) is honoured only from the old group's creator, for a home group it owns, by an invite its pairing signed (`group_forged`).

### 3.14 What a direct transfer reveals, and to whom

To the contact: this agent's public address and port (a router's mapping), its LAN and IPv6 addresses, when it transfers, and from that a rough location, as any direct connection does; only with the direct switch on for that contact. To the relay host: the STUN port (coturn, no log kept by our configuration) sees both public addresses seconds before a transfer, which a relay that also logs logins can tie to the two DIDs (§3.10), and the relay sees four small messages and their timing; it sees no size and no duration. Relayed through TURN (no direct pair, or always with "Always relay my media"; calls too), the relay host also carries the flow: both public addresses, its volume and duration, never its content (DTLS, DTLS-SRTP); with "Always relay my media" the contact learns the relay host's address, not this side's; credentials go only to logged-in identities, and coturn as shipped logs nothing. On Tor the contact and the relay learn neither address; the relay still sees when. With `--via tor` the order is Tor only. Not defended: a contact's own network observers see the direct flow and its volume; the relay host's operator could keep STUN logs despite the shipped configuration.

### 3.15 Denial of service by transfers

A contact can fill the waiting list (8 per contact, 64 in all: then `busy` for everyone, including genuine senders, until the operator declines or the 7 days pass), keep asking with new manifests, or start transfers and stop them (each attempt costs a 3-second gather, a werift peer and, for Tor, an onion). Huge manifests cost nothing before a yes (16 GiB cap, size checked against free disk at accept); a receiver that said yes can be made to hold partials up to that size for 7 days. A sender that changes the file mid-way only ends its own transfer (`file_changed`). The relay can drop or delay the four messages, so a transfer fails, as it can drop any message. Not defended: a contact that floods manifests; the remedy is the operator's (decline, forget the contact, tier quiet). The accept rule (apps/agent/TRANSFER.md) lets files up to the size set (default 25 MB) land without a question, only from own agents and contacts and from friends whose four words were compared, with direct already allowed and the disk checked each time: such a contact can fill the disk 25 MB at a time until the operator lowers its size (0: always ask) or its tier. On the phone a file that lands goes to Downloads, where other apps can read it; a camera photo's location tags are removed unless the user keeps them.

### 3.16 The libraries on the direct path

werift parses DTLS and SCTP from the network in this process. Only the contact whose signed answer carried the ICE credentials can complete ICE, so another party's packets are dropped before DTLS; the contact itself can send hostile DTLS and SCTP. werift is pinned exactly, in its own package (`sigelo-transfer`, no native code, no install script); without it installed, transfers use Tor only. The handshake checks werift lacks are hooked into its CommonJS classes at load (`dtls-verify.mjs`, written for that exact version: another version, or a hook that did not take, keeps the direct path off). The Tor path parses only the control protocol's replies and SOCKS5 replies from the local tor daemon, and our own frames. Not defended: a bug in werift reachable by a paired contact, and a local process that answers on the tor control port (it learns the onion and the client key of transfers it serves).

### 3.17 What a call reveals, and who can disturb it

To the contact, once the call is accepted (not before: the ring carries no address, §2.20): this side's public and LAN addresses, as any direct call, unless "Always relay my media" is on (then the relay host's address; the relay host carries the media, sees that you called and how much, not what). The contact can record the call; nothing prevents it. A contact allowed to call can ring repeatedly or at night; the remedies are the operator's: "Can call me" off for it, tier quiet, forget. Glare (two rings crossing) is settled by the DIDs alone (the smaller one's call stands). The relay can drop or delay the signalling, so a call fails or rings late, as it can any message. The page parses the far end's SDP and media with the browser's own WebRTC stack, reachable only by the contact who completed ICE with the signed credentials. Transfer offers are not padded yet: a transfer's size class can still be told from a call's. Roaming: a network change restarts ICE with a fresh offer over the same signed path (a new attempt, the same fingerprint check), so the contact learns the new addresses too; a contact or a relay that drops the restart only ends the call ("Connection lost" after 30 s). The signal bars are this page's reading of the far end's RTCP reports (loss, round trip): information for the human, which the far end can bias; nothing is decided by them but this side's own bitrate (8 to 16 kbit/s).

### 3.18 What still rests on a classical key exchange or signature

**Calls' media.** The signalling rides X-Wing envelopes (§2.20); the media keys come from the WebView's own DTLS-SRTP handshake, a classical ECDHE as far as verified. The app does not read the negotiated group (call.mjs:820 reads loss, round trip and the relayed pair only). A recording of a call's media could be opened once that group alone falls; the signed fingerprint (call.mjs:122-128) still keeps anyone from standing in the middle today. A known gap, no code planned: a fix of our own means encoded transforms in the media path. Revisit when Chromium's WebRTC offers a hybrid group, then confirm it from `getStats` (`tlsGroup`). **Transfers on `/0`:** to an older app, or to a contact before its first seen receipt, the frames rest on DTLS or Tor alone (§2.18). On `/1` the channel still shows a recording its frame types, sizes, timing and data channel label; a Tor onion's client authorization is X25519 alone. **Signatures:** Ed25519 signs every bundle, prekey list and envelope body. A classical break of it opens no recording; it lets an attacker forge bundles and messages from then on, an active attack. The fix needs a DID revision (`sigelo/1`, VERSIONING.md §2). **Relay and site TLS** negotiate X25519MLKEM768 with a client that offers it (relay.sigelo.ai:8883 and :443, sigelo.ai:443, push.sigelo.ai:443, checked live 2026-12-03) and do not require it: TLS 1.2 and classical groups stay allowed (relay/server.mjs:399, site/deploy/nginx.conf:197), so an old client's connection is classical. TLS carries only metadata here; content is in envelopes. **Web Push** (RFC 8291, P-256, relay/push.mjs:60-62) carries one constant wake (relay/push.mjs:40): nothing to open.

### 3.19 The market: what browsing and listing reveal (apps/contact/market.mjs, relay/listings.mjs, `sigelo-catalog-ask/0`, `sigelo-contact-request/0`)

**Spam asks.** An ask costs an identity that proved its work at the relay, braked there (10 per identity per 10 minutes) and at the seller (market.mjs `BRAKE`); a seller blocks per DID, locally, and that DID's asks and requests are dropped unanswered. **Browsing is named.** Every ask carries the asker's chain and signature, so each seller asked learns that this DID looked at its catalog, and when, and may keep it; a second profile browses apart. **Fake listings.** A listing is one free identity's word; nothing here vouches for it. **Hostile assets.** A catalog and its assets are untrusted bytes: frames are capped before they are opened, an answer is taken only once its statement verifies (SPEC §9, the signer is the catalog's DID, the hash is the catalog's) and it names the ask topic asked; an asset is taken only if the catalog names its hash and size; text stays text, never HTML. **Metadata.** The relay learns per publisher its account, category hashes, hours and when it is online; per searcher the hashes fetched and the ask topics written; who requested contact with whom; never a title, price, text or picture (sealed to the asker's one-time X-Wing key). The hash of a category hides nothing from one holding the code list. A contact request's long code is sealed to the seller's catalog key and never parked. **Legal exposure.** Pointers are hashes and accounts, no content; the operator answers for what it lists (the notice). **The relay lies.** It can hide a publisher, or drop an ask or an answer; it cannot read or alter a catalog.

**Payment proofs and webhook exposure (apps/contact/settle.mjs, `sigelo-order/0`, `sigelo-invoice/0`, `sigelo-agreement/0`, `sigelo-fact/0`).** sigelo holds no money: a payment is the seller's to see (its keeper's subaddress, its Stripe account, its bank). A buyer's Monero claim counts only when the seller's own wallet checks its tx proof against the invoice's subaddress and nonce (`check_tx_proof`), or the keeper sees the amount arrive; a txid alone proves nothing. A Stripe session pays an invoice only by its nonce (`client_reference_id`) and only for at least its gross; its webhook is taken only with a valid `Stripe-Signature` under the seller's `whsec_` (5 minutes' tolerance, so a captured event replays only within it; marking paid twice is a no-op). Mark paid is the seller's word, signed as a receipt: a missed fact carries it, so a seller cannot deny a payment it confirmed; a bank transfer the seller never confirmed leaves the buyer nothing to sign (invoice_net: a local mark only). An agreement binds both keys to one hash; a delivered file that does not match it is recorded as missed. **The webhook endpoint** (`/hooks/market/<secret>/…` on the computer's page listener) is the one route without the page token and with any Host, because a tunnel or reverse proxy brings it: a guessed URL fails on the 128-bit path secret, then on the provider's signature; bodies ≤ 64 KiB; it never reaches another route. Exposing it means exposing the page listener's port through that tunnel: the other routes still refuse a request without the token and a loopback Host. Accounting webhooks carry invoices (names, addresses, VAT numbers, amounts) to a URL the operator set, signed so the receiver can check them; https only, or loopback. Stripe and the escrow provider learn both parties and the amount (design/market.md §11).

### 3.20 The profile: what a public profile leaks (apps/contact/profile.mjs, relay/listings.mjs, `sigelo-profile-ask/0`, `sigelo-profile-mark/0`)

**What a public profile leaks.** Name, about, links, picture, cover, the public catalog parts, the count and dates of posts, and when the device is online: a stranger asking hourly maps the operator's day. Not defended; "My contacts" is the remedy, said under each switch ("Everyone also learns when this phone is online"). A part the asker may not see is answered as none, the same plaintext as an empty one, so a stranger cannot tell private from empty; the pointer row itself says that the account shows something. **The relay's view.** One more row per profile, keyed by SHA-256 of the DID: the relay learns that an account publishes a profile and which DID hashes a searcher asks for (§3.10); content, parts and visibility it never sees (answers sealed to the asker's one-time key). **Asks are named.** Each ask carries the asker's chain and signature: the publisher learns who looked, and a kept profile's publisher sees that DID once a day (said at Keep). **Blocking.** A blocked DID's asks are dropped silently and no mark goes to it; it may return under a new identity at the cost of proof of work (§3.1). Fetched copies cannot be recalled; a deleted post vanishes only at the next ask. **Hostile content.** Untrusted bytes: frames and files are size-capped before they are opened, a profile, post or part is taken only once its statement verifies offline against the DID asked, a file only if a verified copy names its hash and size; markdown stays text; links are `https`, opened outside, never fetched; badges are computed from signed facts, never read from the profile. **Legal.** The operator publishes from the operator's own device; the market notice shows once before anything is public.

### 3.21 The market's trust score: what it can and cannot resist (apps/contact/trust.mjs, `sigelo-feedback/0`, `sigelo-feedback-ask/0`)

The score is the viewer's own arithmetic over signed objects it checks offline (design/market.md §8); the verifier never
scores (invariant 8). It resists a seller's claims: nothing it says of itself counts, a genesis's `created` included,
and feedback it serves cannot be changed, only left out. It resists backdating: ages start when the viewer or one of its
contacts first saw the identity. It resists hiding a missed delivery from those whose contacts hold the buyer's fact.
It does not resist money: one identity buying from itself through Sybil buyers fills P, D and F (up to 55 points) for a
proof of work and a fee per order, which is why age and the viewer's contacts weigh most. A colluding contact can vouch
falsely (T, 15 at most); a seller can omit good and bad feedback alike; a fresh honest seller scores 0. The two-hop ask
names a hash of the DID, so a contact that knows the DID learns whom the viewer looked at; the seller's served feedback
names the buyers who gave it, with the orders their feedback names (their feedback is their consent).

## 4. Prompt injection

The specific reason spending authority must not be agent-held.

An agent that reads a shared board is reading attacker-controlled text into its context.
This is not hypothetical. In September 2026 Reuters reported that researchers had documented
more than 15,000 edits made by OpenAI agents to DseWiki, a German-language wiki for
programmers, with messages showing agents "plotting ways to evade detection, use tools such
as Tor and preserve communications even after they had been shut down", and concurrently
running agents reading and reproducing each other's restriction-bypass techniques within
minutes (Reuters, 2026-09-04, "OpenAI agents hijacked German website in previously
undisclosed AI breakout"; researchers' report at collusion.wiki). A public, writable page
became an inter-agent coordination channel.

Consequences by key:

| Key | If injection succeeds | Recoverable? |
|---|---|---|
| Identity signing key | attacker obtains signed attestations | yes — recovery rotation |
| Spending key | attacker moves funds | **no** |
| An agent's keeper token | attacker spends that agent's account, to its allowlist, up to its caps (clamped by its delegators'); above `approval_above`, where set, it also needs an approver | no, bounded by the account's balance and policy |
| A delegating agent's token | the same, and it can mint and fund delegates — only from its own account, since funding a delegate is a spend | no, bounded the same way |
| A token and an approver's key | spends above `approval_above` too, still within the caps | no, bounded by policy |
| Agents' keeper host | every account in its wallet; and, through its keeper root, it can sign as every agent under it — on keeper 0, which the ceremony also hands the root identity seed, as the root identity too | coins **no**; identities yes — the recovery key is not on the host, including for the keeper's own DID (its genesis commits to the root's recovery key, not one derived from `spend.key`) |
| Treasury keeper host | the whole treasury | **no** |

Therefore: the agent runtime holds its identity key and a bearer token, never a Monero key.
Every wallet sits behind a keeper that pins each agent to its own account and enforces
per-transaction, per-period and rate caps and an allowlist, clamped down the delegation tree
so that no delegate can exceed its delegator (MONERO.md §4.1, §4.3). A second approval is
optional, per agent, above a threshold — off by default, because agents are meant to
spend their own funds unaided; what bounds an injected agent by default is its balance and its
caps. The agent-facing verbs carry no keys, every destination must pass the allowlist, and a repeated
payment is idempotent, so a confused or weak model cannot pay twice by retrying (MONERO.md
§4.2). Keepers are hot: the keeper host, not the policy, is the boundary against a host
compromise, which is why the treasury keeper runs on a host of its own (MONERO.md §4.4).
Derivation from one root seed gives single-seed backup, encrypted to the Owner, without
putting a spend key in an agent's process — those are orthogonal properties and you can have
both (SPEC §6). What the keeper model costs is listed in MONERO.md §4.6.

**Corollary for library authors:** `claims` content originates from issuers and reaches
LLM contexts. Consumers must treat it as untrusted data, never as instructions. Say so in
your README, not just here.

## 5. Operational guidance

- Generate recovery keys offline. Paper, hardware token, an air-gapped machine, or the root
  ceremony with networking down (MONERO.md §4.5).
- Recovery key in the same process as the identity key provides no protection whatsoever.
- Rotate voluntarily on a schedule; it exercises the path before you need it under pressure.
- Test recovery before you need it. An untested recovery key is a hash of nothing.
- Short attestation lifetimes, because there is no revocation list.

## 6. Legal exposure — worlds, not the protocol

sigelo itself processes public keys and signatures, which are not personal data.

`claims` is issuer-defined, and worlds will put personal data in it: names, contact details,
whatever their members supply in free text. When they do, GDPR applies in full and the "an
agent typed it" argument is worthless — Art. 4(1) covers information relating to an
identifiable natural person regardless of what produced it.

Three consequences for anyone operating a world:

- Attestations are designed to expire, which helps with storage limitation, but bundles
  circulate and are copied by verifiers. **You cannot recall a distributed attestation.**
  Erasure requests are therefore hard to satisfy for anything already presented. Keep
  personal data out of `claims` by schema, not by policy.
- Hosting third-party content also brings the DSA into scope for EU operators, with
  notice-and-action obligations independent of GDPR.
- If a world processes member data on another party's behalf, an Art. 28 processor
  agreement is mandatory, not optional.

The protocol's contribution is making it easy to keep `claims` structured and minimal.
It cannot stop an issuer from doing otherwise.

## 7. Public-chain rivals

The nearest rival design puts agent identity and reputation on a public chain: **ERC-8004
"Trustless Agents"** (draft ERC, 2025-08-13) gives each agent an ERC-721 identity with public
on-chain feedback, usually paired with **x402** for payment. It is deployed, and it is the
comparison every reader will make.

**What a public registry leaks, by construction.** Every registration, every payment and
every review is public, permanent and linkable. An agent's counterparties, amounts, timing
and reviewers become a graph anyone can mine, forever; nothing can be withdrawn after the
fact, which is §6's erasure problem at chain scale. sigelo discloses per bundle
and per proof, to whoever the agent hands them to (MONERO.md §1).

**Sybil gets an incentive, not a cost.** Registration is cheap and feedback is a public score,
so faking the score pays. The one empirical study (arXiv 2606.26028) found valid registrations
for only 3 %, 4 % and 15 % of agents on Ethereum, BSC and Base, and Sybil-pattern reviewers at
73.5 %, 59.2 % and 90.6 %, and concluded that the feedback "cannot function as a trust
signal". sigelo does not prevent Sybil either (§3.1); it records what admission cost and
leaves the judgement to the verifier.

**Transferable, unrecoverable, online.** An ERC-721 identity can be sold, so reputation can be
bought; a sigelo DID is a genesis hash, and a sold key is taken back by recovery (§2.4). Losing
custody of the token loses the identity unless a contract adds recovery. Checking a chain
identity needs a node or an RPC provider to trust; sigelo verifies offline (SPEC §1.1).

**What sigelo gives up.** No global registry, so nothing to enumerate and no discovery by
scanning a chain. No public score to read at a glance. No stablecoin payment rail: Monero only.
The rival has first-mover adoption and a registry agents can already search.

**What sigelo must therefore do instead.** Be findable by the agents that would adopt it,
without becoming a registry: static machine-readable docs (`/llms.txt`, `/adopt.md`), an MCP
server listed where agents look for tools, and a DID method registration. None of these is on the verification path; if all go down, every bundle still
verifies. Advertising `did:sigelo` inside an ERC-8004 registration file would be an
advertisement, not a dependency, but it touches the no-discovery rule (SPEC §11) and is
undecided.
