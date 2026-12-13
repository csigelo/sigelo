// SPDX-License-Identifier: MIT

// Monero's 25 words in all twelve of its languages, line for line ts/src/mnemonic.ts (which says
// why each rule is there): the same lists in the same order, the same FOLD table, the same matching
// (the whole word or exactly the list's prefix; Latin-script lists also without accents; every
// list tried), the same checksum (CRC-32 of the UTF-8 bytes of the list's own prefixes, % 24) and
// the same messages. keys.go's EncodeMoneroWords and DecodeMoneroWords are English and any-language
// wrappers over it.
package sigelo

import (
	"bytes"
	"encoding/json"
	"hash/crc32"
	"strconv"
	"strings"
	"sync"
)

// MnemonicLanguage is one Monero list: Code (sigelo's, for --lang), Monero's own Name and English
// name, the unique Prefix length k, and whether it is a Latin-script list (matched without accents).
type MnemonicLanguage struct {
	Code, Name, English string
	Prefix              int
	Latin               bool
	Words               []string
}

// MnemonicLanguages are the twelve lists in Monero's detection order (electrum-words.cpp
// find_seed_language); english_old is never offered.
var MnemonicLanguages = []*MnemonicLanguage{
	{"zh", "简体中文 (中国)", "Chinese (simplified)", 1, false, moneroWordsZH},
	{"en", "English", "English", 3, true, moneroWords},
	{"nl", "Nederlands", "Dutch", 4, true, moneroWordsNL},
	{"fr", "Français", "French", 4, true, moneroWordsFR},
	{"es", "Español", "Spanish", 4, true, moneroWordsES},
	{"de", "Deutsch", "German", 4, true, moneroWordsDE},
	{"it", "Italiano", "Italian", 4, true, moneroWordsIT},
	{"pt", "Português", "Portuguese", 4, true, moneroWordsPT},
	{"ja", "日本語", "Japanese", 3, false, moneroWordsJA},
	{"ru", "Русский", "Russian", 4, false, moneroWordsRU},
	{"eo", "Esperanto", "Esperanto", 4, true, moneroWordsEO},
	{"jbo", "Lojban", "Lojban", 4, true, moneroWordsJBO},
}

func mnemonicCodes() string {
	c := make([]string, len(MnemonicLanguages))
	for i, l := range MnemonicLanguages {
		c[i] = l.Code
	}
	return strings.Join(c, " ")
}

// MnemonicLanguageOf is the list for a --lang code; anything else is a rejection naming the codes.
func MnemonicLanguageOf(code string) (*MnemonicLanguage, error) {
	for _, l := range MnemonicLanguages {
		if l.Code == code {
			return l, nil
		}
	}
	return nil, fail("mnemonic: unknown language %s (one of %s)", jsonQuote(code), mnemonicCodes())
}

// MnemonicAmbiguousError: more than one list decodes the words with a valid checksum; ask the
// person which (Candidates, codes).
type MnemonicAmbiguousError struct{ Candidates []string }

func (e *MnemonicAmbiguousError) Error() string {
	named := make([]string, len(e.Candidates))
	for i, c := range e.Candidates {
		l, _ := MnemonicLanguageOf(c)
		named[i] = l.Name + " (" + c + ")"
	}
	return "mnemonic: these words are valid in more than one Monero language: " + strings.Join(named, ", ") +
		"; say which (--lang " + strings.Join(e.Candidates, "|") + ")"
}

// jsonQuote is JSON.stringify of a string, as ts quotes a word in a message.
func jsonQuote(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// ---------------------------------------------------------------- normalisation

var fold = func() map[rune][]rune {
	m := map[rune][]rune{}
	for _, e := range strings.Fields(foldTable) {
		cp, to, _ := strings.Cut(e, ":")
		c, _ := strconv.ParseUint(cp, 16, 32)
		var r []rune
		for _, h := range strings.Split(to, ".") {
			x, _ := strconv.ParseUint(h, 16, 32)
			r = append(r, rune(x))
		}
		m[rune(c)] = r
	}
	return m
}()

// isSpace is Unicode White_Space plus U+FEFF (a pasted byte-order mark): what separates words.
func isSpace(c rune) bool {
	return (c >= 0x9 && c <= 0xd) || c == 0x20 || c == 0x85 || c == 0xa0 || c == 0x1680 ||
		(c >= 0x2000 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000 || c == 0xfeff
}

func isMark(c rune) bool { return c >= 0x300 && c <= 0x36f }

func foldWord(w string) []rune {
	var out []rune
	for _, c := range w {
		if r, ok := fold[c]; ok {
			out = append(out, r...)
		} else {
			out = append(out, c)
		}
	}
	return out
}

// wordKey is the comparison key of a word in a list: folded, and for a Latin-script list without its accents.
func wordKey(cps []rune, latin bool) string {
	var b strings.Builder
	for _, c := range cps {
		if !latin || !isMark(c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func prefixOf(w string, k int) string {
	r := []rune(w)
	if len(r) > k {
		r = r[:k]
	}
	return string(r)
}

func script(c rune) string {
	switch {
	case (c >= 0x61 && c <= 0x7a) || (c >= 0xc0 && c <= 0x24f && c != 0xd7 && c != 0xf7) || (c >= 0x1e00 && c <= 0x1eff):
		return "Latin"
	case c >= 0x370 && c <= 0x3ff:
		return "Greek"
	case c >= 0x400 && c <= 0x4ff:
		return "Cyrillic"
	}
	return ""
}

type inputWord struct {
	raw string
	cps []rune
}

// splitWords: the input's words, as typed and folded; refuses a word that mixes alphabets, by position.
func splitWords(text string) ([]inputWord, error) {
	var out []inputWord
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, inputWord{cur.String(), foldWord(cur.String())})
			cur.Reset()
		}
	}
	for _, c := range text {
		if isSpace(c) {
			flush()
		} else {
			cur.WriteRune(c)
		}
	}
	flush()
	for i, w := range out {
		var seen []string
		for _, c := range w.cps {
			if s := script(c); s != "" && !strings.Contains(strings.Join(seen, ","), s) {
				seen = append(seen, s)
			}
		}
		if len(seen) > 1 {
			return nil, fail("mnemonic: word %d mixes alphabets (%s)", i+1, strings.Join(seen, " and "))
		}
	}
	return out, nil
}

type preparedList struct {
	m        map[string]int
	prefixes []string
}

var (
	preparedMu   sync.Mutex
	preparedByID = map[string]*preparedList{}
)

// prepared: per list, built on first use: comparison key -> index, for the whole word and for its
// prefix; the prefixes as Monero hashes them.
func prepared(l *MnemonicLanguage) *preparedList {
	preparedMu.Lock()
	defer preparedMu.Unlock()
	if p, ok := preparedByID[l.Code]; ok {
		return p
	}
	p := &preparedList{m: make(map[string]int, 2*len(l.Words)), prefixes: make([]string, len(l.Words))}
	for i, w := range l.Words {
		p.prefixes[i] = prefixOf(w, l.Prefix)
		p.m[wordKey(foldWord(w), l.Latin)] = i
		p.m[wordKey(foldWord(p.prefixes[i]), l.Latin)] = i
	}
	preparedByID[l.Code] = p
	return p
}

// ---------------------------------------------------------------- encoding

// checksumIndex is create_checksum_index: crc32 of the UTF-8 bytes of the list's own prefixes of the 24, modulo 24.
func checksumIndex(l *MnemonicLanguage, idx []int) int {
	p := prepared(l)
	var b strings.Builder
	for _, i := range idx {
		b.WriteString(p.prefixes[i])
	}
	return int(crc32.ChecksumIEEE([]byte(b.String())) % uint32(len(idx)))
}

// EncodeWords is bytes_to_words for 32 bytes in list lang ("" = English). No canonicality check.
func EncodeWords(b []byte, lang string) (string, error) {
	if lang == "" {
		lang = "en"
	}
	l, err := MnemonicLanguageOf(lang)
	if err != nil {
		return "", err
	}
	if len(b) != 32 {
		return "", fail("mnemonic: seed must be 32 bytes, got %d", len(b))
	}
	n := uint32(len(l.Words))
	idx := make([]int, 0, 25)
	for i := 0; i < 32; i += 4 {
		x := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
		w1 := x % n
		w2 := (x/n + w1) % n
		idx = append(idx, int(w1), int(w2), int((x/n/n+w2)%n))
	}
	idx = append(idx, idx[checksumIndex(l, idx)])
	words := make([]string, len(idx))
	for i, j := range idx {
		words[i] = l.Words[j]
	}
	return strings.Join(words, " "), nil
}

// ---------------------------------------------------------------- decoding

// DecodeWords is 25 words -> (seed, the list's code): every list tried (or only lang, when not ""),
// checksum enforced, a tie refused as *MnemonicAmbiguousError.
func DecodeWords(text, lang string) ([32]byte, string, error) {
	var zero [32]byte
	lists := MnemonicLanguages
	if lang != "" {
		l, err := MnemonicLanguageOf(lang)
		if err != nil {
			return zero, "", err
		}
		lists = []*MnemonicLanguage{l}
	}
	ws, err := splitWords(text)
	if err != nil {
		return zero, "", err
	}
	if len(ws) != 25 {
		return zero, "", fail("mnemonic: expected 25 words, got %d", len(ws))
	}
	type found struct {
		seed [32]byte
		lang string
	}
	var got []found
	overflow, checksum := "", false
	var best *MnemonicLanguage
	bestN, bestMiss := -1, -1
	for _, l := range lists {
		p, n := prepared(l), uint64(len(l.Words))
		idx, matched, miss := make([]int, 25), 0, -1
		for i, w := range ws {
			j, ok := p.m[wordKey(w.cps, l.Latin)]
			if ok {
				idx[i] = j
				matched++
			} else if miss < 0 {
				miss = i
			}
		}
		if matched < 25 {
			if matched > bestN {
				best, bestN, bestMiss = l, matched, miss
			}
			continue
		}
		if idx[checksumIndex(l, idx[:24])] != idx[24] {
			checksum = true
			continue
		}
		var out [32]byte
		bad := -1
		for t := 0; t < 8 && bad < 0; t++ {
			w1, w2, w3 := uint64(idx[3*t]), uint64(idx[3*t+1]), uint64(idx[3*t+2])
			x := w1 + n*((n-w1+w2)%n) + n*n*((n-w2+w3)%n)
			if x >= 1<<32 {
				bad = t
				continue
			}
			for j := range 4 {
				out[4*t+j] = byte(x >> (8 * j))
			}
		}
		if bad >= 0 {
			if overflow == "" {
				overflow = "mnemonic: words " + strconv.Itoa(3*bad+1) + "-" + strconv.Itoa(3*bad+3) + " are not a Monero seed encoding (electrum-words.cpp:326)"
			}
			continue
		}
		got = append(got, found{out, l.Code})
	}
	switch {
	case len(got) == 1:
		return got[0].seed, got[0].lang, nil
	case len(got) > 1:
		c := make([]string, len(got))
		for i := range got {
			c[i] = got[i].lang
			got[i].seed = zero
		}
		return zero, "", &MnemonicAmbiguousError{c}
	case overflow != "":
		return zero, "", SigeloError(overflow)
	case checksum:
		return zero, "", fail("mnemonic: checksum mismatch (the 25th word)")
	case bestN == 0 && len(lists) > 1:
		return zero, "", fail("mnemonic: %s is not in any Monero wordlist", jsonQuote(ws[bestMiss].raw))
	}
	return zero, "", fail("mnemonic: %s is not in the Monero %s wordlist", jsonQuote(ws[bestMiss].raw), best.English)
}

// foldTable: code point -> its lower-cased canonical decomposition (hex), byte for byte
// ts/src/mnemonic.ts foldTable (which says how it was made); keys_test.go pins its SHA-256 with ts.
const foldTable = `41:61 42:62 43:63 44:64 45:65 46:66 47:67 48:68 49:69 4a:6a 4b:6b 4c:6c 4d:6d 4e:6e 4f:6f 50:70
51:71 52:72 53:73 54:74 55:75 56:76 57:77 58:78 59:79 5a:7a c0:61.300 c1:61.301 c2:61.302 c3:61.303
c4:61.308 c5:61.30a c6:e6 c7:63.327 c8:65.300 c9:65.301 ca:65.302 cb:65.308 cc:69.300 cd:69.301
ce:69.302 cf:69.308 d0:f0 d1:6e.303 d2:6f.300 d3:6f.301 d4:6f.302 d5:6f.303 d6:6f.308 d8:f8
d9:75.300 da:75.301 db:75.302 dc:75.308 dd:79.301 de:fe e0:61.300 e1:61.301 e2:61.302 e3:61.303
e4:61.308 e5:61.30a e7:63.327 e8:65.300 e9:65.301 ea:65.302 eb:65.308 ec:69.300 ed:69.301 ee:69.302
ef:69.308 f1:6e.303 f2:6f.300 f3:6f.301 f4:6f.302 f5:6f.303 f6:6f.308 f9:75.300 fa:75.301 fb:75.302
fc:75.308 fd:79.301 ff:79.308 100:61.304 101:61.304 102:61.306 103:61.306 104:61.328 105:61.328
106:63.301 107:63.301 108:63.302 109:63.302 10a:63.307 10b:63.307 10c:63.30c 10d:63.30c 10e:64.30c
10f:64.30c 110:111 112:65.304 113:65.304 114:65.306 115:65.306 116:65.307 117:65.307 118:65.328
119:65.328 11a:65.30c 11b:65.30c 11c:67.302 11d:67.302 11e:67.306 11f:67.306 120:67.307 121:67.307
122:67.327 123:67.327 124:68.302 125:68.302 126:127 128:69.303 129:69.303 12a:69.304 12b:69.304
12c:69.306 12d:69.306 12e:69.328 12f:69.328 130:69.307 132:133 134:6a.302 135:6a.302 136:6b.327
137:6b.327 139:6c.301 13a:6c.301 13b:6c.327 13c:6c.327 13d:6c.30c 13e:6c.30c 13f:140 141:142
143:6e.301 144:6e.301 145:6e.327 146:6e.327 147:6e.30c 148:6e.30c 14a:14b 14c:6f.304 14d:6f.304
14e:6f.306 14f:6f.306 150:6f.30b 151:6f.30b 152:153 154:72.301 155:72.301 156:72.327 157:72.327
158:72.30c 159:72.30c 15a:73.301 15b:73.301 15c:73.302 15d:73.302 15e:73.327 15f:73.327 160:73.30c
161:73.30c 162:74.327 163:74.327 164:74.30c 165:74.30c 166:167 168:75.303 169:75.303 16a:75.304
16b:75.304 16c:75.306 16d:75.306 16e:75.30a 16f:75.30a 170:75.30b 171:75.30b 172:75.328 173:75.328
174:77.302 175:77.302 176:79.302 177:79.302 178:79.308 179:7a.301 17a:7a.301 17b:7a.307 17c:7a.307
17d:7a.30c 17e:7a.30c 181:253 182:183 184:185 186:254 187:188 189:256 18a:257 18b:18c 18e:1dd
18f:259 190:25b 191:192 193:260 194:263 196:269 197:268 198:199 19c:26f 19d:272 19f:275 1a0:6f.31b
1a1:6f.31b 1a2:1a3 1a4:1a5 1a6:280 1a7:1a8 1a9:283 1ac:1ad 1ae:288 1af:75.31b 1b0:75.31b 1b1:28a
1b2:28b 1b3:1b4 1b5:1b6 1b7:292 1b8:1b9 1bc:1bd 1c4:1c6 1c5:1c6 1c7:1c9 1c8:1c9 1ca:1cc 1cb:1cc
1cd:61.30c 1ce:61.30c 1cf:69.30c 1d0:69.30c 1d1:6f.30c 1d2:6f.30c 1d3:75.30c 1d4:75.30c
1d5:75.308.304 1d6:75.308.304 1d7:75.308.301 1d8:75.308.301 1d9:75.308.30c 1da:75.308.30c
1db:75.308.300 1dc:75.308.300 1de:61.308.304 1df:61.308.304 1e0:61.307.304 1e1:61.307.304 1e2:e6.304
1e3:e6.304 1e4:1e5 1e6:67.30c 1e7:67.30c 1e8:6b.30c 1e9:6b.30c 1ea:6f.328 1eb:6f.328 1ec:6f.328.304
1ed:6f.328.304 1ee:292.30c 1ef:292.30c 1f0:6a.30c 1f1:1f3 1f2:1f3 1f4:67.301 1f5:67.301 1f6:195
1f7:1bf 1f8:6e.300 1f9:6e.300 1fa:61.30a.301 1fb:61.30a.301 1fc:e6.301 1fd:e6.301 1fe:f8.301
1ff:f8.301 200:61.30f 201:61.30f 202:61.311 203:61.311 204:65.30f 205:65.30f 206:65.311 207:65.311
208:69.30f 209:69.30f 20a:69.311 20b:69.311 20c:6f.30f 20d:6f.30f 20e:6f.311 20f:6f.311 210:72.30f
211:72.30f 212:72.311 213:72.311 214:75.30f 215:75.30f 216:75.311 217:75.311 218:73.326 219:73.326
21a:74.326 21b:74.326 21c:21d 21e:68.30c 21f:68.30c 220:19e 222:223 224:225 226:61.307 227:61.307
228:65.327 229:65.327 22a:6f.308.304 22b:6f.308.304 22c:6f.303.304 22d:6f.303.304 22e:6f.307
22f:6f.307 230:6f.307.304 231:6f.307.304 232:79.304 233:79.304 23a:2c65 23b:23c 23d:19a 23e:2c66
241:242 243:180 244:289 245:28c 246:247 248:249 24a:24b 24c:24d 24e:24f 400:435.300 401:435.308
402:452 403:433.301 404:454 405:455 406:456 407:456.308 408:458 409:459 40a:45a 40b:45b 40c:43a.301
40d:438.300 40e:443.306 40f:45f 410:430 411:431 412:432 413:433 414:434 415:435 416:436 417:437
418:438 419:438.306 41a:43a 41b:43b 41c:43c 41d:43d 41e:43e 41f:43f 420:440 421:441 422:442 423:443
424:444 425:445 426:446 427:447 428:448 429:449 42a:44a 42b:44b 42c:44c 42d:44d 42e:44e 42f:44f
439:438.306 450:435.300 451:435.308 453:433.301 457:456.308 45c:43a.301 45d:438.300 45e:443.306
460:461 462:463 464:465 466:467 468:469 46a:46b 46c:46d 46e:46f 470:471 472:473 474:475 476:475.30f
477:475.30f 478:479 47a:47b 47c:47d 47e:47f 480:481 48a:48b 48c:48d 48e:48f 490:491 492:493 494:495
496:497 498:499 49a:49b 49c:49d 49e:49f 4a0:4a1 4a2:4a3 4a4:4a5 4a6:4a7 4a8:4a9 4aa:4ab 4ac:4ad
4ae:4af 4b0:4b1 4b2:4b3 4b4:4b5 4b6:4b7 4b8:4b9 4ba:4bb 4bc:4bd 4be:4bf 4c0:4cf 4c1:436.306
4c2:436.306 4c3:4c4 4c5:4c6 4c7:4c8 4c9:4ca 4cb:4cc 4cd:4ce 4d0:430.306 4d1:430.306 4d2:430.308
4d3:430.308 4d4:4d5 4d6:435.306 4d7:435.306 4d8:4d9 4da:4d9.308 4db:4d9.308 4dc:436.308 4dd:436.308
4de:437.308 4df:437.308 4e0:4e1 4e2:438.304 4e3:438.304 4e4:438.308 4e5:438.308 4e6:43e.308
4e7:43e.308 4e8:4e9 4ea:4e9.308 4eb:4e9.308 4ec:44d.308 4ed:44d.308 4ee:443.304 4ef:443.304
4f0:443.308 4f1:443.308 4f2:443.30b 4f3:443.30b 4f4:447.308 4f5:447.308 4f6:4f7 4f8:44b.308
4f9:44b.308 4fa:4fb 4fc:4fd 4fe:4ff 1e00:61.325 1e01:61.325 1e02:62.307 1e03:62.307 1e04:62.323
1e05:62.323 1e06:62.331 1e07:62.331 1e08:63.327.301 1e09:63.327.301 1e0a:64.307 1e0b:64.307
1e0c:64.323 1e0d:64.323 1e0e:64.331 1e0f:64.331 1e10:64.327 1e11:64.327 1e12:64.32d 1e13:64.32d
1e14:65.304.300 1e15:65.304.300 1e16:65.304.301 1e17:65.304.301 1e18:65.32d 1e19:65.32d 1e1a:65.330
1e1b:65.330 1e1c:65.327.306 1e1d:65.327.306 1e1e:66.307 1e1f:66.307 1e20:67.304 1e21:67.304
1e22:68.307 1e23:68.307 1e24:68.323 1e25:68.323 1e26:68.308 1e27:68.308 1e28:68.327 1e29:68.327
1e2a:68.32e 1e2b:68.32e 1e2c:69.330 1e2d:69.330 1e2e:69.308.301 1e2f:69.308.301 1e30:6b.301
1e31:6b.301 1e32:6b.323 1e33:6b.323 1e34:6b.331 1e35:6b.331 1e36:6c.323 1e37:6c.323 1e38:6c.323.304
1e39:6c.323.304 1e3a:6c.331 1e3b:6c.331 1e3c:6c.32d 1e3d:6c.32d 1e3e:6d.301 1e3f:6d.301 1e40:6d.307
1e41:6d.307 1e42:6d.323 1e43:6d.323 1e44:6e.307 1e45:6e.307 1e46:6e.323 1e47:6e.323 1e48:6e.331
1e49:6e.331 1e4a:6e.32d 1e4b:6e.32d 1e4c:6f.303.301 1e4d:6f.303.301 1e4e:6f.303.308 1e4f:6f.303.308
1e50:6f.304.300 1e51:6f.304.300 1e52:6f.304.301 1e53:6f.304.301 1e54:70.301 1e55:70.301 1e56:70.307
1e57:70.307 1e58:72.307 1e59:72.307 1e5a:72.323 1e5b:72.323 1e5c:72.323.304 1e5d:72.323.304
1e5e:72.331 1e5f:72.331 1e60:73.307 1e61:73.307 1e62:73.323 1e63:73.323 1e64:73.301.307
1e65:73.301.307 1e66:73.30c.307 1e67:73.30c.307 1e68:73.323.307 1e69:73.323.307 1e6a:74.307
1e6b:74.307 1e6c:74.323 1e6d:74.323 1e6e:74.331 1e6f:74.331 1e70:74.32d 1e71:74.32d 1e72:75.324
1e73:75.324 1e74:75.330 1e75:75.330 1e76:75.32d 1e77:75.32d 1e78:75.303.301 1e79:75.303.301
1e7a:75.304.308 1e7b:75.304.308 1e7c:76.303 1e7d:76.303 1e7e:76.323 1e7f:76.323 1e80:77.300
1e81:77.300 1e82:77.301 1e83:77.301 1e84:77.308 1e85:77.308 1e86:77.307 1e87:77.307 1e88:77.323
1e89:77.323 1e8a:78.307 1e8b:78.307 1e8c:78.308 1e8d:78.308 1e8e:79.307 1e8f:79.307 1e90:7a.302
1e91:7a.302 1e92:7a.323 1e93:7a.323 1e94:7a.331 1e95:7a.331 1e96:68.331 1e97:74.308 1e98:77.30a
1e99:79.30a 1e9b:17f.307 1e9e:df 1ea0:61.323 1ea1:61.323 1ea2:61.309 1ea3:61.309 1ea4:61.302.301
1ea5:61.302.301 1ea6:61.302.300 1ea7:61.302.300 1ea8:61.302.309 1ea9:61.302.309 1eaa:61.302.303
1eab:61.302.303 1eac:61.323.302 1ead:61.323.302 1eae:61.306.301 1eaf:61.306.301 1eb0:61.306.300
1eb1:61.306.300 1eb2:61.306.309 1eb3:61.306.309 1eb4:61.306.303 1eb5:61.306.303 1eb6:61.323.306
1eb7:61.323.306 1eb8:65.323 1eb9:65.323 1eba:65.309 1ebb:65.309 1ebc:65.303 1ebd:65.303
1ebe:65.302.301 1ebf:65.302.301 1ec0:65.302.300 1ec1:65.302.300 1ec2:65.302.309 1ec3:65.302.309
1ec4:65.302.303 1ec5:65.302.303 1ec6:65.323.302 1ec7:65.323.302 1ec8:69.309 1ec9:69.309 1eca:69.323
1ecb:69.323 1ecc:6f.323 1ecd:6f.323 1ece:6f.309 1ecf:6f.309 1ed0:6f.302.301 1ed1:6f.302.301
1ed2:6f.302.300 1ed3:6f.302.300 1ed4:6f.302.309 1ed5:6f.302.309 1ed6:6f.302.303 1ed7:6f.302.303
1ed8:6f.323.302 1ed9:6f.323.302 1eda:6f.31b.301 1edb:6f.31b.301 1edc:6f.31b.300 1edd:6f.31b.300
1ede:6f.31b.309 1edf:6f.31b.309 1ee0:6f.31b.303 1ee1:6f.31b.303 1ee2:6f.31b.323 1ee3:6f.31b.323
1ee4:75.323 1ee5:75.323 1ee6:75.309 1ee7:75.309 1ee8:75.31b.301 1ee9:75.31b.301 1eea:75.31b.300
1eeb:75.31b.300 1eec:75.31b.309 1eed:75.31b.309 1eee:75.31b.303 1eef:75.31b.303 1ef0:75.31b.323
1ef1:75.31b.323 1ef2:79.300 1ef3:79.300 1ef4:79.323 1ef5:79.323 1ef6:79.309 1ef7:79.309 1ef8:79.303
1ef9:79.303 1efa:1efb 1efc:1efd 1efe:1eff 212a:6b 212b:61.30a 304c:304b.3099 304e:304d.3099
3050:304f.3099 3052:3051.3099 3054:3053.3099 3056:3055.3099 3058:3057.3099 305a:3059.3099
305c:305b.3099 305e:305d.3099 3060:305f.3099 3062:3061.3099 3065:3064.3099 3067:3066.3099
3069:3068.3099 3070:306f.3099 3071:306f.309a 3073:3072.3099 3074:3072.309a 3076:3075.3099
3077:3075.309a 3079:3078.3099 307a:3078.309a 307c:307b.3099 307d:307b.309a 3094:3046.3099
309e:309d.3099 30ac:30ab.3099 30ae:30ad.3099 30b0:30af.3099 30b2:30b1.3099 30b4:30b3.3099
30b6:30b5.3099 30b8:30b7.3099 30ba:30b9.3099 30bc:30bb.3099 30be:30bd.3099 30c0:30bf.3099
30c2:30c1.3099 30c5:30c4.3099 30c7:30c6.3099 30c9:30c8.3099 30d0:30cf.3099 30d1:30cf.309a
30d3:30d2.3099 30d4:30d2.309a 30d6:30d5.3099 30d7:30d5.309a 30d9:30d8.3099 30da:30d8.309a
30dc:30db.3099 30dd:30db.309a 30f4:30a6.3099 30f7:30ef.3099 30f8:30f0.3099 30f9:30f1.3099
30fa:30f2.3099 30fe:30fd.3099`
