// SPDX-License-Identifier: MIT

package sigelo

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestMoneroWordsL10n runs ts/test/words-vectors.json (design/words-l10n.md (b)) as ts/src/test.ts
// does: the twelve lists' hashes and prefix lengths, the FOLD table's hash, 48 encodings, every
// decoding case with its exact result or message, and the recorded monero-wallet-rpc v0.18.5.0
// run; then random roots in every language. A difference here is a Go/ts disagreement.
func TestMoneroWordsL10n(t *testing.T) {
	text, err := os.ReadFile("../ts/test/words-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var wv struct {
		Lists map[string]struct {
			Name, English, Sha256 string
			Prefix, Size          int
		}
		FoldSha256 string `json:"fold_sha256"`
		Encode     []struct{ Seed, Lang, Words string }
		Decode     []struct {
			What, Input, Lang, Seed, Detected, Error string
			Candidates                               []string
		}
		WalletRPC struct {
			Restored []struct {
				Lang, Seed, Words, Mnemonic string
				OK                          bool
				SpendKey                    string `json:"spend_key"`
			} `json:"restored"`
			Ambiguous struct {
				Words    string
				OK       bool
				SpendKey string `json:"spend_key"`
			} `json:"ambiguous"`
		} `json:"wallet_rpc"`
	}
	if err := json.Unmarshal(text, &wv); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		WalletRPC struct {
			Created []struct {
				Lang     string `json:"lang"`
				Mnemonic string `json:"mnemonic"`
				SpendKey string `json:"spend_key"`
			} `json:"created"`
		} `json:"wallet_rpc"`
	}
	_ = json.Unmarshal(text, &raw)

	codes := []string{}
	for _, l := range MnemonicLanguages {
		codes = append(codes, l.Code)
	}
	check("go words l10n: twelve lists in Monero's detection order", strings.Join(codes, " ") == "zh en nl fr es de it pt ja ru eo jbo")
	want := map[string]int{"zh": 1, "en": 3, "ja": 3}
	for _, l := range MnemonicLanguages {
		h := sha256.Sum256([]byte(strings.Join(l.Words, "\n") + "\n"))
		pre := map[string]bool{}
		for _, w := range l.Words {
			pre[prefixOf(w, l.Prefix)] = true
		}
		k := want[l.Code]
		if k == 0 {
			k = 4
		}
		f := wv.Lists[l.Code]
		check(fmt.Sprintf("go words l10n %s: 1626 words, unique prefix %d, SHA-256 and name as ts", l.Code, k),
			len(l.Words) == 1626 && l.Prefix == k && len(pre) == 1626 && hex.EncodeToString(h[:]) == f.Sha256 && f.Name == l.Name && f.Prefix == l.Prefix && f.English == l.English)
	}
	fh := sha256.Sum256([]byte(foldTable))
	check("go words l10n FOLD table: the same text as ts (SHA-256)", hex.EncodeToString(fh[:]) == wv.FoldSha256)

	encOK := len(wv.Encode) == 48
	for _, v := range wv.Encode {
		S, _ := hex.DecodeString(v.Seed)
		w, err := MnemonicFromRootLang(S, v.Lang)
		back, lang, err2 := RootAndLanguageFromMnemonic(v.Words, "")
		encOK = encOK && err == nil && err2 == nil && w == v.Words && hx(back) == v.Seed && lang == v.Lang
	}
	check("go words l10n encode: the 48 encodings byte for byte, each decoded back to its root and language", encOK)
	v1 := must(hex32("7788b79c3a481c90542e7106471ee0079f09c65b12836d74d72206e3fe49ec02"))
	en, _ := EncodeMoneroWords(v1[:])
	check("go words l10n English unchanged: EncodeMoneroWords(V1) is the V1 vector", strings.HasPrefix(en, "loyal yacht obliged"))

	for _, c := range wv.Decode {
		seed, lang, err := DecodeWords(c.Input, c.Lang)
		var got string
		var cand []string
		if err != nil {
			got = err.Error()
			var a *MnemonicAmbiguousError
			if errors.As(err, &a) {
				cand = a.Candidates
			}
		}
		res := c.Error
		if res == "" {
			res = c.Detected + " " + c.Seed[:8] + "…"
		}
		check(fmt.Sprintf("go words l10n decode: %s → %s", c.What, res),
			got == c.Error && slices.Equal(cand, c.Candidates) && (c.Error != "" || (hx(seed) == c.Seed && lang == c.Detected)))
	}

	created := raw.WalletRPC.Created
	cOK := len(created) == 36
	for _, x := range created {
		S, lang, err := RootAndLanguageFromMnemonic(x.Mnemonic, "")
		w, err2 := EncodeWords(S[:], x.Lang)
		cOK = cOK && err == nil && err2 == nil && hx(S) == x.SpendKey && lang == x.Lang && w == x.Mnemonic
	}
	check("go words l10n wallet-rpc 0.18.5 (recorded): its words in all 12 languages decode to its spend keys and encode back", cOK)
	rOK := len(wv.WalletRPC.Restored) == 24
	for _, x := range wv.WalletRPC.Restored {
		S, _ := hex.DecodeString(x.Seed)
		w, err := MnemonicFromRootLang(S, x.Lang)
		rOK = rOK && err == nil && x.OK && x.SpendKey == x.Seed && x.Mnemonic == x.Words && w == x.Words
	}
	check("go words l10n wallet-rpc 0.18.5 (recorded): it restored our words of two roots in every language to our keys", rOK)
	a := wv.WalletRPC.Ambiguous
	ae, _, _ := DecodeWords(a.Words, "en")
	af, _, _ := DecodeWords(a.Words, "fr")
	_, _, err = DecodeWords(a.Words, "")
	var amb *MnemonicAmbiguousError
	check("go words l10n the English-and-French seed: wallet-rpc took it as English; we refuse it naming [en fr]",
		a.OK && a.SpendKey == hx(ae) && a.SpendKey != hx(af) && errors.As(err, &amb) && strings.Join(amb.Candidates, " ") == "en fr")
	_, err = MnemonicFromRootLang(make([]byte, 32), "pl")
	rejects("go words l10n a non-canonical root is refused before the language", err, "not a canonical root")
	_, err = EncodeWords(make([]byte, 32), "pl")
	rejects("go words l10n an unknown language code is refused, naming the twelve", err, `unknown language "pl" (one of zh en nl fr es de it pt ja ru eo jbo)`)

	rt := 0
	for range 12 {
		var S [32]byte
		for {
			_, _ = rand.Read(S[:])
			S[31] &= 0x1f
			if checkCanonical(S[:], "x") == nil {
				break
			}
		}
		for _, l := range MnemonicLanguages {
			w, err := MnemonicFromRootLang(S[:], l.Code)
			back, lang, err2 := RootAndLanguageFromMnemonic(w, "")
			if err == nil && err2 == nil && back == S && lang == l.Code {
				rt++
			}
		}
	}
	check("go words l10n 12 random canonical roots × 12 languages round-trip", rt == 144)
}

func hex32(s string) ([32]byte, error) {
	var b [32]byte
	_, err := hex.Decode(b[:], []byte(s))
	return b, err
}
