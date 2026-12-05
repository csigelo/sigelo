// SPDX-License-Identifier: MIT

// Batch driver for the THIRD-PARTY oracle: Go's standard library, crypto/hpke
// MLKEM768X25519 (X-Wing, draft-ietf-hpke-pq) and crypto/mlkem (FIPS 203 ML-KEM-768). Same
// line protocol as the other drivers. Go's hpke exposes no raw X-Wing decapsulation, so the
// shared secret is compared through HPKE's exporter (RFC 9180 §5.3, base mode, HKDF-SHA256,
// export-only AEAD): the sigelo side derives the same export from its own X-Wing secret.
//
//	xwpk   {seed}                 X-Wing public key of a 32-byte seed
//	xwexp  {seed, ct, info, ctx, L} decapsulate ct, then Export(ctx, L)
//	xwseal {pk, info, ctx, L}     encapsulate to pk (Go's randomness): enc || Export(ctx, L)
//	mlpk   {seed}                 ML-KEM-768 encapsulation key of a 64-byte d || z seed
//	mlenc  {pk, m}                derandomized encapsulation (mlkemtest, FIPS 203 Encaps_internal): ct || ss
//	mldec  {seed, ct}             ss (implicit rejection included)
package main

import (
	"bufio"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"os"
)

type req struct {
	Op, Seed, Ct, Pk, M, Info, Ctx string
	L                              int
}

func run(r req) (string, error) {
	un := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	xw := hpke.MLKEM768X25519()
	kdf, aead := hpke.HKDFSHA256(), hpke.ExportOnly()
	switch r.Op {
	case "xwpk":
		k, err := xw.NewPrivateKey(un(r.Seed))
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(k.PublicKey().Bytes()), nil
	case "xwexp":
		k, err := xw.NewPrivateKey(un(r.Seed))
		if err != nil {
			return "", err
		}
		rc, err := hpke.NewRecipient(un(r.Ct), k, kdf, aead, un(r.Info))
		if err != nil {
			return "", err
		}
		e, err := rc.Export(string(un(r.Ctx)), r.L)
		return hex.EncodeToString(e), err
	case "xwseal":
		pk, err := xw.NewPublicKey(un(r.Pk))
		if err != nil {
			return "", err
		}
		enc, s, err := hpke.NewSender(pk, kdf, aead, un(r.Info))
		if err != nil {
			return "", err
		}
		e, err := s.Export(string(un(r.Ctx)), r.L)
		return hex.EncodeToString(append(enc, e...)), err
	case "mlpk":
		k, err := mlkem.NewDecapsulationKey768(un(r.Seed))
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(k.EncapsulationKey().Bytes()), nil
	case "mlenc":
		ek, err := mlkem.NewEncapsulationKey768(un(r.Pk))
		if err != nil {
			return "", err
		}
		ss, ct, err := mlkemtest.Encapsulate768(ek, un(r.M))
		return hex.EncodeToString(append(ct, ss...)), err
	case "mldec":
		k, err := mlkem.NewDecapsulationKey768(un(r.Seed))
		if err != nil {
			return "", err
		}
		ss, err := k.Decapsulate(un(r.Ct))
		return hex.EncodeToString(ss), err
	}
	return "", os.ErrInvalid
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 64<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	for in.Scan() {
		var r req
		if err := json.Unmarshal(in.Bytes(), &r); err != nil {
			enc.Encode(map[string]any{"ok": false, "err": err.Error()})
			continue
		}
		if s, err := run(r); err != nil {
			enc.Encode(map[string]any{"ok": false, "err": err.Error()})
		} else {
			enc.Encode(map[string]any{"ok": true, "out": s})
		}
	}
}
