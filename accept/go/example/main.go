// SPDX-License-Identifier: MIT

// The net/http example: GET /sigelo/challenge?did=…, POST /sigelo/login { challenge, did, sig, bundle }.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"

	"github.com/csigelo/sigelo/go"
	accept "sigelo-accept"
)

func main() {
	http.HandleFunc("GET /sigelo/challenge", func(w http.ResponseWriter, r *http.Request) {
		w.Write(accept.Challenge(r.URL.Query().Get("did"), "example.com"))
	})
	http.HandleFunc("POST /sigelo/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Challenge, Bundle json.RawMessage
			DID, Sig          string
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err == nil { // SPEC §3: the text read strictly first (a duplicate key anywhere refuses it); the bundle goes on as its raw bytes
			_, err = sigelo.Parse(body)
		}
		if err == nil {
			err = json.Unmarshal(body, &in)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
		} else if res, err := accept.Accept(in.Challenge, in.DID, in.Sig, in.Bundle); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
		} else {
			json.NewEncoder(w).Encode(map[string]string{"did": res.DID}) // put res.DID in your session
		}
	})
	http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil)
}
