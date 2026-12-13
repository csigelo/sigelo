// SPDX-License-Identifier: MIT

// Batch driver for the differential fuzzer (fuzz/fuzz.mjs): one JSON request per stdin line, one
// JSON answer per stdout line, in order. It calls only sigelo's exported entry points.
//
//	{"op":"verify","b64":"<bundle bytes>","now":N}  → "<§9.1 result as JCS>" | "REJECT: <reason>"
//	{"op":"rusage"}                                 → "maxrss_kb=N last_ms=N" (fuzz/bounds.mjs)
//	{"op":"jcs","b64":"<JSON text>"}                → "OK <b64 JCS> <b64 signing input | ERR msg>" | "PARSE: …" | "CANON: …"
//
// A panic is answered "PANIC: …" so the fuzzer records it instead of losing the process.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/csigelo/sigelo/go"
)

type req struct {
	Op  string `json:"op"`
	B64 string `json:"b64"`
	Now int64  `json:"now"`
}

var lastMs int64

func do(r req) (out string) {
	if r.Op == "rusage" {
		var u syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return fmt.Sprintf("maxrss_kb=%d last_ms=%d", u.Maxrss, lastMs)
	}
	t0 := time.Now()
	defer func() { lastMs = time.Since(t0).Milliseconds() }()
	defer func() {
		if p := recover(); p != nil {
			out = fmt.Sprintf("PANIC: %v %s", p, debug.Stack())
		}
	}()
	text, err := base64.StdEncoding.DecodeString(r.B64)
	if err != nil {
		return "DRIVER: " + err.Error()
	}
	switch r.Op {
	case "verify":
		v, err := sigelo.Parse(text)
		if err != nil {
			return "REJECT: " + err.Error()
		}
		res, err := sigelo.Verify(v, r.Now, nil)
		if err != nil {
			return "REJECT: " + err.Error()
		}
		j, err := res.MarshalJSON()
		if err != nil {
			return "RESULT: " + err.Error()
		}
		return string(j)
	case "jcs":
		v, err := sigelo.Parse(text)
		if err != nil {
			return "PARSE: " + err.Error()
		}
		c, err := sigelo.Canonicalize(v)
		if err != nil {
			return "CANON: " + err.Error()
		}
		si := ""
		if s, err := sigelo.SigningInput(v); err != nil {
			si = "ERR " + err.Error()
		} else {
			si = base64.StdEncoding.EncodeToString(s)
		}
		return "OK " + base64.StdEncoding.EncodeToString(c) + " " + si
	}
	return "DRIVER: unknown op " + r.Op
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	w := bufio.NewWriterSize(os.Stdout, 1<<16)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			var r req
			out := ""
			if e := json.Unmarshal(line, &r); e != nil {
				out = "DRIVER: " + e.Error()
			} else {
				out = do(r)
			}
			enc.Encode(map[string]string{"b": base64.StdEncoding.EncodeToString([]byte(out))}) // base64: a reason may hold bytes that are not UTF-8
			w.Flush()
		}
		if err != nil {
			return
		}
	}
}
