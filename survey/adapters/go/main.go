// PCC Phase 2 — Go adapters. Emits one decisions file per library:
//
//	<lib>.decisions.json = {label, lang, decisions: {id: {decision, surviving_hex}}}
//
// The combiner (survey/run_survey.py) judges the surviving names through pcc.py,
// so these adapters only report what the library did (accept/reject + output).
//
//	go mod tidy && go run .
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"
)

type vector struct {
	ID       string `json:"id"`
	Mode     string `json:"mode"`
	Input    string `json:"input"`
	InputHex string `json:"input_hex"`
}

type decision struct {
	Decision     string `json:"decision"`
	SurvivingHex string `json:"surviving_hex,omitempty"`
}

type file struct {
	Label     string              `json:"label"`
	Lang      string              `json:"lang"`
	Decisions map[string]decision `json:"decisions"`
}

func inputBytes(v vector) []byte {
	if v.InputHex != "" {
		b, err := hex.DecodeString(v.InputHex)
		if err == nil {
			return b
		}
	}
	return []byte(v.Input)
}

func accept(surviving []byte) decision {
	return decision{Decision: "accept", SurvivingHex: hex.EncodeToString(surviving)}
}

// filepath-securejoin: resolves and *clamps* an untrusted path inside root.
// root must be a real, accessible directory (SecureJoin lstat-walks it).
func securejoinDecision(root string, name []byte) decision {
	res, err := securejoin.SecureJoin(root, string(name))
	if err != nil {
		return decision{Decision: "reject"}
	}
	rel := strings.TrimPrefix(res, root)
	rel = strings.TrimPrefix(rel, string(filepath.Separator))
	rel = strings.TrimPrefix(rel, "/")
	return accept([]byte(filepath.ToSlash(rel)))
}

// stdlib os.Root (Go 1.24+): rejects paths that escape the root. We separate a
// containment failure (any non-ENOENT error) from a merely-missing file (ENOENT
// = would be contained). os.Root does not rewrite, so the surviving name is the
// input.
func osRootDecision(dir string, name []byte) decision {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return decision{Decision: "reject"}
	}
	defer r.Close()
	f, err := r.Open(string(name))
	if err == nil {
		f.Close()
		return accept(name)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return accept(name) // contained, just absent
	}
	return decision{Decision: "reject"}
}

func main() {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "vectors", "lexical.json"))
	if err != nil {
		panic(err)
	}
	var corpus struct {
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		panic(err)
	}

	dir, err := os.MkdirTemp("", "pcc-osroot-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	sj := map[string]decision{}
	osr := map[string]decision{}
	for _, v := range corpus.Vectors {
		if v.Mode != "lexical" {
			continue
		}
		b := inputBytes(v)
		sj[v.ID] = securejoinDecision(dir, b)
		osr[v.ID] = osRootDecision(dir, b)
	}

	write("filepath-securejoin.decisions.json", file{"filepath-securejoin", goLang(), sj})
	write("os-root.decisions.json", file{"os.Root (stdlib)", goLang(), osr})
}

func goLang() string { return strings.Replace(runtime.Version(), "go", "go ", 1) }

func write(name string, f file) {
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(name, b, 0o644); err != nil {
		panic(err)
	}
	println("wrote", name, len(f.Decisions), "decisions")
}
