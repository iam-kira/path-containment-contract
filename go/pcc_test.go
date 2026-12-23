package pcc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vector struct {
	ID       string `json:"id"`
	Class    string `json:"class"`
	Profile  string `json:"profile"`
	Mode     string `json:"mode"`
	Root     string `json:"root"`
	Input    string `json:"input"`
	InputHex string `json:"input_hex"`
	Expect   struct {
		Verdict  string `json:"verdict"`
		Reason   string `json:"reason"`
		Resolved string `json:"resolved"`
	} `json:"expect"`
}

type corpus struct {
	Version string   `json:"version"`
	Vectors []vector `json:"vectors"`
}

// TestCorpus asserts this implementation is PCC-conformant at level lexical:
// it reproduces every vector's expected verdict and reason.
func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile("../vectors/lexical.json")
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(c.Vectors) == 0 {
		t.Fatal("empty corpus")
	}

	ran := 0
	for _, v := range c.Vectors {
		if v.Mode != "lexical" {
			continue
		}
		ran++
		p, ok := ParseProfile(v.Profile)
		if !ok {
			t.Errorf("%s: unknown profile %q", v.ID, v.Profile)
			continue
		}
		input := v.Input
		if v.InputHex != "" {
			b, err := hex.DecodeString(v.InputHex)
			if err != nil {
				t.Errorf("%s: bad input_hex %q: %v", v.ID, v.InputHex, err)
				continue
			}
			input = string(b)
		}

		got := Contain(v.Root, input, p)
		switch v.Expect.Verdict {
		case "contained":
			if !got.Contained {
				t.Errorf("%s (%s): want contained, got rejected(%s)", v.ID, v.Class, got.Reason)
				continue
			}
			if v.Expect.Resolved != "" && got.Resolved != v.Expect.Resolved {
				t.Errorf("%s (%s): resolved = %q, want %q", v.ID, v.Class, got.Resolved, v.Expect.Resolved)
			}
		case "rejected":
			if got.Contained {
				t.Errorf("%s (%s): want rejected(%s), got contained", v.ID, v.Class, v.Expect.Reason)
				continue
			}
			if string(got.Reason) != v.Expect.Reason {
				t.Errorf("%s (%s): reason = %s, want %s", v.ID, v.Class, got.Reason, v.Expect.Reason)
			}
		default:
			t.Errorf("%s: bad expect.verdict %q", v.ID, v.Expect.Verdict)
		}
	}
	t.Logf("ran %d lexical vectors", ran)
}
