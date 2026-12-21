package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"go.etcd.io/bbolt"
	"gopkg.in/yaml.v3"
)

func TestNormalizeKey(t *testing.T) {
	for _, tc := range []struct {
		key  string
		leaf bool
		want string
	}{
		{"cve-2021-44228", true, "CVE-2021-44228"},
		{"CVE-2021-44228", true, "CVE-2021-44228"},
		{"GHSA-jfh8-c2jp-5v3q", true, "GHSA-jfh8-c2jp-5v3q"},
		{"Newtonsoft.Json", false, "newtonsoft.json"},
		{"github.com/Foo/Bar", false, "github.com/foo/bar"},
	} {
		if got := normalizeKey(tc.key, tc.leaf); got != tc.want {
			t.Errorf("normalizeKey(%q, %v) = %q, want %q", tc.key, tc.leaf, got, tc.want)
		}
	}
}

func TestMergeLeafCaseFold(t *testing.T) {
	l := leaves{}
	l.mergeLeaf("os/x/pkg/GHSA-AAAA", map[string]any{"A": 1, "Entries": []any{"a"}})
	// Differs from the first only by case: must merge, not coexist.
	l.mergeLeaf("os/x/pkg/ghsa-aaaa", map[string]any{"A": 2, "Entries": []any{"a", "b"}, "B": 3})
	if len(l) != 1 {
		t.Fatalf("got %d leaves, want 1", len(l))
	}
	e := l["os/x/pkg/ghsa-aaaa"]
	if e == nil || e.path != "os/x/pkg/GHSA-AAAA" {
		t.Fatalf("first spelling not kept: %+v", e)
	}
	if e.val["A"] != 1 || e.val["B"] != 3 {
		t.Errorf("unexpected merge: %v", e.val)
	}
	if got := e.val["Entries"].([]any); len(got) != 2 {
		t.Errorf("Entries not unioned: %v", got)
	}
}

func TestValidSegment(t *testing.T) {
	for key, want := range map[string]bool{
		"github.com/foo/bar": true,
		"..":                 false,
		"a/../b":             false,
		"a/./b":              false,
		"":                   false,
		"/image builder":     true,
		"trailing/":          true,
		"/":                  false,
		"//":                 false,
		"a\nb":               false,
	} {
		if got := validSegment(key); got != want {
			t.Errorf("validSegment(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestProtectStringsRoundTrip(t *testing.T) {
	in := map[string]any{
		"Description": "  indented\nsecond line",
		"List":        []any{"\nleading newline\nx", "plain"},
		" k\n":        "v",
	}
	b, err := yaml.Marshal(protectStrings(in))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatalf("unparseable output: %v\n%s", err, b)
	}
	if out["Description"] != "  indented\nsecond line" || out[" k\n"] != "v" ||
		out["List"].([]any)[0] != "\nleading newline\nx" {
		t.Errorf("did not round-trip:\n%s\n%v", b, out)
	}
	if !bytes.Contains(b, []byte("plain")) || strings.Contains(string(b), "|") {
		t.Errorf("unexpected block scalar:\n%s", b)
	}
}

func TestWriteTreeMergesOnlyCollisions(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "t.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket([]byte("alma 8"))
		if err != nil {
			return err
		}
		pkg, err := b.CreateBucket([]byte("Pkg"))
		if err != nil {
			return err
		}
		pkg2, err := b.CreateBucket([]byte("pkg"))
		if err != nil {
			return err
		}
		// Two raw bucket keys that normalize to os/alma 8/pkg, same CVE
		if err := pkg.Put([]byte("CVE-2024-0001"), []byte(`{"A":1,"Entries":["a"]}`)); err != nil {
			return err
		}
		if err := pkg2.Put([]byte("cve-2024-0001"), []byte(`{"A":2,"Entries":["b"],"B":3}`)); err != nil {
			return err
		}
		// An unshared leaf, and an empty value that must be skipped
		if err := pkg.Put([]byte("CVE-2024-0002"), []byte(`{"A":9}`)); err != nil {
			return err
		}
		return pkg.Put([]byte("CVE-2024-0003"), nil)
	}); err != nil {
		t.Fatal(err)
	}
	// The Red Hat CPE bucket is optional here: redHatCPEs tolerates its absence.
	var out bytes.Buffer
	if err := writeTree(db, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if n := strings.Count(got, "M 100644 inline "); n != 2 {
		t.Fatalf("got %d files, want 2:\n%s", n, got)
	}
	if !strings.Contains(got, "inline os/alma 8/pkg/CVE-2024-0001.yaml") ||
		!strings.Contains(got, "inline os/alma 8/pkg/CVE-2024-0002.yaml") {
		t.Errorf("unexpected paths:\n%s", got)
	}
	// Merged: first value wins for A, B added, Entries unioned.
	if !strings.Contains(got, "A: 1") || !strings.Contains(got, "B: 3") || !strings.Contains(got, "- b") {
		t.Errorf("unexpected merge:\n%s", got)
	}
}
