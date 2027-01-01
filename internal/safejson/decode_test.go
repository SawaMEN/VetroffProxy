package safejson

import (
	"strings"
	"testing"
)

func TestRejectsUnicodeLongSAndUppercaseAndNonObjectRoot(t *testing.T) {
	type doc struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	// U+017F (LATIN SMALL LETTER LONG S 'ſ') folds to ASCII 's'/'S' under Go's
	// encoding/json strings.EqualFold / unicode.SimpleFold matching.
	for _, raw := range []string{
		`{"ho\u017ft":"evil.example","host":"good.example"}`,
		`{"ho` + "\u017f" + `t":"evil.example"}`,
		`{"Host":"evil.example"}`,
		`{"host":"a","host":"b"}`,
		`null`,
		`[]`,
		`123`,
		`"string"`,
		`{"host":"ok"} {"extra":1}`,
	} {
		var out doc
		if err := Decode(strings.NewReader(raw), 4096, &out); err == nil {
			t.Errorf("Decode accepted %q -> %+v", raw, out)
		}
	}
	for _, raw := range []string{`null`, `[]`, `123`, `"x"`, `{"a":1,"a":2}`} {
		if got, err := DecodeObject(strings.NewReader(raw), 4096); err == nil {
			t.Errorf("DecodeObject accepted %q -> %+v", raw, got)
		}
	}
	var good doc
	if err := Decode(strings.NewReader(`{"host":"good.example","port":443}`), 4096, &good); err != nil {
		t.Fatalf("Decode rejected valid object: %v", err)
	}
	if good.Host != "good.example" || good.Port != 443 {
		t.Fatalf("unexpected decoded object: %+v", good)
	}
}
