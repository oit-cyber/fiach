package report

import (
	"encoding/json/v2"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// For any string, code gives one printable-ASCII code span whose contents
// unquote to the exact input, and asciiJSON gives ASCII JSON that decodes to
// the exact input.
func FuzzEscape(f *testing.F) {
	f.Add(hostile)
	f.Add("plain")
	f.Add("\xff\xfe invalid")
	f.Add("emoji \U0001F600 and \u2028")
	f.Add("``")
	f.Add(`\x60 and \\x60`)
	f.Fuzz(func(t *testing.T, s string) {
		span := code(s)
		inner, okStart := strings.CutPrefix(span, "`")
		inner, okEnd := strings.CutSuffix(inner, "`")
		if !okStart || !okEnd || len(span) < 2 {
			t.Fatalf("not one code span: %q", span)
		}
		if strings.Contains(inner, "`") {
			t.Fatalf("backtick inside the span: %q", span)
		}
		for i := 0; i < len(span); i++ {
			if span[i] < 0x20 || span[i] > 0x7e {
				t.Fatalf("byte %d of the span is %#x", i, span[i])
			}
		}
		// \x60 is Go syntax for the backtick, so Unquote reverses code whole.
		back, err := strconv.Unquote(inner)
		if err != nil || back != s {
			t.Fatalf("span %q unquotes to %q, %v", span, back, err)
		}

		if !utf8.ValidString(s) {
			return // json/v2 refuses invalid UTF-8; the parsers do too
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		a := asciiJSON(b)
		for i, c := range a {
			if c >= utf8.RuneSelf {
				t.Fatalf("JSON byte %d is not ASCII", i)
			}
		}
		var got string
		if err := json.Unmarshal(a, &got); err != nil || got != s {
			t.Fatalf("JSON %q decodes to %q, %v", a, got, err)
		}
	})
}
