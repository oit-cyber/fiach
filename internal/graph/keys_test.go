package graph

import "testing"

func TestKey_FieldBoundaries(t *testing.T) {
	if Key("Host", "a", "bc") == Key("Host", "ab", "c") {
		t.Fatal("fields a|bc and ab|c gave the same key")
	}
}

// The golden value comes from the recipe, not from Key:
//
//	printf 'fiach.key.v1\x1fHost\x1fa\x1fbc' | sha256sum
func TestKey_Stable(t *testing.T) {
	const want = "84982d3ea733b9dc9b3568fe4060c92f1c2cd7d11f997f4311fdf3ece1d36b54"
	if got := Key("Host", "a", "bc"); got != want {
		t.Fatalf("Key = %s, want %s", got, want)
	}
}

func TestKey_LabelIsPartOfKey(t *testing.T) {
	if Key("Host", "a") == Key("Zone", "a") {
		t.Fatal("two labels gave the same key")
	}
}
