package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/sshsig/sshsigtest"
)

const ns = "fiach-customer@oit-cyber"

func golden(t testing.TB) (sig, pubLine, msg []byte) {
	t.Helper()
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", n)) //nolint:gosec // fixed test fixture names
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("golden.sig"), read("golden.pub"), read("golden.msg")
}

func goldenKey(t testing.TB) ed25519.PublicKey {
	t.Helper()
	_, line, _ := golden(t)
	pub, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func str(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // G115: test values are short
	return append(out, b...)
}

// blob builds a signed blob. The caller picks the hash name and reserved
// field, so a test can make a blob that only the rules refuse.
func blob(priv ed25519.PrivateKey, namespace, reserved, hash string, msg []byte) []byte {
	pub := priv.Public().(ed25519.PublicKey) //nolint:errcheck // ed25519.PrivateKey.Public returns this type
	pk := append(str([]byte("ssh-ed25519")), str(pub)...)
	sum := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	signed = append(signed, str([]byte(namespace))...)
	signed = append(signed, str([]byte(reserved))...)
	signed = append(signed, str([]byte(hash))...)
	signed = append(signed, str(sum[:])...)
	sg := append(str([]byte("ssh-ed25519")), str(ed25519.Sign(priv, signed))...)
	out := []byte("SSHSIG")
	out = binary.BigEndian.AppendUint32(out, 1)
	out = append(out, str(pk)...)
	out = append(out, str([]byte(namespace))...)
	out = append(out, str([]byte(reserved))...)
	out = append(out, str([]byte(hash))...)
	return append(out, str(sg)...)
}

func armour(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

func TestVerify_Golden(t *testing.T) {
	sig, _, msg := golden(t)
	if err := Verify(sig, goldenKey(t), ns, msg); err != nil {
		t.Fatalf("Verify(golden) = %v, want nil", err)
	}
}

func TestVerify_Refuses(t *testing.T) {
	sig, _, msg := golden(t)
	gpub := goldenKey(t)
	otherPub, _ := newKey(t)
	pub, priv := newKey(t)
	flipped := bytes.Clone(msg)
	flipped[0] ^= 1

	tests := []struct {
		name string
		sig  []byte
		pub  ed25519.PublicKey
		ns   string
		msg  []byte
		want error
	}{
		{"golden positive control", sig, gpub, ns, msg, nil},
		{"other key", sig, otherPub, ns, msg, ErrWrongKey},
		{"other namespace", sig, gpub, "fiach-release@oit-cyber", msg, ErrNamespace},
		{"message changed by one byte", sig, gpub, ns, flipped, ErrBadSignature},
		{"built blob positive control", armour(blob(priv, ns, "", "sha512", msg)), pub, ns, msg, nil},
		{"hash sha256", armour(blob(priv, ns, "", "sha256", msg)), pub, ns, msg, ErrMalformed},
		{"reserved not empty", armour(blob(priv, ns, "x", "sha512", msg)), pub, ns, msg, ErrMalformed},
		{"no begin line", bytes.TrimPrefix(sig, []byte("-----BEGIN SSH SIGNATURE-----\n")), gpub, ns, msg, ErrMalformed},
		{"no end line", bytes.TrimSuffix(sig, []byte("-----END SSH SIGNATURE-----\n")), gpub, ns, msg, ErrMalformed},
		{"empty", nil, gpub, ns, msg, ErrMalformed},
		{"bad base64", []byte("-----BEGIN SSH SIGNATURE-----\n!!!!\n-----END SSH SIGNATURE-----\n"), gpub, ns, msg, ErrMalformed},
		{"bytes after blob", armour(append(blob(priv, ns, "", "sha512", msg), 0)), pub, ns, msg, ErrMalformed},
		{"text after armour", append(bytes.Clone(sig), []byte("x\n")...), gpub, ns, msg, ErrMalformed},
		{"over size limit", bytes.Repeat([]byte("A"), MaxSignatureBytes+1), gpub, ns, msg, ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Verify(tc.sig, tc.pub, tc.ns, tc.msg)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerify_ErrorsCarryNoInput(t *testing.T) {
	_, priv := newKey(t)
	secret := "ZZ-hostile-namespace-ZZ"
	raw := armour(blob(priv, secret, "", "sha512", []byte("m")))
	pub := priv.Public().(ed25519.PublicKey) //nolint:errcheck // ed25519.PrivateKey.Public returns this type
	err := Verify(raw, pub, ns, []byte("m"))
	if !errors.Is(err, ErrNamespace) {
		t.Fatalf("err = %v, want ErrNamespace", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error carries input bytes: %q", err)
	}
}

func TestSign_RoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	msg := []byte("record bytes\n")
	sig := sshsigtest.Sign(t, priv, ns, msg)
	if err := Verify(sig, pub, ns, msg); err != nil {
		t.Fatalf("Verify(Sign) = %v", err)
	}
	if _, err := ParsePublicKey(sshsigtest.PublicKeyLine(pub)); err != nil {
		t.Fatalf("ParsePublicKey(PublicKeyLine) = %v", err)
	}

	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on the path")
	}
	dir := t.TempDir()
	sigFile := filepath.Join(dir, "m.sig")
	if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-Y", "check-novalidate", "-n", ns, "-s", sigFile) //nolint:gosec // path comes from LookPath
	cmd.Stdin = bytes.NewReader(msg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen check-novalidate: %v\n%s", err, out)
	}
}

func TestParsePublicKey(t *testing.T) {
	_, line, _ := golden(t)
	pub, _ := newKey(t)
	good := sshsigtest.PublicKeyLine(pub)
	wire := func(typ string, key []byte) []byte {
		b := append(str([]byte(typ)), str(key)...)
		return []byte(typ + " " + base64.StdEncoding.EncodeToString(b))
	}
	tests := []struct {
		name string
		line []byte
		ok   bool
	}{
		{"golden", line, true},
		{"built with comment", append(bytes.TrimSuffix(good, []byte("\n")), []byte(" release key\n")...), true},
		{"ssh-rsa", wire("ssh-rsa", make([]byte, 32)), false},
		{"bad base64", []byte("ssh-ed25519 !!!!"), false},
		{"31 byte key", wire("ssh-ed25519", make([]byte, 31)), false},
		{"33 byte key", wire("ssh-ed25519", make([]byte, 33)), false},
		{"type in blob differs", []byte("ssh-ed25519 " + strings.Fields(string(wire("ssh-rsa", make([]byte, 32))))[1]), false},
		{"trailing blob bytes", []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(append(str([]byte("ssh-ed25519")), str(make([]byte, 32))...), 0))), false},
		{"two lines", append(bytes.Clone(good), append([]byte("\n"), good...)...), false},
		{"empty", nil, false},
		{"oversize", bytes.Repeat([]byte("A"), MaxSignatureBytes+1), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePublicKey(tc.line)
			if tc.ok {
				if err != nil || len(got) != ed25519.PublicKeySize {
					t.Fatalf("got %v, %v; want key", got, err)
				}
				return
			}
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func FuzzVerify(f *testing.F) {
	sig, _, msg := golden(f)
	_, priv := newKey(f)
	f.Add(sig)
	f.Add(armour(blob(priv, ns, "", "sha256", msg)))
	f.Add(armour(blob(priv, ns, "x", "sha512", msg)))
	f.Add([]byte("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"))
	want := decodeArmour(f, sig)
	pub := goldenKey(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		if Verify(in, pub, ns, msg) != nil {
			return
		}
		// Ed25519 refuses a non-canonical signature and the parser refuses
		// trailing bytes, so only the golden blob can pass.
		if got := decodeArmour(t, in); !bytes.Equal(got, want) {
			t.Fatalf("accepted a blob that differs from the golden blob")
		}
	})
}

// decodeArmour removes the armour lines and decodes the base64 body.
func decodeArmour(t testing.TB, in []byte) []byte {
	t.Helper()
	var body strings.Builder
	for _, l := range strings.Split(string(in), "\n") {
		if strings.HasPrefix(l, "-----") {
			continue
		}
		body.WriteString(l)
	}
	raw, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		t.Fatalf("accepted input does not decode: %v", err)
	}
	return raw
}
