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

// spec names each field of a built blob. A zero value is the valid choice, so
// a test sets only the one field that it wants the rules to refuse.
type spec struct {
	namespace string // signed namespace; empty means ns
	reserved  string
	hash      string // empty means sha512
	version   uint32 // 0 means 1
	keyType   string // type string in the key blob; empty means ssh-ed25519
	sigType   string // type string in the signature blob; empty means ssh-ed25519
	sigLen    int    // signature bytes; 0 means 64
	keyTrail  []byte // bytes after the key blob content
	sigTrail  []byte // bytes after the signature blob content
}

func build(priv ed25519.PrivateKey, sp spec, msg []byte) []byte {
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	namespace, hash := or(sp.namespace, ns), or(sp.hash, "sha512")
	version := sp.version
	if version == 0 {
		version = 1
	}
	pub := priv.Public().(ed25519.PublicKey) //nolint:errcheck // ed25519.PrivateKey.Public returns this type
	pk := append(str([]byte(or(sp.keyType, "ssh-ed25519"))), str(pub)...)
	pk = append(pk, sp.keyTrail...)
	sum := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	signed = append(signed, str([]byte(namespace))...)
	signed = append(signed, str([]byte(sp.reserved))...)
	signed = append(signed, str([]byte(hash))...)
	signed = append(signed, str(sum[:])...)
	raw := ed25519.Sign(priv, signed)
	if sp.sigLen != 0 {
		raw = append(raw, make([]byte, 64)...)[:sp.sigLen]
	}
	sg := append(str([]byte(or(sp.sigType, "ssh-ed25519"))), str(raw)...)
	sg = append(sg, sp.sigTrail...)
	out := []byte("SSHSIG")
	out = binary.BigEndian.AppendUint32(out, version)
	out = append(out, str(pk)...)
	out = append(out, str([]byte(namespace))...)
	out = append(out, str([]byte(sp.reserved))...)
	out = append(out, str([]byte(hash))...)
	return append(out, str(sg)...)
}

// blob builds a blob in which only the namespace, reserved and hash vary.
func blob(priv ed25519.PrivateKey, namespace, reserved, hash string, msg []byte) []byte {
	return build(priv, spec{namespace: namespace, reserved: reserved, hash: hash}, msg)
}

// withCR puts one carriage return inside the first body line.
func withCR(t testing.TB, sig []byte) []byte {
	t.Helper()
	lines := bytes.SplitN(sig, []byte("\n"), 3)
	if len(lines) != 3 {
		t.Fatal("golden signature has no body")
	}
	lines[1] = append(bytes.Clone(lines[1][:10]), append([]byte("\r"), lines[1][10:]...)...)
	return bytes.Join(lines, []byte("\n"))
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
	long := strings.Repeat("n", MaxSignatureBytes)
	short := strings.Repeat("n", MaxSignatureBytes/2)
	oversize := armour(build(priv, spec{namespace: long}, msg))
	underlimit := armour(build(priv, spec{namespace: short}, msg))
	if len(oversize) <= MaxSignatureBytes || len(underlimit) > MaxSignatureBytes {
		t.Fatalf("size fixtures: %d and %d bytes", len(oversize), len(underlimit))
	}
	crSig := withCR(t, sig)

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
		{"over size limit, otherwise valid", oversize, pub, long, msg, ErrMalformed},
		{"just under size limit control", underlimit, pub, short, msg, nil},
		{"trailing byte in key blob", armour(build(priv, spec{keyTrail: []byte{0}}, msg)), pub, ns, msg, ErrMalformed},
		{"trailing byte in signature blob", armour(build(priv, spec{sigTrail: []byte{0}}, msg)), pub, ns, msg, ErrMalformed},
		{"version 2", armour(build(priv, spec{version: 2}, msg)), pub, ns, msg, ErrMalformed},
		{"version 2147483648", armour(build(priv, spec{version: 1 << 31}, msg)), pub, ns, msg, ErrMalformed},
		{"key type ssh-rsa", armour(build(priv, spec{keyType: "ssh-rsa"}, msg)), pub, ns, msg, ErrMalformed},
		{"signature type ssh-rsa", armour(build(priv, spec{sigType: "ssh-rsa"}, msg)), pub, ns, msg, ErrMalformed},
		{"signature 63 bytes", armour(build(priv, spec{sigLen: 63}, msg)), pub, ns, msg, ErrMalformed},
		{"signature 65 bytes", armour(build(priv, spec{sigLen: 65}, msg)), pub, ns, msg, ErrMalformed},
		{"carriage return in body line", crSig, gpub, ns, msg, ErrMalformed},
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
	f.Add(withCR(f, sig))
	f.Add(armour(build(priv, spec{namespace: strings.Repeat("n", MaxSignatureBytes)}, msg)))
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

func TestVerifyReader_MatchesVerify(t *testing.T) {
	sig, _, msg := golden(t)
	pub := goldenKey(t)

	digest, err := VerifyReader(sig, pub, ns, bytes.NewReader(msg))
	if err != nil {
		t.Fatalf("VerifyReader(golden) = %v, want nil", err)
	}
	if want := sha512.Sum512(msg); digest != want {
		t.Fatal("VerifyReader digest differs from SHA-512 of the message")
	}

	// Positive control: a changed byte must fail both paths.
	bad := bytes.Clone(msg)
	bad[0] ^= 1
	if err := Verify(sig, pub, ns, bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify(changed) = %v, want ErrBadSignature", err)
	}
	if _, err := VerifyReader(sig, pub, ns, bytes.NewReader(bad)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("VerifyReader(changed) = %v, want ErrBadSignature", err)
	}
	if _, err := VerifyReader(sig, pub, "other@ns", bytes.NewReader(msg)); !errors.Is(err, ErrNamespace) {
		t.Fatalf("VerifyReader(namespace) = %v, want ErrNamespace", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk gone") }

func TestVerifyReader_ReadErrorIsNotASignatureResult(t *testing.T) {
	sig, _, _ := golden(t)
	_, err := VerifyReader(sig, goldenKey(t), ns, failingReader{})
	if err == nil || errors.Is(err, ErrBadSignature) {
		t.Fatalf("VerifyReader(read error) = %v, want a read error", err)
	}
}
