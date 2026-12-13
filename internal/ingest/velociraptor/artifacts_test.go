package velociraptor

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v2"
)

// The collection artifacts and the parsers of later tasks are two halves of
// one row contract. These tests catch an edit to one half that the other half
// does not follow. They match text: they do not run VQL. The lab check in the
// task report runs the real collector.

const (
	artifactDir  = "../../../artifacts"
	packagingDir = "../../../packaging"
)

type artifactDef struct {
	Name       string `yaml:"name"`
	Type       string `yaml:"type"`
	Parameters []struct {
		Name string `yaml:"name"`
	} `yaml:"parameters"`
	Sources []struct {
		Query string `yaml:"query"`
	} `yaml:"sources"`
}

type artifactCase struct {
	file    string
	name    string
	calls   []string // each text the VQL must hold: a plugin or a source artifact call
	forbids []string // each text the VQL must not hold
	columns []string // the contract columns, and no others
}

var artifactCases = []artifactCase{
	{
		file: "Custom.Fiach.Connections.yaml", name: "Custom.Fiach.Connections",
		// Direct plugins with a name lookup. NetstatEnriched hashes and
		// verifies every process binary, which an OT host must not take.
		calls:   []string{"netstat(", "connections(", "pslist("},
		forbids: []string{"Artifact.", "hash(", "authenticode(", "token("},
		columns: []string{"Proto", "LocalIP", "LocalPort", "RemoteIP", "RemotePort", "State", "Pid", "Process"},
	},
	{
		file: "Custom.Fiach.Logons.yaml", name: "Custom.Fiach.Logons",
		calls: []string{
			"Artifact.Windows.EventLogs.RDPAuth(", "Artifact.Linux.Sys.LastUserLogin(",
			// RDPAuth: skip the System and Terminal Services logs.
			"System=", "LocalSessionManager=", "RemoteConnectionManager=",
			// The skip path holds "|", which no Windows file name can hold.
			`LET NoLog = "C:/Fiach|`,
			// LastUserLogin: keep every account and the largest count.
			"excluded_users=", "MaxCount=",
		},
		columns: []string{"Account", "Domain", "SID", "LogonType", "SourceIP", "Time", "EventID"},
	},
	{
		file: "Custom.Fiach.Software.yaml", name: "Custom.Fiach.Software",
		// The RHEL branch reads the rpm database with a fixed argv. dnf
		// and yum write cache and log files on the host.
		calls: []string{"Artifact.Windows.Sys.Programs(", "Artifact.Linux.Debian.Packages(", `argv=[Bin, "-qa"`, `"/usr/bin/rpm"`, `"/bin/rpm"`},
		// A bare name runs the first rpm on PATH, which a host user can plant.
		forbids: []string{"Linux.RHEL.Packages", "dnf", "yum", `["rpm"`},
		columns: []string{"Source", "Publisher", "Name", "Version"},
	},
}

// materialisedLetRe finds the start of a LET that runs when it is defined.
var materialisedLetRe = regexp.MustCompile(`^\w+(\([^)]*\))?\s*<=`)
var letSplitRe = regexp.MustCompile(`(?m)^\s*LET\s+`)

// execAtDefinition reports whether a materialised LET (the "<=" form) calls
// execve. It runs on every host when the line is read, not when the branch
// for its OS is chosen, so a Windows host would run a Linux command.
func execAtDefinition(q string) bool {
	for _, chunk := range letSplitRe.Split(q, -1) {
		if materialisedLetRe.MatchString(chunk) && strings.Contains(chunk, "execve(") {
			return true
		}
	}
	return false
}

var aliasRe = regexp.MustCompile(`\bAS\s+([A-Za-z_][A-Za-z0-9_]*)`)

// actionSwitchRe finds an action switch of a source artifact that is set to a
// true value, as a YAML parameter line or as a VQL argument.
var actionSwitchRe = regexp.MustCompile(`(?i)\b(KillProcess|DumpProcess)["']?\s*[:=]\s*["']?(y|yes|true|1)\b`)

// artifactGaps lists each part of the row contract that the definition lacks.
func artifactGaps(t *testing.T, c artifactCase, text string) []string {
	t.Helper()
	var def artifactDef
	if err := yaml.Unmarshal([]byte(text), &def); err != nil {
		return []string{"valid YAML: " + err.Error()}
	}
	var gaps []string
	if def.Name != c.name {
		gaps = append(gaps, "name "+c.name)
	}
	if def.Type != "CLIENT" {
		gaps = append(gaps, "type CLIENT")
	}
	if len(def.Sources) != 1 {
		// One source gives one results file, which the end row closes.
		return append(gaps, "exactly one source")
	}
	q := def.Sources[0].Query
	for _, call := range c.calls {
		if !strings.Contains(q, call) {
			gaps = append(gaps, "call "+call)
		}
	}
	for _, bad := range c.forbids {
		if strings.Contains(q, bad) {
			gaps = append(gaps, "forbidden "+bad)
		}
	}

	if execAtDefinition(q) {
		gaps = append(gaps, "execve in a LET with <=")
	}

	var end map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSpace(EndRow)), &end); err != nil || len(end) != 1 {
		t.Fatalf("EndRow is not one JSON string member: %v", err)
	}
	for k, v := range end {
		if !strings.Contains(q, `LET End = SELECT "`+v+`" AS `+k+` FROM scope()`) {
			gaps = append(gaps, "end row definition")
		}
	}
	if !strings.Contains(q, "FROM chain(") || !strings.HasSuffix(strings.TrimSpace(q), "=End)") {
		gaps = append(gaps, "chain() that ends with the end row")
	}

	// The aliases are the columns of every row: the contract, then FiachEnd.
	got := map[string]bool{}
	for _, m := range aliasRe.FindAllStringSubmatch(q, -1) {
		// A name with a leading underscore is a helper, not a column of the
		// row: it does not leave the query that holds it.
		if strings.HasPrefix(m[1], "_") {
			continue
		}
		got[m[1]] = true
	}
	want := map[string]bool{"FiachEnd": true}
	for _, col := range c.columns {
		want[col] = true
	}
	for col := range want {
		if !got[col] {
			gaps = append(gaps, "column "+col)
		}
	}
	for col := range got {
		if !want[col] {
			gaps = append(gaps, "extra column "+col)
		}
	}
	sort.Strings(gaps)
	return gaps
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a fixed repo path from the test
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestArtifact_MatchesTheRowContract(t *testing.T) {
	for _, c := range artifactCases {
		t.Run(c.name, func(t *testing.T) {
			text := readFile(t, filepath.Join(artifactDir, c.file))
			if gaps := artifactGaps(t, c, text); len(gaps) != 0 {
				t.Fatalf("the artifact lacks %q", gaps)
			}

			// Positive control: each edit is caught.
			cuts := []string{`"fiach.end.v1" AS FiachEnd`, "FROM chain(", "name: " + c.name}
			for _, col := range c.columns {
				cuts = append(cuts, " AS "+col)
			}
			cuts = append(cuts, c.calls...)
			for _, cut := range cuts {
				if gaps := artifactGaps(t, c, strings.ReplaceAll(text, cut, "")); len(gaps) == 0 {
					t.Errorf("a definition without %q passed", cut)
				}
			}
			for _, bad := range c.forbids {
				planted := strings.Replace(text, "LET End = ", "-- "+bad+"\n      LET End = ", 1)
				if gaps := artifactGaps(t, c, planted); len(gaps) == 0 {
					t.Errorf("a definition with %q passed", bad)
				}
			}
			// Control: the old rpm form runs at definition time and is flagged.
			old := strings.Replace(text, "LET End = ", `LET RpmOut <= SELECT Stdout FROM execve(argv=["x"])`+"\n      LET End = ", 1)
			if gaps := artifactGaps(t, c, old); len(gaps) == 0 {
				t.Error("a definition with a materialised execve passed")
			}
			extra := strings.Replace(text, "SELECT * FROM chain(", "SELECT 1 AS Extra FROM scope()\n\n      SELECT * FROM chain(", 1)
			if gaps := artifactGaps(t, c, extra); len(gaps) == 0 {
				t.Error("a definition with an extra column passed")
			}
		})
	}
}

func TestArtifacts_AreInBothCollectorTemplates(t *testing.T) {
	for _, tmpl := range []string{"collector-linux.yaml.tmpl", "collector-windows.yaml.tmpl"} {
		text := readFile(t, filepath.Join(packagingDir, tmpl))
		for _, c := range artifactCases {
			if !strings.Contains(text, "\n "+c.name+":") {
				t.Errorf("%s does not list %s", tmpl, c.name)
			}
		}
		// Control: the check fails when an artifact is missing.
		cut := strings.Replace(text, "\n "+artifactCases[0].name+":", "\n", 1)
		if strings.Contains(cut, "\n "+artifactCases[0].name+":") {
			t.Errorf("control: %s still listed after the cut", tmpl)
		}
	}
}

func TestArtifacts_NeverSetActionSwitches(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(artifactDir, "Custom.Fiach.*.yaml"))
	if err != nil || len(paths) < len(artifactCases) {
		t.Fatalf("found %d artifacts, want at least %d: %v", len(paths), len(artifactCases), err)
	}
	tmpls, err := filepath.Glob(filepath.Join(packagingDir, "collector-*.yaml.tmpl"))
	if err != nil || len(tmpls) != 2 {
		t.Fatalf("found %d collector templates, want 2: %v", len(tmpls), err)
	}
	for _, p := range append(paths, tmpls...) {
		if actionSwitchRe.MatchString(readFile(t, p)) {
			t.Errorf("%s sets an action switch", filepath.Base(p))
		}
	}

	// The cases are shared with scripts/release-test.sh. A name that starts
	// with "hit-" must be flagged and one that starts with "ok-" must pass.
	// The hit cases are the positive controls: the check can fail.
	cases, err := filepath.Glob(filepath.Join("testdata", "actionswitch", "*.txt"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("found %d action switch cases: %v", len(cases), err)
	}
	var hits, oks int
	for _, p := range cases {
		name := filepath.Base(p)
		got := actionSwitchRe.MatchString(readFile(t, p))
		switch {
		case strings.HasPrefix(name, "hit-"):
			hits++
			if !got {
				t.Errorf("control: %s was not flagged", name)
			}
		case strings.HasPrefix(name, "ok-"):
			oks++
			if got {
				t.Errorf("%s was flagged", name)
			}
		default:
			t.Errorf("%s starts with neither hit- nor ok-", name)
		}
	}
	if hits == 0 || oks == 0 {
		t.Errorf("the case set needs both verdicts: %d hit, %d ok", hits, oks)
	}
}

// protoGaps returns the exact protocol maps that the Connections query lacks,
// and a note when the query has another Proto column. Each source maps
// "TCP" and "UDP" by equality and writes "" for any other value, so that
// the parser rejects the row and never reads a guessed protocol.
func protoGaps(text string) []string {
	want := []string{
		`if(condition=TypeString = "TCP", then="tcp", else=if(condition=TypeString = "UDP", then="udp", else="")) AS Proto`,
		`if(condition=Type = "TCP", then="tcp", else=if(condition=Type = "UDP", then="udp", else="")) AS Proto`,
	}
	var gaps []string
	for _, w := range want {
		if !strings.Contains(text, w) {
			gaps = append(gaps, w)
		}
	}
	if n := strings.Count(text, " AS Proto"); n != len(want) {
		gaps = append(gaps, "another Proto column")
	}
	return gaps
}

func TestConnectionsArtifact_MapsExactProtocols(t *testing.T) {
	text := readFile(t, filepath.Join(artifactDir, "Custom.Fiach.Connections.yaml"))
	if gaps := protoGaps(text); len(gaps) != 0 {
		t.Fatalf("the Connections artifact lacks %q", gaps)
	}
	// Positive controls: a guess for another value, or a regex compare, fails.
	for _, edit := range [][2]string{
		{`then="udp", else="")) AS Proto`, `then="udp", else="tcp")) AS Proto`},
		{`condition=Type = "TCP"`, `condition=Type =~ "^TCP$"`},
	} {
		if gaps := protoGaps(strings.Replace(text, edit[0], edit[1], 1)); len(gaps) == 0 {
			t.Errorf("control: the edit %q passed", edit[1])
		}
	}
}
