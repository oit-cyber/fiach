package respond

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/oit-cyber/fiach/internal/plan"
)

// The action artifacts in actions/ are fixed VQL text that the collector
// sink builds into a one-action collector. These tests pin the VQL rules
// that the offline collector spike found, on the text, so every make check
// catches an edit that breaks one. scripts/actions-test.sh runs the
// artifacts for real.

const actionsDir = "../../actions/"

var (
	// lazyLet is a LET with = and no parameter list. It runs again at each
	// reference, so a check could give another answer after the action.
	lazyLet = regexp.MustCompile(`(?m)^\s*LET\s+\w+\s*=[^=>]`)
	// finalSelect is the last statement that starts a line with SELECT.
	finalSelect = regexp.MustCompile(`(?m)^\s*SELECT\s`)
)

// commonChecks are the checks every action makes, in this order, before it
// changes anything.
var commonChecks = []string{"LET os_ok <=", "LET deadline_ok <=", "LET host_ok <="}

// actionRuleGaps lists each VQL rule that def breaks. actionSteps are the
// variables of the steps that change the host; each must be set after the
// common checks and must appear in the final row.
func actionRuleGaps(def string, actionSteps []string) []string {
	var gaps []string
	for _, m := range lazyLet.FindAllString(def, -1) {
		gaps = append(gaps, "lazy LET: "+strings.TrimSpace(m))
	}
	for _, p := range []string{"- name: HostID\n", "- name: Hostname\n", "- name: NotAfter\n",
		`me.OS = "linux"`, "timestamp(string=NotAfter).Unix", "me.HostID = HostID", "me.Hostname = Hostname",
		"LET target_ok <=", "AS checks", "AS acted", "AS detail", "condition=\"x=>x\""} {
		if !strings.Contains(def, p) {
			gaps = append(gaps, "missing: "+p)
		}
	}
	last := -1
	for _, c := range commonChecks {
		i := strings.Index(def, c)
		if i < 0 || i < last {
			gaps = append(gaps, "check missing or out of order: "+c)
			continue
		}
		last = i
	}
	locs := finalSelect.FindAllStringIndex(def, -1)
	if len(locs) == 0 {
		return append(gaps, "no final SELECT")
	}
	final := def[locs[len(locs)-1][0]:]
	for _, s := range actionSteps {
		i := strings.Index(def, "LET "+s+" <=")
		if i < 0 || i < last {
			gaps = append(gaps, "action step missing or before the checks: "+s)
		}
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(s) + `\b`).MatchString(final) {
			gaps = append(gaps, "action step not in the final row: "+s)
		}
	}
	return gaps
}

// withoutComments drops the VQL comment lines, so a count of a name sees
// only code.
func withoutComments(def string) string {
	var b strings.Builder
	for line := range strings.Lines(def) {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			b.WriteString(line)
		}
	}
	return b.String()
}

func readAction(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(actionsDir + name) //nolint:gosec // G304: a fixed artifact name.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Positive control: the rule check sees a lazy LET, a step left out of the
// final row, and a step set before the checks.
func TestActions_RuleGapsSeesAViolation(t *testing.T) {
	good := readAction(t, "Custom.Fiach.Kill.yaml")
	if gaps := actionRuleGaps(good, []string{"killed"}); len(gaps) != 0 {
		t.Fatalf("the kill artifact has gaps: %q", gaps)
	}
	for name, bad := range map[string]string{
		"lazy LET":          strings.Replace(good, "LET host_ok <=", "LET host_ok =", 1),
		"step not in final": strings.Replace(good, "killed AS killed", "NULL AS gone", 1),
		// host_ok set first, before os_ok and deadline_ok.
		"checks reordered": strings.Replace(strings.Replace(good, "LET host_ok <=", "LET host_late <=", 1),
			"LET os_ok <=", "LET host_ok <= TRUE\n      LET os_ok <=", 1),
	} {
		if gaps := actionRuleGaps(bad, []string{"killed"}); len(gaps) == 0 {
			t.Errorf("%s: no gap found", name)
		}
	}
}

func TestActions_KillRules(t *testing.T) {
	def := readAction(t, "Custom.Fiach.Kill.yaml")
	if gaps := actionRuleGaps(def, []string{"killed"}); len(gaps) != 0 {
		t.Errorf("gaps: %q", gaps)
	}
	for _, p := range []string{"name: Custom.Fiach.Kill\n", "- name: PID\n", "- name: ProcessStart\n",
		// pslist(pid=N) lists every process when N names none, so the WHERE
		// repeats the PID. Inside the rows PID would mean the row's Pid (VQL
		// names ignore case), so the subquery uses target_pid only.
		"LET target_pid <= int(int=PID)", "LET target_start <= timestamp(string=ProcessStart).Unix",
		"pslist(pid=target_pid)", "WHERE Pid = target_pid", "timestamp(epoch=CreateTime).Unix = target_start",
		`PID =~ "(?-i)^[1-9][0-9]{0,9}$"`} {
		if !strings.Contains(def, p) {
			t.Errorf("missing %q", p)
		}
	}
	// Outside comments, PID appears only in its parameter, its check and
	// the target_pid binding, and ProcessStart only in its parameter and
	// the target_start binding.
	code := withoutComments(def)
	if n := strings.Count(code, "PID"); n != 3 || !strings.Contains(code, "PID =~") {
		t.Errorf("PID appears %d times outside comments, want 3 (parameter, check, binding)", n)
	}
	if n := strings.Count(code, "ProcessStart"); n != 2 {
		t.Errorf("ProcessStart appears %d times outside comments, want 2 (parameter, binding)", n)
	}
	if n := strings.Count(def, "pskill("); n != 1 {
		t.Errorf("pskill( appears %d times, want 1", n)
	}
	if strings.Contains(def, "execve") {
		t.Error("the kill artifact runs a program")
	}
}

func TestActions_QuarantineRules(t *testing.T) {
	def := readAction(t, "Custom.Fiach.Quarantine.yaml")
	if gaps := actionRuleGaps(def, []string{"up", "made", "copied", "removed"}); len(gaps) != 0 {
		t.Errorf("gaps: %q", gaps)
	}
	// The destination folder in the artifact must be the one the signed plan
	// names: plan.QuarantineDest is the rule the approver signed.
	dest, ok := plan.QuarantineDest(plan.OSLinux, strings.Repeat("a", 64))
	if !ok {
		t.Fatal("QuarantineDest refused a Linux hash")
	}
	folder := dest[:strings.LastIndex(dest, "/")+1]
	for _, p := range []string{"name: Custom.Fiach.Quarantine\n", "- name: Path\n", "- name: FileSHA256\n",
		`LET dir <= "` + strings.TrimSuffix(folder, "/") + `"`, `+ ".quarantine"`,
		`FileSHA256 =~ "(?-i)^[0-9a-f]{64}$"`, "upload(file=Path)", `permissions="0600"`,
		`Mode.String = "drwx------"`, "Sys.Uid = 0", "rm(filename=Path)",
		// A link or a second hard link would leave the file on the host.
		"NOT fst.IsLink", "fst.Sys.Nlink = 1",
		"again.Sys.Ino = fst.Sys.Ino AND again.Sys.Dev = fst.Sys.Dev",
		"if(condition=same_ok, then=rm(filename=Path))"} {
		if !strings.Contains(def, p) {
			t.Errorf("missing %q", p)
		}
	}
	// No parameter may name the destination: it comes from the hash only.
	for _, p := range []string{"- name: Dest", "- name: Destination", "- name: DstDir"} {
		if strings.Contains(def, p) {
			t.Errorf("a parameter names the destination: %q", p)
		}
	}
	if strings.Contains(def, "execve") {
		t.Error("the quarantine artifact runs a program")
	}
}

// isolateTable is the rule text of the isolation spike
// (docs/spikes/2026-12-15-isolation-spike.md): drop everything but loopback.
const isolateTable = `table inet fiach_isolate {
        chain input { type filter hook input priority -300; policy drop; iif "lo" accept; }
        chain output { type filter hook output priority -300; policy drop; oif "lo" accept; }
        chain forward { type filter hook forward priority -300; policy drop; }
      }`

func TestActions_IsolateRules(t *testing.T) {
	def := readAction(t, "Custom.Fiach.Isolate.yaml")
	if gaps := actionRuleGaps(def, []string{"applied", "listed"}); len(gaps) != 0 {
		t.Errorf("gaps: %q", gaps)
	}
	for _, p := range []string{"name: Custom.Fiach.Isolate\n", "- name: NftPath\n", "default: /usr/sbin/nft\n",
		"required_permissions:\n  - EXECVE\n", isolateTable,
		`execve(argv=[NftPath, "-f", rules]`, `execve(argv=[NftPath, "-j", "list", "table", "inet", "fiach_isolate"]`,
		"parse_json(data=listed[0].Stdout).nftables",
		// A planted table of the same name is deleted in the same transaction.
		"table inet fiach_isolate\n      delete table inet fiach_isolate\n      table inet fiach_isolate {",
		// The readback is exact: chains, priority, policy and the two rules.
		`prio = -300 AND policy = "drop"`, "len(list=rules_seen) = 2 AND len(list=rules_ok) = 2",
		`{"key":"iif"}},"right":"lo"}},{"accept":null}]`, `{"key":"oif"}},"right":"lo"}},{"accept":null}]`} {
		if !strings.Contains(def, p) {
			t.Errorf("missing %q", p)
		}
	}
	// Every execve takes a fixed argv list that starts with NftPath.
	if n, m := strings.Count(def, "execve("), strings.Count(def, "execve(argv=[NftPath, "); n != 2 || m != 2 {
		t.Errorf("execve( %d times, with argv=[NftPath %d times; want 2 and 2", n, m)
	}
}
