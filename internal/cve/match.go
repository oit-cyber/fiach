package cve

import (
	"cmp"
	"slices"
	"strings"
)

// Status values of a Match. The package never says "not vulnerable".
const (
	StatusAffected = "affected"
	StatusPossible = "possible"
)

// Rule values of a Match: how the product matched the CVE entry.
const (
	RuleCPE   = "cpe"
	RuleAlias = "alias"
	RuleName  = "name"
)

const (
	maxVersionBytes = 256
	maxPartDigits   = 18 // 10^18 fits in a uint64, so the parse cannot overflow
	maxCPEBytes     = 1024
)

// MatcherVersion names the matching rules of MatchRecord and of the product
// index. A caller that stores a match keeps this text beside it, and changes
// of the rules must change it, so that a stored match from an older rule is
// not trusted. It holds no 0x1f byte, which the stored trust key uses as a
// separator.
const MatcherVersion = "2"

// Product is a collected Software row or an inventory firmware row. A later
// step converts the row. Vendor holds the publisher or manufacturer.
type Product struct {
	Source, Vendor, Name, Version string
	CPEs                          []string
}

// Match says that a CVE record lists a product. FixedIn holds the bounds and
// fix points of the matched entries, in version order.
type Match struct {
	CVE     string
	Status  string
	Rule    string
	FixedIn []string
}

// parseVersion splits on "." and needs every part to be 1 to 18 digits.
func parseVersion(s string) ([]uint64, bool) {
	if s == "" || len(s) > maxVersionBytes {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > maxPartDigits {
			return nil, false
		}
		var n uint64
		for j := 0; j < len(p); j++ {
			c := p[j]
			if c < '0' || c > '9' {
				return nil, false
			}
			n = n*10 + uint64(c-'0')
		}
		out[i] = n
	}
	return out, true
}

// compareVersion orders two dotted versions. A missing part counts as zero,
// so 1.2 equals 1.2.0. It reports false if either side cannot be compared.
func compareVersion(a, b string) (int, bool) {
	pa, ok := parseVersion(a)
	if !ok {
		return 0, false
	}
	pb, ok := parseVersion(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y uint64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c, true
		}
	}
	return 0, true
}

// versionOrder is a total order for FixedIn: comparable versions first, then
// the rest in byte order. Equal versions with different spelling fall back to
// bytes so that the output is deterministic.
func versionOrder(a, b string) int {
	c, ok := compareVersion(a, b)
	if ok {
		if c != 0 {
			return c
		}
		return strings.Compare(a, b)
	}
	_, aok := parseVersion(a)
	_, bok := parseVersion(b)
	switch {
	case aok && !bok:
		return -1
	case !aok && bok:
		return 1
	}
	return strings.Compare(a, b)
}

func isPlaceholder(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "*", "n/a":
		return true
	}
	return false
}

// usableName reports whether a vendor or product name can match anything.
func usableName(s string) bool { return s != "" && s != "n/a" }

// NoMatchReason returns why no record can ever match p, or "" when one can:
// "no vendor" or "no product name" when that name is not usable and neither
// an alias row nor a CPE names the product. A Linux package has no vendor,
// so it can match only through an alias row. A caller reports such a product
// as not checked, never as "not listed in the CVE data".
func NoMatchReason(p Product, a *Aliases) string {
	if v, n, ok := a.Lookup(p.Source, p.Vendor, p.Name); ok && usableName(normalise(v)) && usableName(normalise(n)) {
		return ""
	}
	for _, c := range p.CPEs {
		if _, ok := parseCPE(c); ok {
			return ""
		}
	}
	switch {
	case !usableName(normalise(p.Vendor)):
		return "no vendor"
	case !usableName(normalise(p.Name)):
		return "no product name"
	}
	return ""
}

// MatchRecord decides whether rec lists p. It tries CPE, then the alias table,
// then the exact normalised name. ok is false if no entry lists the product
// at the product's version.
func MatchRecord(rec Record, p Product, a *Aliases) (Match, bool) {
	aliasVendor, aliasProduct, aliased := a.Lookup(p.Source, p.Vendor, p.Name)
	aliasVendor, aliasProduct = normalise(aliasVendor), normalise(aliasProduct)
	vendor, name := normalise(p.Vendor), normalise(p.Name)

	best := Match{CVE: rec.ID}
	found := false
	var fixed []string
	for _, e := range rec.Affected {
		rule := ""
		eVendor, eProduct := normalise(e.Vendor), normalise(e.Product)
		switch {
		case cpeMatch(p.CPEs, e.CPEs):
			rule = RuleCPE
		case aliased && usableName(aliasVendor) && usableName(aliasProduct) && aliasVendor == eVendor && aliasProduct == eProduct:
			rule = RuleAlias
		case usableName(vendor) && usableName(name) && vendor == eVendor && name == eProduct:
			rule = RuleName
		default:
			continue
		}
		status, bounds := decideEntry(e, p.Version)
		if status == "" {
			continue
		}
		fixed = append(fixed, bounds...)
		// Affected wins over possible. The first entry of the winning
		// status names the rule.
		if !found || (status == StatusAffected && best.Status == StatusPossible) {
			best.Status, best.Rule = status, rule
			found = true
		}
	}
	if !found {
		return Match{}, false
	}
	slices.SortFunc(fixed, versionOrder)
	best.FixedIn = upgradesOnly(slices.Compact(fixed), p.Version)
	return best, true
}

// rangeResult is the outcome of one range or exact version for one product.
type rangeResult int

const (
	// rangeNone: the range does not cover the version.
	rangeNone rangeResult = iota
	// rangeUnclear: an exact unaffected version that cannot be compared with
	// the installed version. It may be that version, so a default status of
	// affected gives possible, not affected.
	rangeUnclear
	// rangeCleared: a range covers the version and a change point inside it
	// says "unaffected". The default status must not apply, but another range
	// can still say affected.
	rangeCleared
	rangePossible
	rangeAffected
	// rangeUnaffected: a listed unaffected range or version holds the
	// version. It removes the whole entry.
	rangeUnaffected
)

// decideEntry returns "affected", "possible" or "" for one entry, and the fix
// bounds that the entry names. A bound of a not-listed entry is dropped.
func decideEntry(e Affected, version string) (string, []string) {
	best := rangeNone
	var bounds []string
	for _, v := range e.Versions {
		var r rangeResult
		if v.LessThan == "" && v.LessThanOrEqual == "" {
			r = decideExact(v, version)
		} else {
			var b []string
			r, b = decideRange(v, version)
			bounds = append(bounds, b...)
		}
		if r == rangeUnaffected {
			return "", nil
		}
		best = max(best, r)
	}
	switch {
	case best == rangeAffected:
		return StatusAffected, bounds
	case best == rangePossible:
		return StatusPossible, bounds
	case best == rangeNone && e.DefaultStatus == "affected":
		// The default covers only a version that no listed range or
		// version covers.
		return StatusAffected, bounds
	case best == rangeUnclear && e.DefaultStatus == "affected":
		// A listed unaffected version may be the installed one.
		return StatusPossible, bounds
	}
	return "", nil
}

func knownVersionType(t string) bool { return t == "" || t == "semver" || t == "custom" }

func decideExact(v Version, version string) rangeResult {
	c, ok := compareVersion(version, v.Version)
	if !ok || isPlaceholder(v.Version) || !knownVersionType(v.VersionType) {
		// A string compare is no proof: the declared and the collected
		// text can differ and still name one build.
		if v.Status == "unaffected" {
			return rangeUnclear
		}
		return rangePossible
	}
	switch {
	case c != 0:
		return rangeNone
	case v.Status == "affected":
		return rangeAffected
	case v.Status == "unaffected":
		return rangeUnaffected
	}
	// An equal version with a status that this code does not know.
	return rangePossible
}

// decideRange handles one range and returns its fix bounds. The bounds are
// listed for every range, so a branch that the product does not use still
// shows the fix of another branch.
func decideRange(v Version, version string) (rangeResult, []string) {
	var bounds []string
	add := func(s string) {
		if s != "" && !isPlaceholder(s) {
			bounds = append(bounds, s)
		}
	}
	// Only an affected range names fixes. The upper end of an unaffected
	// range is where affected status can start again.
	if v.Status == "affected" {
		add(v.LessThan)
		for _, c := range v.Changes {
			if c.Status == "unaffected" {
				add(c.At)
			}
		}
	}

	// A start of "0" means the lowest version. "*" and "n/a" say nothing.
	lowest := strings.TrimSpace(v.Version) == "0"
	if !knownVersionType(v.VersionType) || (isPlaceholder(v.Version) && !lowest) {
		return rangePossible, bounds
	}
	if _, ok := parseVersion(version); !ok {
		return rangePossible, bounds
	}
	if _, ok := parseVersion(v.Version); !ok {
		return rangePossible, bounds
	}
	upper, strict := v.LessThan, true
	if upper == "" {
		upper, strict = v.LessThanOrEqual, false
	}
	if _, ok := parseVersion(upper); !ok {
		return rangePossible, bounds
	}
	if c, _ := compareVersion(version, v.Version); c < 0 {
		return rangeNone, bounds
	}
	c, _ := compareVersion(version, upper)
	if c > 0 || (c == 0 && strict) {
		return rangeNone, bounds
	}

	switch v.Status {
	case "affected":
	case "unaffected":
		return rangeUnaffected, nil
	default:
		// The range holds the version and its status is unclear.
		return rangePossible, bounds
	}

	// Changes apply in version order, not list order. The last change at or
	// below the version wins.
	changes := slices.Clone(v.Changes)
	for _, ch := range changes {
		if _, ok := parseVersion(ch.At); !ok {
			return rangePossible, bounds
		}
	}
	slices.SortStableFunc(changes, func(a, b Change) int { return versionOrder(a.At, b.At) })
	// Two changes at one point with different statuses leave the order to the
	// sort, so the range cannot decide.
	for i := 1; i < len(changes); i++ {
		if c, _ := compareVersion(changes[i-1].At, changes[i].At); c == 0 && changes[i-1].Status != changes[i].Status {
			return rangePossible, bounds
		}
	}
	status := "affected"
	for _, ch := range changes {
		if at, _ := compareVersion(ch.At, version); at <= 0 {
			status = ch.Status
		}
	}
	switch status {
	case "affected":
		return rangeAffected, bounds
	case "unaffected":
		return rangeCleared, bounds
	}
	// "unknown" or a status that this code does not know never clears a match.
	return rangePossible, bounds
}

// cpeMatch reports whether any collected CPE and any entry CPE name the same
// part, vendor and product. The CPE version field is ignored: Versions decide.
func cpeMatch(have, want []string) bool {
	for _, h := range have {
		hp, ok := parseCPE(h)
		if !ok {
			continue
		}
		for _, w := range want {
			if wp, ok := parseCPE(w); ok && hp == wp {
				return true
			}
		}
	}
	return false
}

type cpeName struct{ part, vendor, product string }

// parseCPE reads a CPE 2.3 formatted string. A wildcard or empty vendor or
// product names nothing, so it never matches.
func parseCPE(s string) (cpeName, bool) {
	if len(s) > maxCPEBytes || !strings.HasPrefix(s, "cpe:2.3:") {
		return cpeName{}, false
	}
	f := splitCPE(s)
	if len(f) != 13 {
		return cpeName{}, false
	}
	n := cpeName{strings.ToLower(f[2]), strings.ToLower(f[3]), strings.ToLower(f[4])}
	switch n.part {
	case "a", "o", "h":
	default:
		return cpeName{}, false
	}
	for _, x := range []string{n.vendor, n.product} {
		if x == "" || x == "*" || x == "-" {
			return cpeName{}, false
		}
	}
	return n, true
}

// splitCPE splits on colons that a backslash does not escape.
func splitCPE(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ':':
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// upgradesOnly keeps the bounds that are above the installed version, so that
// a fix of an older branch never reads as a downgrade. A bound that cannot be
// compared stays. If the installed version cannot be compared, all stay.
func upgradesOnly(bounds []string, installed string) []string {
	if _, ok := parseVersion(installed); !ok {
		return bounds
	}
	return slices.DeleteFunc(bounds, func(b string) bool {
		c, ok := compareVersion(b, installed)
		return ok && c <= 0
	})
}
