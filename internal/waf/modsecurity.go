package waf

import (
	"errors"
	"regexp"
	"strings"
)

// ParsedSecRule adalah aturan yang diekstrak dari file SecRule ModSecurity
// (subset: pola regex "..." pada @rx).
type ParsedSecRule struct {
	RuleID   string
	Message  string
	Pattern  string
	Target   string // "all" default, atau field yang disebut (ARGS/REQUEST_URI/...)
	Severity string
}

// secRuleRE mencocokkan baris SecRule sederhana:
// SecRule ARGS "@rx <pattern>" "id:...,msg:'...',severity:'...'"
var secRuleRE = regexp.MustCompile(`(?i)SecRule\s+(\S+)\s+"@rx\s+([^"]+)"\s+"([^"]*)"`)
var secIDRE = regexp.MustCompile(`(?i)id:(\d+)`)
var secMsgRE = regexp.MustCompile(`(?i)msg:'([^']*)'`)
var secSevRE = regexp.MustCompile(`(?i)severity:'?([a-z]+)'?`)

// ParseModSecurity mengekstrak aturan @rx dari isi file SecRule (subset
// OWASP CRS). Baris yang tidak didukung (transformasi, @pm, dll.) dilewati.
func ParseModSecurity(content string, limit int) ([]ParsedSecRule, error) {
	if limit <= 0 {
		limit = 200
	}
	var out []ParsedSecRule
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := secRuleRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var rule ParsedSecRule
		rule.Target = targetFromSecVars(m[1])
		rule.Pattern = strings.TrimSpace(m[2])
		// Validasi regex agar tidak membuat engine gagal.
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			continue
		}
		opts := m[3]
		if idm := secIDRE.FindStringSubmatch(opts); idm != nil {
			rule.RuleID = "CRS-" + idm[1]
		}
		if msgm := secMsgRE.FindStringSubmatch(opts); msgm != nil {
			rule.Message = msgm[1]
		}
		if sevm := secSevRE.FindStringSubmatch(opts); sevm != nil {
			rule.Severity = normalizeSecSeverity(sevm[1])
		} else {
			rule.Severity = "medium"
		}
		if rule.Message == "" {
			rule.Message = "CRS rule " + rule.RuleID
		}
		if rule.RuleID == "" {
			rule.RuleID = "CRS-AUTO-" + strings.ToLower(strings.TrimSpace(rule.Pattern))[:minInt(len(rule.Pattern), 12)]
			rule.RuleID = strings.Map(func(r rune) rune {
				if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
					return r
				}
				return '-'
			}, rule.RuleID)
		}
		out = append(out, rule)
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("tidak ada baris SecRule @rx yang dapat diimpor")
	}
	return out, nil
}

func targetFromSecVars(vars string) string {
	v := strings.ToUpper(vars)
	switch {
	case strings.Contains(v, "REQUEST_URI"), strings.Contains(v, "REQUEST_BASENAME"):
		return "path"
	case strings.Contains(v, "REQUEST_HEADERS"), strings.Contains(v, "HEADER"):
		return "header"
	case strings.Contains(v, "ARGS"), strings.Contains(v, "BODY"):
		return "body"
	case strings.Contains(v, "REQUEST_USER_AGENT"):
		return "user-agent"
	}
	return "all"
}

func normalizeSecSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "error", "high":
		return "high"
	case "warning", "medium":
		return "medium"
	case "notice", "low":
		return "low"
	}
	return "medium"
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
