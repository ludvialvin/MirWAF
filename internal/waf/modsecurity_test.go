package waf

import (
	"testing"
)

func TestParseModSecurity(t *testing.T) {
	content := `
# comment
SecRule ARGS "@rx (?i)union\s+select" "id:942100,msg:'SQL Injection',severity:'CRITICAL'"
SecRule REQUEST_URI "@rx /etc/passwd" "id:930120,msg:'LFI',severity:'warning'"
SecRule ARGS "@pm bad" "id:1,msg:'unsupported'"
`
	rules, err := ParseModSecurity(content, 100)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("jumlah aturan = %d, ingin 2", len(rules))
	}
	if rules[0].RuleID != "CRS-942100" || rules[0].Severity != "critical" || rules[0].Target != "body" {
		t.Fatalf("rule[0] = %+v", rules[0])
	}
	if rules[1].RuleID != "CRS-930120" || rules[1].Target != "path" {
		t.Fatalf("rule[1] = %+v", rules[1])
	}
}

func TestParseModSecurityEmpty(t *testing.T) {
	if _, err := ParseModSecurity("no rules here", 10); err == nil {
		t.Fatalf("konten tanpa SecRule harus error")
	}
}
