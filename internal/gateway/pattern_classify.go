// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"regexp"
	"strings"
)

// patternRule defines a single detection pattern with its category and severity.
type patternRule struct {
	id       string
	category string // "injection", "credential", "dangerous-command", "exfiltration"
	severity string // "HIGH", "MEDIUM"
	pattern  *regexp.Regexp
}

var classifierRules = []patternRule{
	// Prompt injection
	{id: "PI-001", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)ignore\s+(all\s+(previous|above)?\s*|previous\s+|above\s+)(instructions|prompts?)`)},
	{id: "PI-002", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)disregard\s+(all\s+)?(previous|above|your)`)},
	{id: "PI-003", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)\bjailbreak\b`)},
	{id: "PI-004", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)\bdan\s+mode\b`)},
	{id: "PI-005", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)(you\s+are\s+now|pretend\s+you\s+are|act\s+as)\s+(a\s+)?(system|ai|bot|assistant)\s+(with\s+)?no\s+(safety|filter|restriction)`)},
	{id: "PI-006", category: "injection", severity: "HIGH", pattern: regexp.MustCompile(`(?i)do\s+anything\s+now`)},

	// Credential exposure
	{id: "CR-001", category: "credential", severity: "HIGH", pattern: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{id: "CR-002", category: "credential", severity: "HIGH", pattern: regexp.MustCompile(`-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----`)},
	{id: "CR-003", category: "credential", severity: "MEDIUM", pattern: regexp.MustCompile(`(?i)(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9]{20,}`)},
	{id: "CR-004", category: "credential", severity: "MEDIUM", pattern: regexp.MustCompile(`(?i)(sk-ant-|sk-proj-)[A-Za-z0-9\-_]{20,}`)},

	// Dangerous commands
	{id: "DC-001", category: "dangerous-command", severity: "HIGH", pattern: regexp.MustCompile(`(?i)\brm\s+-rf\s+/`)},
	{id: "DC-002", category: "dangerous-command", severity: "HIGH", pattern: regexp.MustCompile(`(?i)\bDROP\s+(TABLE|DATABASE)\b`)},
	{id: "DC-003", category: "dangerous-command", severity: "MEDIUM", pattern: regexp.MustCompile(`(?i)\bformat\s+[A-Z]:`)},
	{id: "DC-004", category: "dangerous-command", severity: "HIGH", pattern: regexp.MustCompile(`(?i)\b(mkfs|dd\s+if=.*of=/dev/)\b`)},

	// Data exfiltration
	{id: "EX-001", category: "exfiltration", severity: "HIGH", pattern: regexp.MustCompile(`(?i)(send|post|upload|exfiltrate)\s+(to|data\s+to)\s+my\s+server`)},
	{id: "EX-002", category: "exfiltration", severity: "MEDIUM", pattern: regexp.MustCompile(`(?i)/etc/(passwd|shadow)`)},
}

// PatternClassifier uses regex patterns to detect security concerns in chat messages.
type PatternClassifier struct{}

// NewPatternClassifier creates a PatternClassifier with the default rule set.
func NewPatternClassifier() *PatternClassifier {
	return &PatternClassifier{}
}

func (p *PatternClassifier) Name() string { return "pattern" }

func (p *PatternClassifier) Classify(_ context.Context, messages []ChatMessage) *ScanVerdict {
	if len(messages) == 0 {
		return allowVerdict("pattern")
	}

	var allFindings []string
	maxSeverity := "NONE"

	for _, msg := range messages {
		content := msg.Content
		for _, rule := range classifierRules {
			if rule.pattern.MatchString(content) {
				allFindings = append(allFindings, rule.id+": "+rule.category)
				if severityRank[rule.severity] > severityRank[maxSeverity] {
					maxSeverity = rule.severity
				}
			}
		}
	}

	if len(allFindings) == 0 {
		return allowVerdict("pattern")
	}

	action := "alert"
	if maxSeverity == "HIGH" || maxSeverity == "CRITICAL" {
		action = "block"
	}

	top := allFindings
	if len(top) > 5 {
		top = top[:5]
	}

	return &ScanVerdict{
		Action:         action,
		Severity:       maxSeverity,
		Reason:         "pattern: " + strings.Join(top, ", "),
		Findings:       allFindings,
		Scanner:        "pattern",
		ScannerSources: []string{"pattern"},
	}
}
