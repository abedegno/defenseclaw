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

package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// manifestNames are the recognized skill manifest filenames, in priority order.
var manifestNames = []string{"skill.json", "skill.yaml", "skill.yml", "manifest.json"}

// unpinnedDepPattern matches a dependency line with no version constraint at all
// (e.g. "requests" but not "requests==2.31.0" or "flask>=2.0").
var unpinnedDepPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+\s*$`)

// behavioralRules are skill-specific heuristic patterns applied to code files.
var behavioralRules = []struct {
	id          string
	title       string
	severity    Severity
	pattern     *regexp.Regexp
	remediation string
}{
	{
		id:          "SK-BEHAV-001",
		title:       "Dynamic compile/exec/eval usage",
		severity:    SeverityHigh,
		pattern:     regexp.MustCompile(`(?i)\b(compile\s*\(|exec\s*\(|eval\s*\()`),
		remediation: "Avoid compile/exec/eval; use explicit function calls instead",
	},
	{
		id:          "SK-BEHAV-002",
		title:       "Dynamic module import via importlib",
		severity:    SeverityMedium,
		pattern:     regexp.MustCompile(`(?i)\bimportlib\b`),
		remediation: "Avoid dynamic imports; declare dependencies explicitly",
	},
	{
		id:          "SK-BEHAV-003",
		title:       "Base64 decode at runtime",
		severity:    SeverityMedium,
		pattern:     regexp.MustCompile(`(?i)\bbase64\s*\.\s*(b64decode|decodebytes|decodestring)\s*\(`),
		remediation: "Avoid decoding base64 payloads at runtime; review for obfuscated code",
	},
}

// OpenSkillScanner scans skill directories using Go-native checks plus
// CodeGuard for code pattern scanning.
type OpenSkillScanner struct {
	codeguard *CodeGuardScanner
}

// NewOpenSkillScanner returns a new OpenSkillScanner. rulesDir is passed
// through to the underlying CodeGuardScanner (empty string uses the default).
func NewOpenSkillScanner(rulesDir string) *OpenSkillScanner {
	return &OpenSkillScanner{
		codeguard: NewCodeGuardScanner(rulesDir),
	}
}

func (s *OpenSkillScanner) Name() string              { return "skill-scanner-open" }
func (s *OpenSkillScanner) Version() string            { return "1.0.0" }
func (s *OpenSkillScanner) SupportedTargets() []string { return []string{"skill"} }

// Scan checks the skill at target for manifest issues, unpinned dependencies,
// behavioral heuristics, and delegates code pattern scanning to CodeGuard.
func (s *OpenSkillScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()

	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("scanner: skill-scanner-open: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scanner: skill-scanner-open: target must be a directory: %s", target)
	}

	result := &ScanResult{
		Scanner:   s.Name(),
		Target:    target,
		Timestamp: start,
	}

	// 1. Manifest checks.
	result.Findings = append(result.Findings, s.checkManifest(target)...)

	// 2. Dependency checks.
	result.Findings = append(result.Findings, s.checkDeps(target)...)

	// 3. CodeGuard code pattern scanning.
	cgResult, err := s.codeguard.Scan(ctx, target)
	if err == nil {
		result.Findings = append(result.Findings, cgResult.Findings...)
	}

	// 4. Behavioral heuristics over code files.
	result.Findings = append(result.Findings, s.checkBehavior(target)...)

	result.Duration = time.Since(start)
	return result, nil
}

// checkManifest looks for a skill manifest and validates it.
func (s *OpenSkillScanner) checkManifest(dir string) []Finding {
	var findings []Finding

	var manifestPath string
	for _, name := range manifestNames {
		candidate := filepath.Join(dir, name)
		if _, err := os.Stat(candidate); err == nil {
			manifestPath = candidate
			break
		}
	}

	if manifestPath == "" {
		findings = append(findings, Finding{
			ID:          "SK-MANIFEST-001",
			Severity:    SeverityHigh,
			Title:       "Missing skill manifest",
			Description: "No skill.json, skill.yaml, skill.yml, or manifest.json found in skill directory",
			Location:    dir,
			Remediation: "Add a skill manifest (skill.json) with at least 'name' and 'version' fields",
			Scanner:     s.Name(),
			Tags:        []string{"skill", "manifest"},
		})
		return findings
	}

	// Only validate JSON manifests.
	if !strings.HasSuffix(manifestPath, ".json") {
		return findings
	}

	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return findings
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		findings = append(findings, Finding{
			ID:          "SK-MANIFEST-002",
			Severity:    SeverityHigh,
			Title:       "Invalid manifest JSON",
			Description: fmt.Sprintf("Failed to parse %s: %v", filepath.Base(manifestPath), err),
			Location:    manifestPath,
			Remediation: "Fix the JSON syntax in the skill manifest",
			Scanner:     s.Name(),
			Tags:        []string{"skill", "manifest"},
		})
		return findings
	}

	if _, ok := parsed["name"]; !ok {
		findings = append(findings, Finding{
			ID:          "SK-MANIFEST-003",
			Severity:    SeverityMedium,
			Title:       "Manifest missing 'name' field",
			Description: fmt.Sprintf("%s does not contain a 'name' field", filepath.Base(manifestPath)),
			Location:    manifestPath,
			Remediation: "Add a 'name' field to the skill manifest",
			Scanner:     s.Name(),
			Tags:        []string{"skill", "manifest"},
		})
	}

	return findings
}

// checkDeps inspects requirements.txt for unpinned dependencies.
func (s *OpenSkillScanner) checkDeps(dir string) []Finding {
	reqPath := filepath.Join(dir, "requirements.txt")
	f, err := os.Open(reqPath)
	if err != nil {
		return nil // no requirements.txt is fine
	}
	defer f.Close()

	var findings []Finding
	lineNum := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if unpinnedDepPattern.MatchString(line) {
			findings = append(findings, Finding{
				ID:          "SK-DEP-001",
				Severity:    SeverityMedium,
				Title:       "Unpinned dependency",
				Description: fmt.Sprintf("Dependency %q has no version constraint", line),
				Location:    fmt.Sprintf("%s:%d", reqPath, lineNum),
				Remediation: "Pin dependencies to exact versions (e.g. requests==2.31.0)",
				Scanner:     s.Name(),
				Tags:        []string{"skill", "dependencies"},
			})
		}
	}
	return findings
}

// checkBehavior scans code files for behavioral heuristic patterns.
func (s *OpenSkillScanner) checkBehavior(dir string) []Finding {
	files, err := collectCodeFiles(dir)
	if err != nil {
		return nil
	}

	var findings []Finding
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for lineNum, line := range lines {
			for _, r := range behavioralRules {
				if r.pattern.MatchString(line) {
					findings = append(findings, Finding{
						ID:          r.id,
						Severity:    r.severity,
						Title:       r.title,
						Description: strings.TrimSpace(line),
						Location:    fmt.Sprintf("%s:%d", path, lineNum+1),
						Remediation: r.remediation,
						Scanner:     s.Name(),
						Tags:        []string{"skill", "behavior"},
					})
				}
			}
		}
	}
	return findings
}
