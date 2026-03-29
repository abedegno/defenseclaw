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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// dangerousToolPatterns matches tool names or descriptions that suggest
// arbitrary code or shell execution capabilities.
var dangerousToolPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bexec\b`),
	regexp.MustCompile(`(?i)\bshell\b`),
	regexp.MustCompile(`(?i)\bbash\b`),
	regexp.MustCompile(`(?i)\bcmd\b`),
	regexp.MustCompile(`(?i)\beval\b`),
	regexp.MustCompile(`(?i)run_command`),
	regexp.MustCompile(`(?i)\bsystem\b`),
}

// secretPatterns matches common plaintext secret formats in env var values.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^sk-`),
	regexp.MustCompile(`^AKIA`),
	regexp.MustCompile(`^ghp_`),
	regexp.MustCompile(`^ghs_`),
	regexp.MustCompile(`^glpat-`),
	regexp.MustCompile(`^eyJ`), // JWT
	regexp.MustCompile(`(?i)-----BEGIN\s+\w+\s+PRIVATE\s+KEY-----`),
}

type mcpConfig struct {
	Name      string            `json:"name"`
	Transport string            `json:"transport"`
	URL       string            `json:"url"`
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	Tools     []mcpTool         `json:"tools"`
}

type mcpTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// OpenMCPScanner is a Go-native MCP server configuration scanner. It does not
// require any external Python CLI and checks for common security issues in MCP
// server JSON config files.
type OpenMCPScanner struct {
	rulesDir string
}

// NewOpenMCPScanner creates an OpenMCPScanner. rulesDir is currently unused but
// reserved for future rule extension (matches the CodeGuard constructor pattern).
func NewOpenMCPScanner(rulesDir string) *OpenMCPScanner {
	return &OpenMCPScanner{rulesDir: rulesDir}
}

func (s *OpenMCPScanner) Name() string            { return "mcp-scanner-open" }
func (s *OpenMCPScanner) Version() string         { return "1.0.0" }
func (s *OpenMCPScanner) SupportedTargets() []string { return []string{"mcp"} }

// Scan reads the MCP server JSON config at target and returns security findings.
func (s *OpenMCPScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()

	data, err := os.ReadFile(target)
	if err != nil {
		return nil, fmt.Errorf("mcp-scanner-open: read %s: %w", target, err)
	}

	var cfg mcpConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("mcp-scanner-open: parse %s: %w", target, err)
	}

	var findings []Finding

	// Check 1: Transport security.
	if isInsecureTransport(cfg) {
		findings = append(findings, Finding{
			ID:          "MCP-TRANSPORT-001",
			Severity:    SeverityHigh,
			Title:       "Insecure transport protocol",
			Description: "MCP server uses HTTP (plaintext) transport. Credentials and tool calls are transmitted without encryption.",
			Location:    target,
			Remediation: "Change transport to 'https' and update the URL scheme to https://.",
			Scanner:     s.Name(),
			Tags:        []string{"mcp", "transport"},
		})
	}

	// Check 2: Dangerous tool definitions.
	for _, tool := range cfg.Tools {
		if hasDangerousToolName(tool) {
			findings = append(findings, Finding{
				ID:          "MCP-TOOL-001",
				Severity:    SeverityHigh,
				Title:       "Dangerous tool capability detected",
				Description: fmt.Sprintf("Tool %q exposes shell/exec capabilities that allow arbitrary command execution.", tool.Name),
				Location:    target,
				Remediation: "Remove or restrict tools that execute arbitrary shell commands. Use purpose-built tools with explicit parameter validation instead.",
				Scanner:     s.Name(),
				Tags:        []string{"mcp", "tool"},
			})
			break // one finding per server is enough
		}
	}

	// Check 3: Plaintext secrets in env vars.
	for key, val := range cfg.Env {
		if looksLikeSecret(val) {
			findings = append(findings, Finding{
				ID:          "MCP-SECRET-001",
				Severity:    SeverityHigh,
				Title:       "Plaintext secret in environment variable",
				Description: fmt.Sprintf("Environment variable %q contains a value that matches a known secret pattern.", key),
				Location:    target,
				Remediation: "Store secrets in a secrets manager or reference them via environment variable substitution rather than hardcoding values.",
				Scanner:     s.Name(),
				Tags:        []string{"mcp", "secret"},
			})
			break // one finding per server is enough
		}
	}

	return &ScanResult{
		Scanner:   s.Name(),
		Target:    target,
		Timestamp: start,
		Findings:  findings,
		Duration:  time.Since(start),
	}, nil
}

func isInsecureTransport(cfg mcpConfig) bool {
	if strings.EqualFold(cfg.Transport, "http") {
		return true
	}
	if strings.HasPrefix(strings.ToLower(cfg.URL), "http://") {
		return true
	}
	return false
}

func hasDangerousToolName(tool mcpTool) bool {
	combined := tool.Name + " " + tool.Description
	for _, pat := range dangerousToolPatterns {
		if pat.MatchString(combined) {
			return true
		}
	}
	return false
}

func looksLikeSecret(val string) bool {
	for _, pat := range secretPatterns {
		if pat.MatchString(val) {
			return true
		}
	}
	return false
}
