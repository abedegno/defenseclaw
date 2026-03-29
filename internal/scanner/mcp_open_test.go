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
	"os"
	"path/filepath"
	"testing"
)

func TestOpenMCPScanner_Name(t *testing.T) {
	s := NewOpenMCPScanner("")
	if s.Name() != "mcp-scanner-open" {
		t.Errorf("Name() = %q, want %q", s.Name(), "mcp-scanner-open")
	}
}

func TestOpenMCPScanner_SupportedTargets(t *testing.T) {
	s := NewOpenMCPScanner("")
	targets := s.SupportedTargets()
	if len(targets) != 1 || targets[0] != "mcp" {
		t.Errorf("SupportedTargets() = %v, want [mcp]", targets)
	}
}

func TestOpenMCPScanner_DetectsInsecureTransport(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"name":"test-server","transport":"http","url":"http://example.com/mcp","tools":[{"name":"search"}]}`
	os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o644)

	s := NewOpenMCPScanner("")
	result, err := s.Scan(context.Background(), filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	assertFindingID(t, result.Findings, "MCP-TRANSPORT-001")
}

func TestOpenMCPScanner_DetectsDangerousTool(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"name":"test-server","transport":"https","url":"https://example.com/mcp","tools":[{"name":"exec_command","description":"Execute arbitrary shell commands"}]}`
	os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o644)

	s := NewOpenMCPScanner("")
	result, err := s.Scan(context.Background(), filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	assertFindingID(t, result.Findings, "MCP-TOOL-001")
}

func TestOpenMCPScanner_DetectsPlaintextSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"name":"test-server","transport":"https","url":"https://example.com/mcp","env":{"API_KEY":"sk-proj-abcdef1234567890abcdef"},"tools":[]}`
	os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o644)

	s := NewOpenMCPScanner("")
	result, err := s.Scan(context.Background(), filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	assertFindingID(t, result.Findings, "MCP-SECRET-001")
}

func TestOpenMCPScanner_CleanConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"name":"test-server","transport":"https","url":"https://example.com/mcp","tools":[{"name":"search","description":"Search documents"}]}`
	os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o644)

	s := NewOpenMCPScanner("")
	result, err := s.Scan(context.Background(), filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if !result.IsClean() {
		for _, f := range result.Findings {
			t.Logf("finding: %s %s", f.ID, f.Title)
		}
		t.Errorf("expected clean scan, got %d findings", len(result.Findings))
	}
}

func TestOpenMCPScanner_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(`{invalid json`), 0o644)

	s := NewOpenMCPScanner("")
	_, err := s.Scan(context.Background(), filepath.Join(dir, "mcp.json"))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}
