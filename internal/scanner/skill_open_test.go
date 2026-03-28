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

func TestOpenSkillScanner_Name(t *testing.T) {
	s := NewOpenSkillScanner("")
	if s.Name() != "skill-scanner-open" {
		t.Errorf("Name() = %q, want %q", s.Name(), "skill-scanner-open")
	}
}

func TestOpenSkillScanner_SupportedTargets(t *testing.T) {
	s := NewOpenSkillScanner("")
	targets := s.SupportedTargets()
	if len(targets) != 1 || targets[0] != "skill" {
		t.Errorf("SupportedTargets() = %v, want [skill]", targets)
	}
}

func TestOpenSkillScanner_DetectsUnsafeCode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.py"), []byte("import os\ncmd = input(\"cmd: \")\nos.system(cmd)\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "skill.json"), []byte(`{"name":"test","version":"1.0"}`), 0o644)

	s := NewOpenSkillScanner("")
	result, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if result.IsClean() {
		t.Error("expected findings for unsafe exec, got clean")
	}
	assertFindingID(t, result.Findings, "CG-EXEC-001")
}

func TestOpenSkillScanner_DetectsMissingManifest(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.py"), []byte("print(\"hello\")"), 0o644)

	s := NewOpenSkillScanner("")
	result, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	assertFindingID(t, result.Findings, "SK-MANIFEST-001")
}

func TestOpenSkillScanner_DetectsUnpinnedDeps(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "skill.json"), []byte(`{"name":"test","version":"1.0"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests\nflask>=2.0\n"), 0o644)

	s := NewOpenSkillScanner("")
	result, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	assertFindingID(t, result.Findings, "SK-DEP-001")
}

func TestOpenSkillScanner_CleanSkill(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "skill.json"), []byte(`{"name":"test","version":"1.0"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "main.py"), []byte("def run():\n    return \"hello\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644)

	s := NewOpenSkillScanner("")
	result, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	if !result.IsClean() {
		for _, f := range result.Findings {
			t.Logf("finding: %s %s %s", f.ID, f.Title, f.Description)
		}
		t.Errorf("expected clean scan, got %d findings", len(result.Findings))
	}
}

func TestOpenSkillScanner_NonexistentTarget(t *testing.T) {
	s := NewOpenSkillScanner("")
	_, err := s.Scan(context.Background(), "/nonexistent/path")
	if err == nil {
		t.Error("expected error for nonexistent target")
	}
}
