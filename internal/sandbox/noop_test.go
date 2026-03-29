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

package sandbox

import "testing"

func TestNoopSandbox_ImplementsInterface(t *testing.T) {
	var _ Sandbox = (*NoopSandbox)(nil)
}

func TestNoopSandbox_Name(t *testing.T) {
	s := NewNoopSandbox()
	if s.Name() != "noop" {
		t.Errorf("Name() = %q, want %q", s.Name(), "noop")
	}
}

func TestNoopSandbox_IsAvailable(t *testing.T) {
	s := NewNoopSandbox()
	if !s.IsAvailable() {
		t.Error("NoopSandbox.IsAvailable() should return true")
	}
}

func TestNoopSandbox_LoadPolicy(t *testing.T) {
	s := NewNoopSandbox()
	p, err := s.LoadPolicy()
	if err != nil {
		t.Fatalf("LoadPolicy() error: %v", err)
	}
	if p == nil {
		t.Fatal("LoadPolicy() returned nil")
	}
}

func TestNoopSandbox_SavePolicy(t *testing.T) {
	s := NewNoopSandbox()
	err := s.SavePolicy(&Policy{})
	if err != nil {
		t.Errorf("SavePolicy() error: %v", err)
	}
}

func TestNoopSandbox_ReloadPolicy(t *testing.T) {
	s := NewNoopSandbox()
	if err := s.ReloadPolicy(); err != nil {
		t.Errorf("ReloadPolicy() error: %v", err)
	}
}

func TestNoopSandbox_StartStop(t *testing.T) {
	s := NewNoopSandbox()
	if err := s.Start("/tmp/test-policy.yaml"); err != nil {
		t.Errorf("Start() error: %v", err)
	}
	if !s.IsRunning() {
		t.Error("IsRunning() should return true after Start()")
	}
	if err := s.Stop(); err != nil {
		t.Errorf("Stop() error: %v", err)
	}
	if s.IsRunning() {
		t.Error("IsRunning() should return false after Stop()")
	}
}

func TestOpenShell_ImplementsInterface(t *testing.T) {
	var _ Sandbox = (*OpenShell)(nil)
}
