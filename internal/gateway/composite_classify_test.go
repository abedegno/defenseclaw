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
	"testing"
)

type stubClassifier struct {
	name    string
	verdict *ScanVerdict
}

func (s *stubClassifier) Name() string { return s.name }
func (s *stubClassifier) Classify(_ context.Context, _ []ChatMessage) *ScanVerdict {
	return s.verdict
}

func TestCompositeClassifier_Name(t *testing.T) {
	cc := NewCompositeClassifier(nil)
	if cc.Name() != "composite" {
		t.Errorf("Name() = %q, want %q", cc.Name(), "composite")
	}
}

func TestCompositeClassifier_EmptyClassifiers(t *testing.T) {
	cc := NewCompositeClassifier(nil)
	v := cc.Classify(context.Background(), []ChatMessage{{Role: "user", Content: "hello"}})
	if v == nil || v.Action != "allow" {
		t.Error("expected allow verdict when no classifiers configured")
	}
}

func TestCompositeClassifier_SingleAllow(t *testing.T) {
	cc := NewCompositeClassifier([]ContentClassifier{
		&stubClassifier{name: "stub", verdict: allowVerdict("stub")},
	})
	v := cc.Classify(context.Background(), []ChatMessage{{Role: "user", Content: "hello"}})
	if v.Action != "allow" {
		t.Errorf("expected allow, got %s", v.Action)
	}
}

func TestCompositeClassifier_WorstVerdictWins(t *testing.T) {
	cc := NewCompositeClassifier([]ContentClassifier{
		&stubClassifier{name: "low", verdict: &ScanVerdict{Action: "alert", Severity: "MEDIUM", Reason: "low-reason", Scanner: "low"}},
		&stubClassifier{name: "high", verdict: &ScanVerdict{Action: "block", Severity: "HIGH", Reason: "high-reason", Scanner: "high"}},
	})
	v := cc.Classify(context.Background(), []ChatMessage{{Role: "user", Content: "test"}})
	if v.Action != "block" {
		t.Errorf("expected block, got %s", v.Action)
	}
	if v.Severity != "HIGH" {
		t.Errorf("expected HIGH severity, got %s", v.Severity)
	}
}

func TestCompositeClassifier_MergesFindings(t *testing.T) {
	cc := NewCompositeClassifier([]ContentClassifier{
		&stubClassifier{name: "a", verdict: &ScanVerdict{Action: "alert", Severity: "MEDIUM", Findings: []string{"f1"}, Scanner: "a"}},
		&stubClassifier{name: "b", verdict: &ScanVerdict{Action: "alert", Severity: "MEDIUM", Findings: []string{"f2"}, Scanner: "b"}},
	})
	v := cc.Classify(context.Background(), []ChatMessage{{Role: "user", Content: "test"}})
	if len(v.Findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(v.Findings))
	}
}

func TestCompositeClassifier_NilVerdictSkipped(t *testing.T) {
	cc := NewCompositeClassifier([]ContentClassifier{
		&stubClassifier{name: "nil", verdict: nil},
		&stubClassifier{name: "ok", verdict: allowVerdict("ok")},
	})
	v := cc.Classify(context.Background(), []ChatMessage{{Role: "user", Content: "test"}})
	if v == nil || v.Action != "allow" {
		t.Error("expected allow when one classifier returns nil")
	}
}
