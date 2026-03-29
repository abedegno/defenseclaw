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
	"fmt"
	"strings"
	"time"
)

// MultiScanner runs multiple scanners in sequence and merges their findings,
// deduplicating by (title, location). It is used when backend = "both".
type MultiScanner struct {
	scanners []Scanner
}

// NewMultiScanner creates a MultiScanner from the provided scanners, filtering
// out any nil values. At least one non-nil scanner is expected.
func NewMultiScanner(scanners ...Scanner) *MultiScanner {
	var filtered []Scanner
	for _, s := range scanners {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	return &MultiScanner{scanners: filtered}
}

func (m *MultiScanner) Name() string {
	var names []string
	for _, s := range m.scanners {
		names = append(names, s.Name())
	}
	return strings.Join(names, "+")
}

func (m *MultiScanner) Version() string { return "1.0.0" }

func (m *MultiScanner) SupportedTargets() []string {
	seen := map[string]bool{}
	var targets []string
	for _, s := range m.scanners {
		for _, t := range s.SupportedTargets() {
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	}
	return targets
}

// Scan runs all child scanners and merges findings, deduplicating by
// (title, location). If all scanners return errors and no findings were
// collected, a combined error is returned. Partial results are always
// returned alongside non-fatal errors.
func (m *MultiScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Scanner:   m.Name(),
		Target:    target,
		Timestamp: start,
	}

	var errs []string
	seen := map[string]bool{}

	for _, s := range m.scanners {
		r, err := s.Scan(ctx, target)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", s.Name(), err))
			continue
		}
		for _, f := range r.Findings {
			key := f.Title + "|" + f.Location
			if !seen[key] {
				seen[key] = true
				result.Findings = append(result.Findings, f)
			}
		}
	}

	result.Duration = time.Since(start)

	if len(errs) > 0 && len(result.Findings) == 0 {
		return result, fmt.Errorf("scanner: multi: %s", strings.Join(errs, "; "))
	}
	return result, nil
}
