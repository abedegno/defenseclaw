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
	"strings"
)

// CompositeClassifier chains multiple ContentClassifier implementations.
// It runs each classifier and returns the worst verdict (highest severity wins).
type CompositeClassifier struct {
	classifiers []ContentClassifier
}

// NewCompositeClassifier creates a composite from the given classifiers.
// Nil entries in the slice are filtered out.
func NewCompositeClassifier(classifiers []ContentClassifier) *CompositeClassifier {
	var filtered []ContentClassifier
	for _, c := range classifiers {
		if c != nil {
			filtered = append(filtered, c)
		}
	}
	return &CompositeClassifier{classifiers: filtered}
}

func (c *CompositeClassifier) Name() string { return "composite" }

func (c *CompositeClassifier) Classify(ctx context.Context, messages []ChatMessage) *ScanVerdict {
	if len(c.classifiers) == 0 {
		return allowVerdict("composite")
	}

	var best *ScanVerdict
	var allFindings []string
	var allReasons []string
	var allSources []string

	for _, cls := range c.classifiers {
		v := cls.Classify(ctx, messages)
		if v == nil {
			continue
		}

		allSources = append(allSources, cls.Name())

		if v.Severity == "NONE" || v.Action == "allow" {
			if best == nil {
				best = v
			}
			continue
		}

		allFindings = append(allFindings, v.Findings...)
		if v.Reason != "" {
			allReasons = append(allReasons, v.Reason)
		}

		if best == nil || severityRank[v.Severity] > severityRank[best.Severity] {
			best = v
		}
	}

	if best == nil {
		return allowVerdict("composite")
	}

	if best.Severity == "NONE" {
		return allowVerdict("composite")
	}

	return &ScanVerdict{
		Action:         best.Action,
		Severity:       best.Severity,
		Reason:         strings.Join(allReasons, "; "),
		Findings:       allFindings,
		Scanner:        "composite",
		ScannerSources: allSources,
	}
}
