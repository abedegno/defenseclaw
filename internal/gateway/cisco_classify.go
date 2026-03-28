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

import "context"

// CiscoClassifier adapts the existing CiscoInspectClient to the ContentClassifier interface.
type CiscoClassifier struct {
	client *CiscoInspectClient
}

// NewCiscoClassifier wraps an existing CiscoInspectClient. Returns nil if client is nil.
func NewCiscoClassifier(client *CiscoInspectClient) *CiscoClassifier {
	if client == nil {
		return nil
	}
	return &CiscoClassifier{client: client}
}

func (c *CiscoClassifier) Name() string { return "cisco-ai-defense" }

func (c *CiscoClassifier) Classify(_ context.Context, messages []ChatMessage) *ScanVerdict {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Inspect(messages)
}
