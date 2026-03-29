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

import "fmt"

// NoopSandbox is a Sandbox implementation that performs no enforcement.
// It is used on platforms where no sandbox runtime is available (e.g. macOS)
// so that scan, block/allow lists, and audit continue to work without crashing.
type NoopSandbox struct {
	running bool
}

// NewNoopSandbox returns a NoopSandbox.
func NewNoopSandbox() *NoopSandbox {
	return &NoopSandbox{}
}

func (n *NoopSandbox) Name() string      { return "noop" }
func (n *NoopSandbox) IsAvailable() bool { return true }

func (n *NoopSandbox) LoadPolicy() (*Policy, error) {
	return &Policy{Version: "1.0"}, nil
}

func (n *NoopSandbox) SavePolicy(_ *Policy) error {
	fmt.Println("[sandbox] noop: SavePolicy (no-op)")
	return nil
}

func (n *NoopSandbox) ReloadPolicy() error {
	fmt.Println("[sandbox] noop: ReloadPolicy (no-op)")
	return nil
}

func (n *NoopSandbox) Start(_ string) error {
	fmt.Println("[sandbox] noop: Start (no-op — no sandbox enforcement)")
	n.running = true
	return nil
}

func (n *NoopSandbox) Stop() error {
	fmt.Println("[sandbox] noop: Stop (no-op)")
	n.running = false
	return nil
}

func (n *NoopSandbox) IsRunning() bool {
	return n.running
}
