// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestICMPBracketedIPv6Target(t *testing.T) {
	module := config.Module{
		Timeout: time.Second,
		ICMP: config.ICMPProbe{
			IPProtocol:         "ip6",
			IPProtocolFallback: false,
		},
	}
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// Sending the echo request may fail without the needed privileges. The
	// target must still be resolved as the IPv6 literal ::1.
	ProbeICMP(testCTX, "[::1]", module, registry, promslog.NewNopLogger())
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{"probe_ip_protocol": 6}, mfs, t)
}
