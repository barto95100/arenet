// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

package caddymgr

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	"github.com/barto95100/arenet/internal/banappeal"
	"github.com/barto95100/arenet/internal/metrics"
	"github.com/barto95100/arenet/internal/storage"
)

func banAppealTestRoutes() []storage.Route {
	return []storage.Route{{
		ID: "r1", Host: "app.local",
		Upstreams: []storage.Upstream{{URL: "http://127.0.0.1:9000", Weight: 1}},
		LBPolicy:  storage.LBPolicyRoundRobin,
	}}
}

// collectHandlers flattens a route's handler chain, descending into any
// subroute, returning every "handler" string in order.
func collectHandlers(handle []any) []string {
	var out []string
	for _, h := range handle {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if name, ok := hm["handler"].(string); ok {
			out = append(out, name)
		}
		if routes, ok := hm["routes"].([]any); ok {
			for _, rr := range routes {
				if rm, ok := rr.(map[string]any); ok {
					if inner, ok := rm["handle"].([]any); ok {
						out = append(out, collectHandlers(inner)...)
					}
				}
			}
		}
	}
	return out
}

// allRoutes returns every route object across all http servers, in server
// iteration order is not deterministic — callers that care about ordering
// must scope to one server (httpRoutesOf).
func httpRoutesOf(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var full map[string]any
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	apps, _ := full["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	// Pick the server that has a route matching host app.local on the HTTP
	// plane. With TLS off there is a single plaintext server.
	for _, sv := range servers {
		svm, _ := sv.(map[string]any)
		routes, _ := svm["routes"].([]any)
		var out []map[string]any
		hasAppHost := false
		for _, r := range routes {
			rm, _ := r.(map[string]any)
			out = append(out, rm)
			if matchHasHost(rm, "app.local") {
				hasAppHost = true
			}
		}
		if hasAppHost {
			return out
		}
	}
	t.Fatalf("no http server with host app.local found")
	return nil
}

func matchHasHost(route map[string]any, host string) bool {
	ms, _ := route["match"].([]any)
	for _, m := range ms {
		mm, _ := m.(map[string]any)
		hosts, _ := mm["host"].([]any)
		for _, h := range hosts {
			if h == host {
				return true
			}
		}
	}
	return false
}

func matchPaths(route map[string]any) []string {
	var out []string
	ms, _ := route["match"].([]any)
	for _, m := range ms {
		mm, _ := m.(map[string]any)
		paths, _ := mm["path"].([]any)
		for _, p := range paths {
			if s, ok := p.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func banAppealONConfig(t *testing.T) []byte {
	t.Helper()
	raw, err := buildConfigJSON(banAppealTestRoutes(), buildOpts{
		DevMode:          true,
		BanAppealEnabled: true,
		CrowdSec:         crowdsecConfig{apiKey: "test-key", apiURL: "http://127.0.0.1:9999"},
	})
	if err != nil {
		t.Fatalf("buildConfigJSON ON: %v", err)
	}
	return raw
}

// TestG_appeal_route_omits_crowdsec is THE bouncer-exception guard: the
// /_arenet/ban-appeal route's handler chain contains NO crowdsec handler,
// while the main host route still does.
func TestG_appeal_route_omits_crowdsec(t *testing.T) {
	routes := httpRoutesOf(t, banAppealONConfig(t))

	var appeal, main map[string]any
	for _, r := range routes {
		if contains(matchPaths(r), banappeal.MountPath) {
			appeal = r
		} else if matchHasHost(r, "app.local") {
			main = r
		}
	}
	if appeal == nil {
		t.Fatalf("no ban-appeal route emitted when feature ON")
	}
	if main == nil {
		t.Fatalf("no main route found")
	}
	ah, _ := appeal["handle"].([]any)
	mh, _ := main["handle"].([]any)
	appealHandlers := collectHandlers(ah)
	mainHandlers := collectHandlers(mh)

	if contains(appealHandlers, "crowdsec") {
		t.Errorf("ban-appeal route chain MUST NOT contain the crowdsec gate: %v", appealHandlers)
	}
	if !contains(appealHandlers, banappeal.HandlerName) {
		t.Errorf("ban-appeal route chain missing %q: %v", banappeal.HandlerName, appealHandlers)
	}
	if !contains(mainHandlers, "crowdsec") {
		t.Errorf("main route lost its crowdsec gate: %v", mainHandlers)
	}
}

// TestG_appeal_route_exact_path_terminal pins the exact-path + Terminal +
// before-main invariants (no "/*" subtree, no tunneling).
func TestG_appeal_route_exact_path_terminal(t *testing.T) {
	routes := httpRoutesOf(t, banAppealONConfig(t))

	appealIdx, mainIdx := -1, -1
	for i, r := range routes {
		if contains(matchPaths(r), banappeal.MountPath) {
			appealIdx = i
			paths := matchPaths(r)
			if len(paths) != 1 || paths[0] != banappeal.MountPath {
				t.Errorf("appeal route path = %v; want exactly [%q] (no wildcard)", paths, banappeal.MountPath)
			}
			for _, p := range paths {
				if strings.Contains(p, "*") {
					t.Errorf("appeal route path %q contains a wildcard; must be exact", p)
				}
			}
			if term, _ := r["terminal"].(bool); !term {
				t.Errorf("appeal route must be terminal")
			}
		} else if matchHasHost(r, "app.local") && mainIdx == -1 {
			mainIdx = i
		}
	}
	if appealIdx == -1 || mainIdx == -1 {
		t.Fatalf("appeal(%d) or main(%d) route not found", appealIdx, mainIdx)
	}
	if appealIdx > mainIdx {
		t.Errorf("appeal route (idx %d) must be emitted BEFORE the main route (idx %d)", appealIdx, mainIdx)
	}
}

// TestG_disabled_no_appeal_artifacts — with the feature OFF the emitted
// config contains neither the mount path nor the handler name (byte-identity
// with pre-feature configs is covered by the package's existing goldens,
// which run with the feature off by default).
func TestG_disabled_no_appeal_artifacts(t *testing.T) {
	raw, err := buildConfigJSON(banAppealTestRoutes(), buildOpts{
		DevMode:          true,
		BanAppealEnabled: false,
		CrowdSec:         crowdsecConfig{apiKey: "test-key", apiURL: "http://127.0.0.1:9999"},
	})
	if err != nil {
		t.Fatalf("buildConfigJSON OFF: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, banappeal.MountPath) {
		t.Errorf("feature OFF but config contains the mount path %q", banappeal.MountPath)
	}
	if strings.Contains(s, banappeal.HandlerName) {
		t.Errorf("feature OFF but config contains the handler %q", banappeal.HandlerName)
	}
}

// TestG_disabled_when_crowdsec_absent — the feature flag alone, without
// CrowdSec configured, emits nothing (the appeal route only makes sense
// where there is a bouncer to appeal).
func TestG_disabled_when_crowdsec_absent(t *testing.T) {
	raw, err := buildConfigJSON(banAppealTestRoutes(), buildOpts{
		DevMode:          true,
		BanAppealEnabled: true, // but no CrowdSec apiKey
	})
	if err != nil {
		t.Fatalf("buildConfigJSON: %v", err)
	}
	if strings.Contains(string(raw), banappeal.MountPath) {
		t.Errorf("appeal route emitted without CrowdSec configured; want none")
	}
}

// TestG_appeal_route_handlers_resolve runs caddy.Validate on a minimal
// config containing ONLY the appeal route (no crowdsec app, which would
// dial LAPI), proving metrics + rate_limit + arenet_ban_appeal resolve.
func TestG_appeal_route_handlers_resolve(t *testing.T) {
	// arenet_routemetrics refuses to provision without a registry.
	metrics.SetRegistry(metrics.NewRegistry())
	appeal := buildBanAppealRoute("r1", []string{"app.local"})
	cfg := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": map[string]any{
						"listen": []string{":0"},
						"routes": []httpRoute{appeal},
					},
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed caddy.Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, raw)
	}
	if err := caddy.Validate(&parsed); err != nil {
		t.Fatalf("caddy.Validate rejected the appeal route (handler-ID not resolvable?): %v\n%s", err, raw)
	}
}

// TestG_resolve_route_omits_crowdsec — the signed-action route
// (/_arenet/ban-appeal/resolve) also drops the crowdsec gate and is
// exact-path + Terminal, emitted alongside the form route.
func TestG_resolve_route_omits_crowdsec(t *testing.T) {
	routes := httpRoutesOf(t, banAppealONConfig(t))
	var resolve map[string]any
	for _, r := range routes {
		if contains(matchPaths(r), banappeal.MountPathResolve) {
			resolve = r
		}
	}
	if resolve == nil {
		t.Fatalf("no ban-appeal resolve route emitted when feature ON")
	}
	paths := matchPaths(resolve)
	if len(paths) != 1 || paths[0] != banappeal.MountPathResolve {
		t.Errorf("resolve route path = %v; want exactly [%q]", paths, banappeal.MountPathResolve)
	}
	if term, _ := resolve["terminal"].(bool); !term {
		t.Errorf("resolve route must be terminal")
	}
	rh, _ := resolve["handle"].([]any)
	handlers := collectHandlers(rh)
	if contains(handlers, "crowdsec") {
		t.Errorf("resolve route chain MUST NOT contain the crowdsec gate: %v", handlers)
	}
	if !contains(handlers, banappeal.ResolveHandlerName) {
		t.Errorf("resolve route missing %q: %v", banappeal.ResolveHandlerName, handlers)
	}
	// Same rate-limit treatment as the form route.
	if !contains(handlers, "rate_limit") {
		t.Errorf("resolve route missing a rate_limit handler: %v", handlers)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
