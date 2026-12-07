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

package alerting

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// fakeAppealCounter records the `since` it was asked for and returns a
// fixed count.
type fakeAppealCounter struct {
	count int
	since time.Time
	err   error
}

func (f *fakeAppealCounter) CountSince(_ context.Context, since time.Time) (int, error) {
	f.since = since
	return f.count, f.err
}

// TestBanAppealSource_Name pins the registry key / AlertRule.Source value.
func TestBanAppealSource_Name(t *testing.T) {
	if got := NewBanAppealSource(nil).Name(); got != "ban_appeal" {
		t.Errorf("Name = %q; want ban_appeal", got)
	}
}

// TestBanAppealSource_ReadCountsWindow — Read returns the count as a Float
// and asks the counter for the correct window start.
func TestBanAppealSource_ReadCountsWindow(t *testing.T) {
	fc := &fakeAppealCounter{count: 3}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src := &BanAppealSource{counter: fc, now: func() time.Time { return now }}

	v, err := src.Read(context.Background(), json.RawMessage(`{"windowSecs":600}`))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if v.Float == nil || *v.Float != 3 {
		t.Fatalf("Float = %v; want 3", v.Float)
	}
	if v.String != nil {
		t.Errorf("String set on a threshold source; want nil")
	}
	wantSince := now.Add(-600 * time.Second)
	if !fc.since.Equal(wantSince) {
		t.Errorf("counted since %v; want %v", fc.since, wantSince)
	}
	if v.Labels["window_secs"] != "600" {
		t.Errorf("window_secs label = %q; want 600", v.Labels["window_secs"])
	}
}

// TestBanAppealSource_DefaultWindow — zero window defaults to 10m.
func TestBanAppealSource_DefaultWindow(t *testing.T) {
	fc := &fakeAppealCounter{count: 0}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src := &BanAppealSource{counter: fc, now: func() time.Time { return now }}
	if _, err := src.Read(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if want := now.Add(-time.Duration(banAppealDefaultWindowSecs) * time.Second); !fc.since.Equal(want) {
		t.Errorf("default window start = %v; want %v (10m)", fc.since, want)
	}
}

// TestBanAppealSource_NilCounterDegraded — a nil counter returns an error,
// never a panic (AC #13 degraded-mode contract).
func TestBanAppealSource_NilCounterDegraded(t *testing.T) {
	src := NewBanAppealSource(nil)
	if _, err := src.Read(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Error("Read with nil counter returned no error; want boot-degraded error")
	}
}

// TestBanAppealSource_ValidateParams — window bounds enforced.
func TestBanAppealSource_ValidateParams(t *testing.T) {
	src := NewBanAppealSource(nil)
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":600}`)); err != nil {
		t.Errorf("valid window rejected: %v", err)
	}
	if err := src.ValidateParams(json.RawMessage(`{}`)); err != nil {
		t.Errorf("zero window (→default) rejected: %v", err)
	}
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":5}`)); err == nil {
		t.Error("windowSecs=5 accepted; want out-of-range error")
	}
	if err := src.ValidateParams(json.RawMessage(`{"windowSecs":999999}`)); err == nil {
		t.Error("windowSecs=999999 accepted; want out-of-range error")
	}
	if err := src.ValidateParams(json.RawMessage(`not json`)); err == nil {
		t.Error("invalid JSON accepted; want error")
	}
}
