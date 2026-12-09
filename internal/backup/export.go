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

package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/barto95100/arenet/internal/auth"
	"github.com/barto95100/arenet/internal/storage"
)

// Storer is the storage subset Export consumes. Declared at the
// consumer side so tests can inject a fake without booting bbolt
// (decision D4, consistent with OIDCStore in internal/api).
type Storer interface {
	ListRoutes(ctx context.Context) ([]storage.Route, error)
	ListDNSProviders(ctx context.Context) ([]storage.DNSProviderConfig, error)
	ListForwardAuthProviders(ctx context.Context) ([]storage.ForwardAuthProvider, error)
	GetOIDCConfig(ctx context.Context) (storage.OIDCConfig, error)
	GetMaxMindConfig(ctx context.Context) (storage.MaxMindConfig, error)
	ListExternalCertificates(ctx context.Context) ([]storage.ExternalCertificate, error)

	// v2.29 extras.
	ListManagedDomains(ctx context.Context) ([]storage.ManagedDomain, error)
	ListErrorPageTemplates(ctx context.Context) ([]storage.ErrorPageTemplate, error)
	// v2.42 — layer-4 relays. A restore that silently dropped them
	// would take services off the network without a word.
	ListTCPServices(ctx context.Context) ([]storage.TCPService, error)
	GetMaintenancePageConfig(ctx context.Context) (storage.MaintenancePageConfig, error)
	// #403 P2 — the operator-supplied ban-appeal form template. No
	// secret: it is HTML + a success message.
	GetBanAppealTemplateConfig(ctx context.Context) (storage.BanAppealTemplateConfig, error)
	ListAlertChannels(ctx context.Context) ([]storage.Channel, error)
	ListAlertRules(ctx context.Context) ([]storage.AlertRule, error)
	GetCrowdSecConfig(ctx context.Context) (storage.CrowdSecConfig, error)
	GetWatcherCredentials(ctx context.Context) (storage.WatcherCredentials, error)
	GetAutomationRulesRaw(ctx context.Context) (json.RawMessage, error)
	GetUpdateCheckConfig(ctx context.Context) (storage.UpdateCheckConfig, error)
	GetGeoIPUpdateConfig(ctx context.Context) (storage.GeoIPUpdateConfig, error)
	GetServerPosition(ctx context.Context) (storage.ServerPositionRecord, error)
	ListAPITokenRows(ctx context.Context) (map[string][]byte, error)
	GetBackupSchedule(ctx context.Context) (storage.BackupScheduleConfig, error)
	GetRouteCheckConfig(ctx context.Context) (storage.RouteCheckConfig, error)
}

// UserStorer is the userstore subset Export consumes.
type UserStorer interface {
	List(ctx context.Context) ([]auth.User, error)
}

// Export builds a Snapshot from the live store. The redaction pass
// fires when includeSecrets is false (the default + 95% case); when
// includeSecrets is true the snapshot carries cleartext and the
// caller is responsible for surfacing the operator warnings (CLI
// stderr message, UI modal, etc.) BEFORE writing the file to disk.
//
// arenetVersion is the version string of the running binary,
// carried in the snapshot as operational metadata (post-mortem on
// "which version produced this file"). The caller passes it from
// cmd/arenet/main.go's version constant.
func Export(ctx context.Context, store Storer, users UserStorer, arenetVersion string, includeSecrets bool, allowlists ...AllowlistSource) (*Snapshot, error) {
	if store == nil || users == nil {
		return nil, errors.New("backup: nil store")
	}
	// The variadic is an OPTIONAL single dependency (#372): zero = no
	// allowlists, one = the source. More than one is a programmer error
	// (which source wins?) — reject it loudly rather than silently pick [0].
	if len(allowlists) > 1 {
		return nil, errors.New("backup: at most one allowlist source may be passed")
	}

	routes, err := store.ListRoutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("export: list routes: %w", err)
	}
	usersList, err := users.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("export: list users: %w", err)
	}

	// DNS providers: the v2.11 UUID-keyed collection (Task 1a). An
	// empty collection on a never-configured install exports as an
	// empty slice — normal, not a failure. Task 1e revisits backup
	// for the full collection semantics; this keeps export compiling
	// and correctly emits every provider.
	dnsList, err := store.ListDNSProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("export: list dns providers: %w", err)
	}

	fwdList, err := store.ListForwardAuthProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("export: list forward-auth providers: %w", err)
	}

	oidcCfg, err := store.GetOIDCConfig(ctx)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, fmt.Errorf("export: get oidc config: %w", err)
	}
	// ErrNotFound → zero-valued OIDCConfig (Enabled false, all
	// fields empty); that's the correct exported shape for "never
	// configured".

	// MaxMind config (Brick 2 Task 4): a single-record store like
	// OIDC, but represented as a pointer in the snapshot — nil when
	// the instance has never configured it, populated otherwise.
	var maxMindCfg *storage.MaxMindConfig
	mm, err := store.GetMaxMindConfig(ctx)
	if err == nil {
		maxMindCfg = &mm
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, fmt.Errorf("export: get maxmind config: %w", err)
	}

	// External certificates (v2.19.0 UUID-keyed collection): an empty
	// collection on a never-configured install exports as an empty
	// slice — normal, not a failure. The KeyPEM secret is redacted
	// below when includeSecrets is false.
	extList, err := store.ListExternalCertificates(ctx)
	if err != nil {
		return nil, fmt.Errorf("export: list external certificates: %w", err)
	}

	extras, err := exportExtras(ctx, store)
	if err != nil {
		return nil, err
	}

	// #372 — allowlists live in a dedicated store (security.db), not in
	// the BoltDB Storer, so they are read from the optional source here.
	// Absent/nil source ⇒ no allowlists section (pre-v2.85.0 behaviour).
	if src := firstAllowlistSource(allowlists); src != nil {
		lists, lerr := src.List(ctx)
		if lerr != nil {
			return nil, fmt.Errorf("export: list allowlists: %w", lerr)
		}
		extras.Allowlists = lists
	}

	snap := &Snapshot{
		SchemaVersion:        SchemaVersion,
		ExportedAt:           time.Now().UTC(),
		SecretsIncluded:      includeSecrets,
		ArenetVersion:        arenetVersion,
		Routes:               routes,
		DNSProviders:         dnsList,
		ForwardAuthProviders: fwdList,
		OIDCConfig:           oidcCfg,
		MaxMindConfig:        maxMindCfg,
		Users:                usersList,
		ExternalCertificates: extList,
		Extras:               extras,
	}
	if !includeSecrets {
		redactSnapshotInPlace(snap)
	}
	return snap, nil
}
