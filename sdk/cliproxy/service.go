// Package cliproxy provides the core service implementation for the CLI Proxy API.
// It includes service lifecycle management, authentication handling, file watching,
// and integration with various AI service providers through a unified interface.
package cliproxy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/api"
	kiroauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/kiro"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/home"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/homeplugins"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/pluginhost"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/redisqueue"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	kirocommon "github.com/router-for-me/CLIProxyAPI/v8/internal/translator/kiro/common"
	internalusage "github.com/router-for-me/CLIProxyAPI/v8/internal/usage"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/watcher"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/wsrelay"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executionregistry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	sdkpluginstore "github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginstore"
	log "github.com/sirupsen/logrus"
)

// Service wraps the proxy server lifecycle so external programs can embed the CLI proxy.
// It manages the complete lifecycle including authentication, file watching, HTTP server,
// and integration with various AI service providers.
type Service struct {
	// cfg holds the current application configuration.
	cfg *config.Config

	// cfgMu protects concurrent access to the configuration.
	cfgMu sync.RWMutex

	// configUpdateMu serializes config updates across watcher + home.
	configUpdateMu sync.Mutex

	// configRuntimeMu orders side-effecting runtime application after config commits.
	configRuntimeMu        sync.Mutex
	executorRegistrationMu sync.Mutex
	authUpdateMu           sync.Mutex
	authRevisions          map[string]uint64
	authRegWaitMu          sync.Mutex
	authRegWaiters         map[string]chan struct{}
	configSequence         uint64
	appliedRoutingState    *routingRuntimeState

	// proxyPoolPublisher scopes connection-pool fencing to this service, so a reload
	// here never retires config snapshots served by another service.
	proxyPoolPublisher uint64

	// configPath is the path to the configuration file.
	configPath string

	// tokenProvider handles loading token-based clients.
	tokenProvider TokenClientProvider

	// apiKeyProvider handles loading API key-based clients.
	apiKeyProvider APIKeyClientProvider

	// watcherFactory creates file watcher instances.
	watcherFactory WatcherFactory

	// hooks provides lifecycle callbacks.
	hooks Hooks

	// executorWrapper optionally wraps every built-in executor before registration.
	executorWrapper ExecutorWrapper

	// ownedExecutors tracks the service-owned underlying executor per provider
	// so reuse and rebinding decisions survive embedder wrapping.
	// ownedRevisions tracks the manager revision at registration time so
	// external overwrites and removals invalidate the cache.
	ownedExecutors map[string]coreauth.ProviderExecutor
	ownedRevisions map[string]uint64

	// serverOptions contains additional server configuration options.
	serverOptions []api.ServerOption

	// server is the HTTP API server instance.
	server *api.Server

	// pprofServer manages the optional pprof HTTP debug server.
	pprofServer *pprofServer

	// discoveryManager manages local network mDNS / DNS-SD service advertising.
	discoveryManager *discoveryAdvertiserManager

	// kvStoreManaged tracks whether this service instance owns local KVStore lifecycle.
	kvStoreManaged atomic.Bool

	// serverErr channel for server startup/shutdown errors.
	serverErr chan error

	// watcher handles file system monitoring.
	watcher *WatcherWrapper

	// watcherCancel cancels the watcher context.
	watcherCancel context.CancelFunc

	// authUpdates channel for authentication updates.
	authUpdates chan watcher.AuthUpdate

	// authQueueStop cancels the auth update queue processing.
	authQueueStop context.CancelFunc

	// authManager handles legacy authentication operations.
	authManager *sdkAuth.Manager

	// accessManager handles request authentication providers.
	accessManager *sdkaccess.Manager

	// coreManager handles core authentication and execution.
	coreManager *coreauth.Manager

	// copilotCatalogs owns provider-local discovery; protected by cfgMu.
	copilotCatalogs *copilotCatalogRefresher

	// cooldownStateStore persists runtime cooldown state when enabled.
	cooldownStateStore coreauth.CooldownStateStore

	// pluginHost owns dynamic plugin lifecycle and runtime capability adapters.
	pluginHost *pluginhost.Host

	// pluginInterceptorHost optionally overrides the PluginInterceptorHost
	// installed on request handlers. Nil means the internal pluginHost is used.
	pluginInterceptorHost handlers.PluginInterceptorHost

	// shutdownOnce ensures shutdown teardown runs only once.
	shutdownOnce sync.Once

	// shutdownRefreshWaiters counts concurrent Shutdown calls waiting for auto-refresh saves.
	shutdownRefreshWaiters atomic.Int32

	// shutdownCleanupStarted records whether one-time shutdown teardown has begun.
	shutdownCleanupStarted atomic.Bool

	// wsGateway manages websocket Gemini providers.
	wsGateway *wsrelay.Manager

	homeLifecycleMu              sync.Mutex
	homeOwnershipMu              sync.Mutex
	homeConfigCommitMu           sync.Mutex
	homeConfigStageHook          func()
	homeConfigCommitHook         func()
	homeConfigRuntimeHook        func()
	applyPprofConfigContextFn    func(context.Context, *config.Config) bool
	updateServerClientsContextFn func(context.Context, *config.Config) bool
	homeSupervisor               *homeSubscriberSupervisor
	homeMu                       sync.Mutex
	homeGeneration               uint64
	homeClient                   *home.Client
	homeRegistry                 *executionregistry.Registry
	homeDispatchBundle           *coreauth.HomeDispatchBundle
	homeDrainBound               time.Duration
	homeCancel                   context.CancelFunc
	runCancel                    context.CancelFunc
	homeLogForwarder             homeLogForwarder
	homeLogForwarderClient       *home.Client
	homePluginSyncMu             sync.Mutex
	homePluginSyncKey            string
	homePluginSyncFetch          func(context.Context, sdkpluginstore.PluginSyncRequest) (sdkpluginstore.PluginSyncResponse, error)
	homePluginDeleteTask         func(context.Context, *config.Config, home.PluginTask) homeplugins.SyncReport
	antigravityProbeWg           sync.WaitGroup
	// antigravityContext is protected by cfgMu and owns background model probes.
	antigravityContext       context.Context
	antigravityProbeMu       sync.Mutex
	antigravityAccountProbes map[string]map[*antigravityAccountProbe]struct{}
	antigravityRefreshWake   chan struct{}
	// antigravityRefreshPending is protected by antigravityProbeMu. Each entry
	// owns one worker and at most one queued snapshot shared by all probe entry
	// points. A nil value means the worker is running without a queued successor.
	antigravityRefreshPending map[string]*antigravityModelRefreshRequest
	antigravityPersistPending map[string]*antigravityHintPersistRequest
	antigravityPersistActive  map[string]*antigravityHintPersistRequest
	// Antigravity published snapshot provenance and removal/disable fences owned by
	// this Service instance; protected by antigravityCapabilityMu.
	antigravityPublishedSnapshots map[string]antigravityPublishedSnapshotRef
	antigravityRemovedEpochs      map[string]antigravityRemovedEpochEntry
	antigravitySnapshotsClosed    bool
	antigravitySuppressionOwner   atomic.Uint64
}

// SetResultPolicy sets an execution result policy on the underlying core auth manager.
func (s *Service) SetResultPolicy(policy coreauth.ResultPolicy) {
	if s == nil || s.coreManager == nil {
		return
	}
	s.coreManager.SetResultPolicy(policy)
}

// ResultPolicy returns the execution result policy configured on the core auth manager.
func (s *Service) ResultPolicy() coreauth.ResultPolicy {
	if s == nil || s.coreManager == nil {
		return nil
	}
	return s.coreManager.ResultPolicy()
}

// GetWatcher returns the underlying WatcherWrapper instance.
// This allows external components (e.g., RefreshManager) to interact with the watcher.
// Returns nil if the service or watcher is not initialized.
func (s *Service) GetWatcher() *WatcherWrapper {
	if s == nil {
		return nil
	}
	return s.watcher
}

func applyKiroRuntimeConfig(cfg *config.Config) {
	kiroauth.InitRateLimiterConfig(cfg)
	kiroauth.InitSystemPromptInjectConfig(cfg)
	kiroauth.InitTruncationDetectorConfig(cfg)
	kiroauth.InitExtractThinkingTagConfig(cfg)
}

func (s *Service) applyUsageStatisticsConfig(cfg *config.Config) {
	if cfg == nil {
		internalusage.SetStatisticsEnabled(false)
		redisqueue.SetUsageStatisticsEnabled(false)
		return
	}
	internalusage.SetStatisticsEnabled(cfg.UsageStatisticsEnabled)
	redisqueue.SetUsageStatisticsEnabled(cfg.UsageStatisticsEnabled)
}

// fetchKiroModels attempts to dynamically fetch Kiro models from the API.
// If dynamic fetch fails, it falls back to static registry.GetKiroModels().
func (s *Service) fetchKiroModels(a *coreauth.Auth) []*ModelInfo {
	if a == nil {
		log.Debug("kiro: auth is nil, using static models")
		return registry.GetKiroModels()
	}

	// Extract token data from auth attributes
	tokenData := s.extractKiroTokenData(a)
	if tokenData == nil || tokenData.AccessToken == "" {
		log.Debug("kiro: no valid token data in auth, using static models")
		return registry.GetKiroModels()
	}

	// Create KiroAuth instance
	kAuth := kiroauth.NewKiroAuth(s.cfg)
	if kAuth == nil {
		log.Warn("kiro: failed to create KiroAuth instance, using static models")
		return registry.GetKiroModels()
	}

	// Use timeout context for API call
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Attempt to fetch dynamic models
	apiModels, err := kAuth.ListAvailableModels(ctx, tokenData)
	if err != nil {
		log.Warnf("kiro: failed to fetch dynamic models: %v, using static models", err)
		return registry.GetKiroModels()
	}

	if len(apiModels) == 0 {
		log.Debug("kiro: API returned no models, using static models")
		return registry.GetKiroModels()
	}

	// Convert API models to ModelInfo
	models := convertKiroAPIModels(apiModels)

	baseCount := len(models)

	// Generate agentic variants (only when kiro-system-prompt-inject-enable is on).
	models = generateKiroAgenticVariants(models)

	if len(models) > baseCount {
		log.Infof("kiro: fetched %d models from API (+%d agentic variants)", baseCount, len(models)-baseCount)
	} else {
		log.Infof("kiro: fetched %d models from API", baseCount)
	}
	return models
}

// extractKiroTokenData extracts KiroTokenData from auth attributes and metadata.
// It supports both config-based tokens (stored in Attributes) and file-based tokens (stored in Metadata).
func (s *Service) extractKiroTokenData(a *coreauth.Auth) *kiroauth.KiroTokenData {
	if a == nil {
		return nil
	}

	var accessToken, profileArn, refreshToken string

	// Priority 1: Try to get from Attributes (config.yaml source)
	if a.Attributes != nil {
		accessToken = strings.TrimSpace(a.Attributes["access_token"])
		profileArn = strings.TrimSpace(a.Attributes["profile_arn"])
		refreshToken = strings.TrimSpace(a.Attributes["refresh_token"])
	}

	// Priority 2: If not found in Attributes, try Metadata (JSON file source)
	if accessToken == "" && a.Metadata != nil {
		if at, ok := a.Metadata["access_token"].(string); ok {
			accessToken = strings.TrimSpace(at)
		}
		if pa, ok := a.Metadata["profile_arn"].(string); ok {
			profileArn = strings.TrimSpace(pa)
		}
		if rt, ok := a.Metadata["refresh_token"].(string); ok {
			refreshToken = strings.TrimSpace(rt)
		}
	}

	// access_token is required
	if accessToken == "" {
		return nil
	}

	return &kiroauth.KiroTokenData{
		AccessToken:  accessToken,
		ProfileArn:   profileArn,
		RefreshToken: refreshToken,
	}
}

// convertKiroAPIModels converts Kiro API models to ModelInfo slice.
func convertKiroAPIModels(apiModels []*kiroauth.KiroModel) []*ModelInfo {
	if len(apiModels) == 0 {
		return nil
	}

	now := time.Now().Unix()
	models := make([]*ModelInfo, 0, len(apiModels))

	for _, m := range apiModels {
		if m == nil || m.ModelID == "" {
			continue
		}

		// Create model ID with kiro- prefix
		modelID := "kiro-" + normalizeKiroModelID(m.ModelID)

		info := &ModelInfo{
			ID:                  modelID,
			Object:              "model",
			Created:             now,
			OwnedBy:             "aws",
			Type:                "kiro",
			DisplayName:         formatKiroDisplayName(m.ModelName, m.RateMultiplier),
			Description:         m.Description,
			ContextLength:       200000,
			MaxCompletionTokens: 64000,
			Thinking:            &registry.ThinkingSupport{Min: 1024, Max: 32000, ZeroAllowed: true, DynamicAllowed: true},
		}

		if m.MaxInputTokens > 0 {
			info.ContextLength = m.MaxInputTokens
		}

		models = append(models, info)
	}

	return models
}

// normalizeKiroModelID normalizes a Kiro model ID by converting dots to dashes
// and removing common prefixes.
func normalizeKiroModelID(modelID string) string {
	// Remove common prefixes
	modelID = strings.TrimPrefix(modelID, "anthropic.")
	modelID = strings.TrimPrefix(modelID, "amazon.")

	// Replace dots with dashes for consistency
	modelID = strings.ReplaceAll(modelID, ".", "-")

	// Replace underscores with dashes
	modelID = strings.ReplaceAll(modelID, "_", "-")

	return strings.ToLower(modelID)
}

// formatKiroDisplayName formats the display name with rate multiplier info.
func formatKiroDisplayName(modelName string, rateMultiplier float64) string {
	if modelName == "" {
		return ""
	}

	displayName := "Kiro " + modelName
	if rateMultiplier > 0 && rateMultiplier != 1.0 {
		displayName += fmt.Sprintf(" (%.1fx credit)", rateMultiplier)
	}

	return displayName
}

// filterAgenticVariants removes -agentic model variants from the list.
// Used when system prompt injection is disabled, since the agentic prompt
// is delivered via system prompt injection and would have no effect.
func filterAgenticVariants(models []*ModelInfo) []*ModelInfo {
	result := make([]*ModelInfo, 0, len(models))
	for _, m := range models {
		if m != nil && strings.HasSuffix(m.ID, "-agentic") {
			continue
		}
		result = append(result, m)
	}
	return result
}

// generateKiroAgenticVariants generates agentic variants for Kiro models.
// Agentic variants share the backend model ID but apply a wrapped system
// prompt for coding agents — that wrapping only happens when
// kiro-system-prompt-inject-enable is on. When it's off, exposing "-agentic"
// IDs in /v1/models is misleading (the flag gates the actual behavior), so
// we return the input list unchanged.
func generateKiroAgenticVariants(models []*ModelInfo) []*ModelInfo {
	if len(models) == 0 {
		return models
	}

	if !kirocommon.IsSystemPromptInjectEnabled() {
		return models
	}

	result := make([]*ModelInfo, 0, len(models)*2)
	result = append(result, models...)

	for _, m := range models {
		if m == nil {
			continue
		}

		// Skip if already an agentic variant
		if strings.HasSuffix(m.ID, "-agentic") {
			continue
		}

		// Skip auto models from agentic variant generation
		if strings.Contains(m.ID, "-auto") {
			continue
		}

		// Create agentic variant
		agentic := &ModelInfo{
			ID:                  m.ID + "-agentic",
			Object:              m.Object,
			Created:             m.Created,
			OwnedBy:             m.OwnedBy,
			Type:                m.Type,
			DisplayName:         m.DisplayName + " (Agentic)",
			Description:         m.Description + " - Optimized for coding agents (chunked writes)",
			ContextLength:       m.ContextLength,
			MaxCompletionTokens: m.MaxCompletionTokens,
		}

		// Copy thinking support if present
		if m.Thinking != nil {
			agentic.Thinking = &registry.ThinkingSupport{
				Min:            m.Thinking.Min,
				Max:            m.Thinking.Max,
				ZeroAllowed:    m.Thinking.ZeroAllowed,
				DynamicAllowed: m.Thinking.DynamicAllowed,
			}
		}

		result = append(result, agentic)
	}

	return result
}
