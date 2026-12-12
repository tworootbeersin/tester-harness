// Package builtin implements the harness's built-in security tools and registers
// them on the MCP server. RegisterAll wires every tool family — engagements,
// objectives, vulnerabilities, exploits, payloads, beacons, OSINT and OSINT
// sweeps, autonomy/scheduling, alerting, coverage and opsec — against its
// Postgres stores, event bus and sandboxes through a single RegisterDeps. Tool
// handlers run through the server's gated executor, never shelling out directly.
package builtin

import (
	"context"
	"tester-harness/internal/alerting"
	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/discovery"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/retest"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/skills"

	"go.uber.org/zap"
)

type RegisterDeps struct {
	Server *mcp.Server
	Pool   *pgdb.Pool
	Bus    events.Bus
	Logger *zap.Logger

	MCPSessions      *pgdb.MCPSessions
	Authorizations   *pgdb.Authorizations
	Engagements      *pgdb.Engagements
	ToolRuns         *pgdb.ToolRuns
	Detections       *pgdb.DetectionResults
	BackendHealth    *pgdb.BackendHealthStore
	ExploitAttempts  *pgdb.ExploitAttempts
	ExploitCatalogue *pgdb.ExploitCatalogue
	DiscoveredHosts  *pgdb.DiscoveredHosts
	Approvals        *pgdb.Approvals
	PayloadArtifacts *pgdb.PayloadArtifacts

	ScheduledJobs *pgdb.ScheduledJobs
	JobRuns       *pgdb.JobRuns
	Scheduler     *scheduler.Scheduler
	Sweeper       *discovery.Sweeper
	BeaconEngine  *beacontest.Engine

	AlertWebhooks   *pgdb.AlertWebhooks
	AlertDispatcher *alerting.Dispatcher

	Evidence      *evidence.Store
	EvidenceIndex *pgdb.EvidenceIndex
	Reports       *report.Builder
	Redactor      *redact.Redactor
	OSINTSecrets  *osint.Secrets
	// Egress makes the clients of tools that dial out from the harness
	// process; nil applies its defaults.
	Egress *egress.Governor

	// Retests sets up retests of engagements; nil without Postgres.
	Retests *retest.Service

	OSINTSweeper  *osint.Sweeper
	OSINTAssets   *pgdb.OSINTAssets
	ResearchNotes *pgdb.ResearchNotes

	RoleToolsFor         func(roleID string) []string
	RequireAuthorization bool
	// RequireRoE starts engagements planned until their Rules of Engagement are signed.
	RequireRoE     bool
	DefaultSandbox sandbox.Config
	// ReleaseSandbox removes a finished engagement's sandbox container (nil when
	// engagements share one sandbox).
	ReleaseSandbox func(ctx context.Context, engagementID int64)
	// ShellGate gates tmux-send like exec (the executor's GateShellCommand).
	ShellGate  ShellGate
	Sandboxes  map[string]sandbox.Config
	SaltPrefix string
	// DetectionSource is the configured SIEM for adjudication; nil when none.
	DetectionSource detection.Source
	SafeMode        bool

	KnowledgeEnabled   bool
	KnowledgeRetriever *knowledge.Retriever
	KnowledgeManager   *knowledge.Manager
	SkillsManager      *skills.Manager
	SkillStats         SkillStatsStorage
}

func RegisterAll(d RegisterDeps) {

	findingPriority := pgdb.NewFindingPriority(d.Pool)

	registerObjectiveTools(d.Server, d.Pool, d.Bus, d.Logger)

	registerEngagementTools(d.Server, d.MCPSessions, d.Pool, d.Bus, d.RoleToolsFor, d.Authorizations, d.RequireAuthorization, d.RequireRoE, execgate.NewOperatorApproval(d.Approvals), d.ReleaseSandbox, d.Logger)
	registerRoETools(d.Server, pgdb.NewRoEs(d.Pool), d.Bus, d.Logger)
	registerCheckpointTools(checkpointDeps{
		server: d.Server, checkpoints: pgdb.NewCheckpoints(d.Pool), engagements: pgdb.NewEngagements(d.Pool),
		redactor: d.Redactor, bus: d.Bus, logger: d.Logger,
	})

	registerTmuxTools(d.Server, d.DefaultSandbox, d.ShellGate, d.Logger)
	registerScreenshotTool(screenshotDeps{
		server: d.Server, gate: d.ShellGate, defaultSandbox: d.DefaultSandbox, findings: d.Engagements,
		roes: pgdb.NewRoEs(d.Pool), store: d.Evidence, index: d.EvidenceIndex, bus: d.Bus, logger: d.Logger, probe: probeInSandbox,
	})

	exchanges := pgdb.NewHTTPExchanges(d.Pool)
	recipes := pgdb.NewRetestRecipes(d.Pool)
	registerVulnerabilityTool(vulnerabilityDeps{server: d.Server, engagements: d.Engagements, priority: findingPriority, authz: d.Authorizations,
		toolRuns: d.ToolRuns, exchanges: exchanges, recipes: recipes, evidence: d.Evidence, bus: d.Bus, logger: d.Logger})
	registerHTTPExchangeTools(d.Server, exchanges, d.Logger)
	registerAttemptNoteTool(d.Server, pgdb.NewAttemptNotes(d.Pool), d.Redactor, d.Logger)
	var retests retestOpener
	if d.Retests != nil {
		retests = d.Retests
	}
	registerRetestTool(d.Server, retests, d.Bus, d.Logger)
	registerCVETools(cveDeps{server: d.Server, cves: pgdb.NewCVEs(d.Pool), matches: pgdb.NewCVEMatches(d.Pool), bus: d.Bus, logger: d.Logger})
	registerScopeCoverageTool(d.Server, d.Engagements, d.Logger)
	registerPriorityTools(priorityDeps{
		server:      d.Server,
		engagements: d.Engagements,
		priority:    findingPriority,
		logger:      d.Logger,
	})
	registerCoverageGapsTool(d.Server, d.Logger)
	registerOpsecProfileTool(d.Server, d.Logger)

	registerBeaconTools(beaconDeps{
		server:      d.Server,
		engine:      d.BeaconEngine,
		engagements: d.Engagements,
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		sandboxes:   d.Sandboxes,
		logger:      d.Logger,
	})

	registerAlertWebhookTools(d.Server, d.AlertWebhooks, d.Approvals, d.AlertDispatcher, d.Logger)

	registerOSINTTools(d.Server, d.OSINTSecrets, d.BackendHealth, d.Egress, d.Logger)

	registerOSINTSweepTools(osintSweepDeps{
		server:      d.Server,
		sweeper:     d.OSINTSweeper,
		assets:      d.OSINTAssets,
		notes:       d.ResearchNotes,
		engagements: d.Engagements,
		logger:      d.Logger,
	})

	registerAutonomyTools(autonomyDeps{
		server:    d.Server,
		jobs:      d.ScheduledJobs,
		runs:      d.JobRuns,
		scheduler: d.Scheduler,
		sweeper:   d.Sweeper,
		approval:  execgate.NewOperatorApproval(d.Approvals),
		logger:    d.Logger,
	})

	registerExploitTools(exploitDeps{
		server:      d.Server,
		engagements: d.Engagements,
		priority:    findingPriority,
		attempts:    d.ExploitAttempts,
		cat:         d.ExploitCatalogue,
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		evidence:    d.Evidence,
		redactor:    d.Redactor,
		bus:         d.Bus,
		safeMode:    d.SafeMode,
		logger:      d.Logger,
		sandboxes:   d.Sandboxes,
		saltPrefix:  d.SaltPrefix,
		roes:        pgdb.NewRoEs(d.Pool),
		deviations:  deviationsOf(d.Pool),
		recipes:     recipes,
	})

	registerExploitCandidatesTool(candidateDeps{
		server:      d.Server,
		cat:         d.ExploitCatalogue,
		engagements: d.Engagements,
		hosts:       d.DiscoveredHosts,
		logger:      d.Logger,
	})

	registerDetectionTools(detectionDeps{
		server:   d.Server,
		attempts: d.ExploitAttempts,
		results:  d.Detections,
		siem:     d.DetectionSource,
		logger:   d.Logger,
	})

	registerReportTools(reportDeps{
		server:   d.Server,
		builder:  d.Reports,
		evidence: d.Evidence,
		index:    d.EvidenceIndex,
		logger:   d.Logger,
	})

	registerPayloadTools(payloadDeps{
		server:      d.Server,
		engagements: d.Engagements,
		payloads:    d.PayloadArtifacts,
		sandbox:     d.DefaultSandbox,
		attempts:    d.ExploitAttempts,
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		evidence:    d.Evidence,
		redactor:    d.Redactor,
		bus:         d.Bus,
		safeMode:    d.SafeMode,
		logger:      d.Logger,
	})

	if d.KnowledgeEnabled && d.KnowledgeRetriever != nil && d.KnowledgeManager != nil {
		RegisterKnowledgeTool(d.Server, d.KnowledgeRetriever, d.KnowledgeManager, d.Bus, d.Logger)
	}

	if d.SkillsManager != nil {
		RegisterSkillsToolWithStorage(d.Server, d.SkillsManager, d.SkillStats, d.Logger)
	}
}

// deviationsOf is the deviation-policy reader, or nil without Postgres.
func deviationsOf(pool *pgdb.Pool) execgate.Deviations {
	if d := pgdb.NewDeviations(pool); d != nil {
		return d
	}
	return nil
}
