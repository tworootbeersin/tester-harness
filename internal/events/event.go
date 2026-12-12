// Package events carries the activity-event stream. ActivityEvent is the record
// type and Bus the contract; MemBus is the in-memory implementation, keeping a
// bounded ring of recent events for fan-out to filtered subscribers while
// draining asynchronously, in batches, to an optional persistence Sink.
package events

import "time"

const (
	TypeToolCall              = "tool_call"
	TypeVulnerabilityRecorded = "vulnerability_recorded"

	TypeConnectionConnected    = "connection_connected"
	TypeConnectionDisconnected = "connection_disconnected"

	TypeScopeViolation = "scope_violation"
	// TypeEgressDenied records an outbound connection from the harness
	// process that the egress governor refused.
	TypeEgressDenied = "egress_denied"

	TypeEngagementStarted  = "engagement_started"
	TypeEngagementFinished = "engagement_finished"
	TypeEngagementHeld     = "engagement_held"
	TypeEngagementReleased = "engagement_released"
	TypeEngagementStopped  = "engagement_stopped"
	// TypeEngagementExported records an export of an engagement's record: the
	// manifest digest a recipient can compare, and who asked.
	TypeEngagementExported     = "engagement_exported"
	TypeFindingLinked          = "finding_linked"
	TypeFindingPriorityChanged = "finding_priority_changed"
	// TypeFindingStatusChanged records an operator's triage of a finding.
	TypeFindingStatusChanged = "finding_status_changed"
	// TypeFindingAssigned records a change to who fixes a finding, or by when.
	TypeFindingAssigned = "finding_assigned"

	TypeObjectiveAdded   = "objective_added"
	TypeObjectiveUpdated = "objective_updated"

	TypeKnowledgeRetrieved = "knowledge_retrieved"

	TypeAuthFailed       = "auth_failed"
	TypeToolACLViolation = "tool_acl_violation"

	TypeAnomalyDetected = "anomaly_detected"

	TypeApprovalRequested = "approval_requested"
	TypeApprovalDecided   = "approval_decided"
	TypeDeviationApproved = "deviation_approved"

	TypeApprovalDecisionRecorded = "approval_decision_recorded"
	TypeApprovalDecisionRefused  = "approval_decision_refused"

	TypeCheckpointOpened    = "checkpoint_opened"
	TypeCheckpointWithdrawn = "checkpoint_withdrawn"
	TypeCheckpointAnswered  = "checkpoint_answered"

	TypeExploitAttempted = "exploit_attempted"
	TypeProofValidated   = "proof_validated"
	TypePayloadGenerated = "payload_generated"

	TypeDiscoverySweep = "discovery_sweep"
	TypeDiscoveryHost  = "discovery_host"

	TypeOSINTSweep = "osint_sweep"

	TypeScheduledJobRun = "scheduled_job_run"

	TypeOpsecPostureChanged = "opsec_posture_changed"

	TypeAuthorizationRecorded = "authorization_recorded"
	TypeAuthorizationAttached = "authorization_attached"
	TypeAuthorizationScope    = "authorization_scope_recorded"

	TypeAssetClassesChanged = "asset_classes_changed"
	TypeCampaignChanged     = "campaign_changed"

	// TypeClientKeyDeclared records the model and prompt version an operator
	// declares drive a client key.
	TypeClientKeyDeclared = "client_key_declared"

	TypeOperatorCreated     = "operator_created"
	TypeOperatorKeyEnrolled = "operator_key_enrolled"
	TypeOperatorKeyRevoked  = "operator_key_revoked"
	TypeOperatorDisabled    = "operator_disabled"

	TypeRoEDrafted    = "roe_drafted"
	TypeRoESigned     = "roe_signed"
	TypeRoESuperseded = "roe_superseded"
	// TypeInstanceStarted records a harness process starting, with the
	// settings it enforces.
	TypeInstanceStarted = "instance_started"
	// TypeRoEApplied records how many sessions took a signed RoE.
	TypeRoEApplied = "roe_applied"

	// A retest of an engagement: set up in an engagement of its own, its
	// run started, what it showed about each finding, and its end.
	TypeRetestOpened   = "retest_opened"
	TypeRetestStarted  = "retest_started"
	TypeRetestChecked  = "retest_checked"
	TypeRetestFinished = "retest_finished"

	// TypeCVEAsserted records an agent's statement of what a CVE affects,
	// for its engagement.
	TypeCVEAsserted = "cve_asserted"

	// TypeCVEMatchTriaged records the operator setting a CVE match aside or
	// promoting it to a finding.
	TypeCVEMatchTriaged = "cve_match_triaged"

	// TypeCVEImported records advisory data imported: its format, the digest
	// of the upload and what it held.
	TypeCVEImported = "cve_imported"

	// TypeTicketCreated records a finding filed as a ticket with a tracker:
	// the tracker, its reference and who filed it.
	TypeTicketCreated = "ticket_created"

	// TypeOperatorTerminalCommand records an operator sending a command line to
	// one of an engagement's tmux sessions: the session, the masked line, its
	// digest and who sent it. It is written before the line runs.
	TypeOperatorTerminalCommand = "operator_terminal_command"

	// TypeScreenshotCaptured records a page rendered and kept as evidence:
	// its host, never its full URL.
	TypeScreenshotCaptured = "screenshot_captured"

	TypeBeaconTestDeployed = "beacon_test_deployed"
	TypeBeaconTestTornDown = "beacon_test_torn_down"
	TypeBeaconTestReaped   = "beacon_test_reaped"
	TypeBeaconTestFailed   = "beacon_test_failed"
)

const (
	PayloadAttemptID     = "attempt_id"
	PayloadTechnique     = "technique"
	PayloadATTCKID       = "attck_technique_id"
	PayloadTargetAsset   = "target_asset"
	PayloadMode          = "mode"
	PayloadOutcome       = "outcome"
	PayloadCatalogue     = "catalogue"
	PayloadFailureCause  = "failure_cause"
	PayloadFailureBasis  = "failure_basis"
	PayloadPredicate     = "predicate_kind"
	PayloadVerdict       = "verdict"
	PayloadProofStrength = "proof_strength"
	PayloadReason        = "reason"
	PayloadArtifactID    = "artifact_id"
	PayloadFormat        = "format"
	PayloadFindingID     = "finding_id"
	PayloadFromOutcome   = "from"
	PayloadToOutcome     = "to"
	PayloadChangedInputs = "changed_inputs"
	PayloadHandle        = "handle"
	PayloadKeyID         = "key_id"
	PayloadLabel         = "label"
	// PayloadRoEID and PayloadSignoffID name, on an action's event, the
	// signed Rules of Engagement in force when the action was admitted and
	// the operator signature that put them in force.
	PayloadRoEID     = "roe_id"
	PayloadSignoffID = "signoff_id"

	// PayloadDeviation is the category of an approval that strays from the
	// signed Rules of Engagement: tool or exploit.
	PayloadDeviation = "deviation"

	// Approval request and decision keys.
	PayloadApprovalID = "approval_id"
	PayloadRule       = "rule"
	PayloadArgs       = "args"
	PayloadExpiresAt  = "expires_at"
	PayloadStatus     = "status"
	PayloadDecidedBy  = "decided_by"
	PayloadNote       = "note"
	// PayloadAssurance says how a human act was authenticated: signed (an
	// operator signature, PayloadDecisionSignoffID) or attested (typed).
	PayloadAssurance         = "assurance"
	PayloadDecisionSignoffID = "decision_signoff_id"
)

const (
	SourceMCPExternal = "mcp_external"
	SourceAgent       = "agent"
	SourceSystem      = "system"
	SourceOperator    = "operator"
)

const (
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

type ActivityEvent struct {
	ID string `json:"id"`

	Type   string `json:"type"`
	Source string `json:"source"`

	ConnID string `json:"conn_id,omitempty"`

	ToolName   string `json:"tool_name,omitempty"`
	Status     string `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`

	EngagementID int64  `json:"engagement_id,omitempty"`
	TargetID     string `json:"target_id,omitempty"`

	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`

	Payload map[string]any `json:"payload,omitempty"`

	CreatedAt time.Time `json:"created_at"`

	// Persisted is set on an event already written, in the transaction of
	// the act it records: the bus fans it out but does not write it again.
	Persisted bool `json:"-"`
}
