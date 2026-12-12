// Package toolapi defines the shared, dependency-free types for MCP tool
// invocation — Tool and its input schema, ToolHandler, ToolResult and Content,
// ToolExecution, ExecInfo and ToolStats. It is a leaf package so the MCP
// server and its consumers can exchange these types without an import cycle.
package toolapi

import (
	"context"
	"time"
)

type Tool struct {
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	ShortDescription string                 `json:"shortDescription,omitempty"`
	InputSchema      map[string]interface{} `json:"inputSchema"`
}

type ToolHandler func(ctx context.Context, args map[string]interface{}) (*ToolResult, error)

type ToolResult struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type ToolExecution struct {
	ID        string                 `json:"id"`
	ToolName  string                 `json:"toolName"`
	Arguments map[string]interface{} `json:"arguments"`
	Status    string                 `json:"status"`
	Result    *ToolResult            `json:"result,omitempty"`
	Error     string                 `json:"error,omitempty"`
	StartTime time.Time              `json:"startTime"`
	EndTime   *time.Time             `json:"endTime,omitempty"`
	Duration  time.Duration          `json:"duration,omitempty"`

	// Who ran it: the session, the client key behind it ("" for the shared
	// admin token or local stdio), and the engagement it ran under.
	ConnID       string `json:"connId,omitempty"`
	APIKeyID     string `json:"apiKeyId,omitempty"`
	EngagementID int64  `json:"engagementId,omitempty"`
}

type ExecInfo struct {
	Source       string
	ConnID       string
	EngagementID int64
	TargetID     string
	Target       string
	// RoEID and SignoffID name the Rules of Engagement in force when the call
	// was admitted (see sandbox.RoERef); a call that finishes after a new
	// version is signed still names the one it ran under.
	RoEID     int64
	SignoffID int64
	Exec      *ToolExecution
	// Admitted is set on a call's running state when its admission was
	// already written and published.
	Admitted bool
}

type ToolStats struct {
	ToolName     string     `json:"toolName"`
	TotalCalls   int        `json:"totalCalls"`
	SuccessCalls int        `json:"successCalls"`
	FailedCalls  int        `json:"failedCalls"`
	LastCallTime *time.Time `json:"lastCallTime,omitempty"`
}
