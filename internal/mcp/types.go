package mcp

import (
	"encoding/json"

	"tester-harness/internal/toolapi"
)

type (
	Tool          = toolapi.Tool
	ToolHandler   = toolapi.ToolHandler
	ToolResult    = toolapi.ToolResult
	Content       = toolapi.Content
	ToolExecution = toolapi.ToolExecution
	ExecInfo      = toolapi.ExecInfo
	ToolStats     = toolapi.ToolStats
)

const ProtocolVersion = "2024-11-05"

type MessageID struct {
	value interface{}
}

type Message struct {
	ID      MessageID       `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
	Version string          `json:"jsonrpc,omitempty"`
}

type Error struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

type InitializeRequest struct {
	ProtocolVersion string                 `json:"protocolVersion"`
	Capabilities    map[string]interface{} `json:"capabilities"`
	ClientInfo      ClientInfo             `json:"clientInfo"`
}

type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ListToolsResponse struct {
	Tools []Tool `json:"tools"`
}

type CallToolRequest struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

type CallToolResponse struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}
