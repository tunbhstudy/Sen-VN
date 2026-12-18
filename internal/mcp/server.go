// Package mcp cài đặt máy chủ Model Context Protocol (JSON-RPC 2.0 qua stdin/stdout) gọn nhẹ của Sen-VN để IDE gọi trực tiếp các công cụ an toàn mà không qua shell.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// ProtocolVersion là phiên bản giao thức MCP mà máy chủ Sen-VN công bố trong phản hồi initialize.
const ProtocolVersion = "2024-11-05"

// ToolHandler thực thi một công cụ MCP với tham số JSON và trả về văn bản kết quả hoặc lỗi.
type ToolHandler func(args map[string]any) (string, error)

// ToolDef khai báo tên, mô tả, JSON Schema đầu vào và hàm xử lý của một công cụ MCP.
type ToolDef struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     ToolHandler
}

// Server quản lý danh sách công cụ và vòng đọc/ghi JSON-RPC 2.0 trên cặp luồng stdin/stdout.
type Server struct {
	Version string
	Tools   []ToolDef
	byName  map[string]ToolDef
}

// rpcRequest ánh xạ gói yêu cầu JSON-RPC 2.0 chuẩn MCP.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// rpcResponse ánh xạ gói phản hồi JSON-RPC 2.0 chuẩn MCP.
type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

// rpcError biểu diễn lỗi chuẩn JSON-RPC 2.0.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewServer khởi tạo máy chủ MCP với phiên bản Sen và tập công cụ đã đăng ký.
func NewServer(version string, tools []ToolDef) *Server {
	s := &Server{Version: version, Tools: tools, byName: make(map[string]ToolDef, len(tools))}
	for _, t := range tools {
		s.byName[t.Name] = t
	}
	return s
}

// Serve đọc từng dòng JSON-RPC từ in và ghi phản hồi chuẩn MCP ra out cho tới khi EOF.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	// Duyệt tuần tự từng yêu cầu JSON-RPC; thông báo không có ID (notifications/*) không cần phản hồi.
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error: " + err.Error()}})
			continue
		}
		if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		resp := s.handleRequest(req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// handleRequest định tuyến các phương thức MCP lõi (initialize, ping, tools/list, tools/call).
func (s *Server) handleRequest(req rpcRequest) rpcResponse {
	// Định tuyến từng phương thức MCP chuẩn; trả mã lỗi -32601 nếu phương thức không được hỗ trợ.
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "sen-vn", "version": s.Version},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		list := make([]map[string]any, 0, len(s.Tools))
		for _, t := range s.Tools {
			schema := t.InputSchema
			if schema == nil {
				schema = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			list = append(list, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"inputSchema": schema,
			})
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": list}}
	case "tools/call":
		return s.handleToolCall(req)
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}
	}
}

// handleToolCall giải mã tên công cụ và đối số, thực thi handler và bọc kết quả theo định dạng content của MCP.
func (s *Server) handleToolCall(req rpcRequest) rpcResponse {
	// Giải mã tên công cụ/đối số, gọi handler tương ứng và gói lỗi nghiệp vụ vào cờ isError=true của MCP.
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params: " + err.Error()}}
	}
	td, ok := s.byName[p.Name]
	if !ok {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", p.Name)}}
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}
	text, err := td.Handler(p.Arguments)
	if err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": true,
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
			},
		}
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		},
	}
}
