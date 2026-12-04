// `/api/admin/*` 的三条路由 —— `import` / `export` / `stats` —— 以及 bearer token 校验。
//
// 未配置 `ADMIN_TOKEN` 时装配层不注入本包实现，整组路由落到 404（与上游模块注释一致）。
package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/migration"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
)

// TokenAdmin 对齐上游 `TokenAdmin`：只持有 token 的哈希，不存明文。
type TokenAdmin struct {
	// TokenHash 是 `ADMIN_TOKEN` 的小写 hex SHA-256，对齐上游 `token_hash`。
	TokenHash string
	// Cluster 是单机时为 nil 的跨机视图，对齐上游 `Option<Arc<Cluster>>`。
	Cluster *ClusterInfo
}

// ClusterInfo 是 `/api/admin/stats` 需要的跨机快照。
type ClusterInfo struct {
	MachineID string
	Region    string
	// Address 返回当前对外通告地址；上游 `address()` 是 `Option<String>`。
	Address func() *string
	// View 返回 mesh 对每台机器的视图，对齐上游 `cluster.view()`。
	View func() map[string]any
}

// Authorized 对齐上游 `Admin::authorized`：空 token 一律拒绝，否则常量时间比对哈希。
func (t TokenAdmin) Authorized(token string) bool {
	return token != "" && crypto.TokenMatches(token, t.TokenHash)
}

// Handle 对齐上游 `Admin::handle`：`path` 已剥掉 `/api/admin/` 前缀，仍可能带查询串。
// 未知路径返回 404 且不带响应体。
func (t TokenAdmin) Handle(ctx context.Context, app *api.App, path string, body []byte) *api.Response {
	target, query, _ := strings.Cut(path, "?")
	switch target {
	case "import":
		return t.handleImport(ctx, app, query, body)
	case "export":
		return t.handleExport(ctx, app)
	case "stats":
		return t.handleStats(ctx, app)
	}
	return api.NewResponse(http.StatusNotFound)
}

// handleImport 对齐上游 `import` 分支：解析失败 400，导入失败 400，成功后逐条失效缓存再 200。
func (t TokenAdmin) handleImport(ctx context.Context, app *api.App, query string, body []byte) *api.Response {
	var file migration.ExportFile
	if err := json.Unmarshal(body, &file); err != nil {
		return errorResponse(http.StatusBadRequest, err)
	}
	force := forceRequested(query)
	summary, err := migration.Import(ctx, app.Service.Store, app.Service.Clock, app.Service.Domain, file, force)
	if err != nil {
		return errorResponse(http.StatusBadRequest, err)
	}
	for _, id := range summary.IDs {
		_ = app.Service.Invalidate(ctx, id)
	}
	return api.JSONResponse(http.StatusOK, summary)
}

// handleExport 对齐上游 `export` 分支：整段响应体由导出流逐块产出。
func (t TokenAdmin) handleExport(ctx context.Context, app *api.App) *api.Response {
	chunks := migration.Export(ctx, app.Service.Store, app.Service.Clock, migration.ExportPage)
	response := api.NewResponse(http.StatusOK)
	response.Header.Set("Content-Type", "application/json")
	response.Stream = &chunkStream{chunks: chunks}
	return response
}

// handleStats 对齐上游 `stats` 分支：counts 的六个计数 + 本机桥接与连接数，
// 有 cluster 时再补 `machine` 与 `cluster` 两块；失败 500。
func (t TokenAdmin) handleStats(ctx context.Context, app *api.App) *api.Response {
	counts, err := app.Service.Store.Counts(ctx)
	if err != nil {
		return errorResponse(http.StatusInternalServerError, err)
	}
	bridges := app.Service.BridgeCount()
	connections := app.Stats.TunnelConnections.Load()
	body := map[string]any{
		"tunnels":            counts.Tunnels,
		"deleted":            counts.Deleted,
		"imported_unchanged": counts.ImportedUnchanged,
		"alarms":             counts.Alarms,
		"jobs_pending":       counts.JobsPending,
		"jobs_failed":        counts.JobsFailed,
		"bridges_attached":   bridges,
		"tunnel_connections": connections,
	}
	if cluster := t.Cluster; cluster != nil {
		machine := map[string]any{
			"id":                 cluster.MachineID,
			"region":             cluster.Region,
			"address":            nil,
			"bridges_attached":   bridges,
			"tunnel_connections": connections,
			"forwarded_out":      app.Stats.ForwardedOut.Load(),
			"forwarded_in":       app.Stats.ForwardedIn.Load(),
			"forward_failures":   app.Stats.ForwardFailures.Load(),
			"tasks":              runtime.NumGoroutine(),
			"fds":                nil,
		}
		if cluster.Address != nil {
			machine["address"] = cluster.Address()
		}
		if fds, ok := selvagenet.OpenFDs(); ok {
			machine["fds"] = fds
		}
		body["machine"] = machine
		if cluster.View != nil {
			body["cluster"] = cluster.View()
		}
	}
	return api.JSONResponse(http.StatusOK, body)
}

// errorResponse 对齐上游 `{"error": ...}`：错误体只有一个键。
func errorResponse(status int, err error) *api.Response {
	response := api.NewResponse(status)
	response.Header.Set("Content-Type", "application/json")
	text, marshalErr := json.Marshal(map[string]string{"error": err.Error()})
	if marshalErr != nil {
		response.Body = []byte(`{"error":"internal error"}`)
		return response
	}
	response.Body = text
	return response
}

// forceRequested 对齐上游 `force` 判定：按 `&` 切段后**整段等于** `force=1`，不做 URL 解码。
func forceRequested(query string) bool {
	for _, part := range strings.Split(query, "&") {
		if part == "force=1" {
			return true
		}
	}
	return false
}

// chunkStream 把导出通道包装成 `api.StreamBody`：通道关闭即 `io.EOF`，导出失败即该错误。
type chunkStream struct {
	chunks <-chan migration.Chunk
}

// Next 返回下一块字节；导出失败时返回错误，调用方据此直接断开连接。
func (s *chunkStream) Next() ([]byte, error) {
	chunk, ok := <-s.chunks
	if !ok {
		return nil, io.EOF
	}
	if chunk.Err != nil {
		return nil, chunk.Err
	}
	return chunk.Bytes, nil
}
