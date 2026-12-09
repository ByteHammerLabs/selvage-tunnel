// The three /api/admin/* routes -- import, export, and stats -- plus bearer token
// validation.
//
// When ADMIN_TOKEN is not configured, the assembly layer does not install this
// package's implementation and the whole route group returns 404.
package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/migration"
	selvagenet "github.com/ByteHammerLabs/selvage-tunnel/internal/net"
)

// DefaultExportLimit caps the temporary admin export file at 1 GiB.
// Set ExportLimit > 0 to override it (tests/embedders); zero uses this default.
const DefaultExportLimit int64 = 1 << 30

// TokenAdmin holds only the token hash, never the plaintext token.
type TokenAdmin struct {
	// TokenHash is the lowercase hex SHA-256 of ADMIN_TOKEN.
	TokenHash string
	// Cluster is the cross-machine view; it is nil for a single machine.
	Cluster *ClusterInfo
	// ExportLimit caps the temp export file; zero means DefaultExportLimit.
	ExportLimit int64
}

func (t TokenAdmin) exportLimit() int64 {
	if t.ExportLimit > 0 {
		return t.ExportLimit
	}
	return DefaultExportLimit
}

// ClusterInfo is the cross-machine snapshot used by /api/admin/stats.
type ClusterInfo struct {
	MachineID string
	Region    string
	// Address returns the currently advertised address; nil means no address.
	Address func() *string
	// View returns the mesh view of each machine.
	View func() map[string]any
}

// Authorized rejects empty tokens and otherwise compares the hash in constant time.
func (t TokenAdmin) Authorized(token string) bool {
	return token != "" && crypto.TokenMatches(token, t.TokenHash)
}

// Handle processes an admin path with the /api/admin/ prefix removed; path may still
// contain a query string. Unknown paths return 404 with no response body.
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

// handleImport returns 400 for a parse or import failure. On success it invalidates
// each imported tunnel's cache and returns 200.
func (t TokenAdmin) handleImport(ctx context.Context, app *api.App, query string, body []byte) *api.Response {
	var file migration.ExportFile
	if err := json.Unmarshal(body, &file); err != nil {
		return errorResponse(http.StatusBadRequest, err)
	}
	force := forceRequested(query)
	summary, err := migration.Import(ctx, app.Service.Store, app.Service.Clock, app.Service.Domain, file, force)
	for _, id := range summary.IDs {
		_ = app.Service.Invalidate(ctx, id)
	}
	if err != nil {
		return errorResponse(http.StatusBadRequest, err)
	}
	return api.JSONResponse(http.StatusOK, summary)
}

// handleExport writes the complete export to a temporary file before responding,
// so a mid-stream database failure returns 500 instead of a truncated 200.
func (t TokenAdmin) handleExport(ctx context.Context, app *api.App) *api.Response {
	file, err := os.CreateTemp("", "selvage-tunnel-export-*")
	if err != nil {
		return errorResponse(http.StatusInternalServerError, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			name := file.Name()
			_ = file.Close()
			_ = os.Remove(name)
		}
	}()
	limit := t.exportLimit()
	var written int64
	for chunk := range migration.Export(ctx, app.Service.Store, app.Service.Clock, migration.ExportPage) {
		if chunk.Err != nil {
			return errorResponse(http.StatusInternalServerError, chunk.Err)
		}
		written += int64(len(chunk.Bytes))
		if written > limit {
			return errorResponse(http.StatusInternalServerError, fmt.Errorf("export exceeds %d bytes", limit))
		}
		if _, err := file.Write(chunk.Bytes); err != nil {
			return errorResponse(http.StatusInternalServerError, err)
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return errorResponse(http.StatusInternalServerError, err)
	}
	info, err := file.Stat()
	if err != nil {
		return errorResponse(http.StatusInternalServerError, err)
	}
	response := api.NewResponse(http.StatusOK)
	response.Header.Set("Content-Type", "application/json")
	response.Header.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	response.Stream = &fileStream{file: file}
	cleanup = false
	return response
}

// handleStats returns the six count values plus local bridge and connection counts.
// With a cluster it also adds the `machine` and `cluster` objects; failures return 500.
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

// errorResponse returns an error body with a single "error" key.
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

// forceRequested reports whether a query segment is exactly force=1. It splits on
// `&` and does not URL-decode the value.
func forceRequested(query string) bool {
	for _, part := range strings.Split(query, "&") {
		if part == "force=1" {
			return true
		}
	}
	return false
}

// fileStream streams a completed export file.
type fileStream struct {
	file *os.File
}

// Next returns the next chunk, or io.EOF at the end of the file.
func (s *fileStream) Next() ([]byte, error) {
	buffer := make([]byte, 32*1024)
	read, err := s.file.Read(buffer)
	if read > 0 {
		return buffer[:read], nil
	}
	if err == io.EOF {
		return nil, io.EOF
	}
	return nil, err
}

// Close removes the temporary export file.
func (s *fileStream) Close() error {
	name := s.file.Name()
	err := s.file.Close()
	_ = os.Remove(name)
	return err
}
