package website

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
	"github.com/ByteHammerLabs/selvage-tunnel/internal/crypto"
)

// 避免与 api.Website 接口同名）。
type Site struct {
	files map[string]api.Asset
}

// Load 读取 root 下的整棵目录，对齐上游 Website::load。
func Load(root string) (*Site, error) {
	files := map[string]api.Asset{}
	if err := loadDir(root, root, files); err != nil {
		return nil, err
	}
	return &Site{files: files}, nil
}

// IsEmpty 报告站点是否一个文件都没有，对齐上游 Website::is_empty。
func (s *Site) IsEmpty() bool {
	return len(s.files) == 0
}

// Len 报告站点的文件数，对齐上游 Website::len。
func (s *Site) Len() int {
	return len(s.files)
}

// Resolve 按 Cloudflare 静态资产的默认 HTML 处理规则解析路径，对齐上游 Website::resolve。
func (s *Site) Resolve(path string) api.Resolved {
	path = strings.TrimLeft(path, "/")
	if path == "" || strings.HasSuffix(path, "/") {
		asset, ok := s.files[path+"index.html"]
		if !ok {
			return api.Resolved{Kind: api.ResolvedNotFound}
		}
		return api.Resolved{Kind: api.ResolvedFile, Asset: asset}
	}
	if stem, ok := strings.CutSuffix(path, ".html"); ok {
		if _, exists := s.files[path]; !exists {
			return api.Resolved{Kind: api.ResolvedNotFound}
		}
		directory, trimmed := strings.CutSuffix(stem, "index")
		if trimmed && (directory == "" || strings.HasSuffix(directory, "/")) {
			return api.Resolved{Kind: api.ResolvedRedirect, Location: "/" + directory}
		}
		return api.Resolved{Kind: api.ResolvedRedirect, Location: "/" + stem}
	}
	if asset, ok := s.files[path]; ok {
		return api.Resolved{Kind: api.ResolvedFile, Asset: asset}
	}
	if asset, ok := s.files[path+".html"]; ok {
		return api.Resolved{Kind: api.ResolvedFile, Asset: asset}
	}
	if _, ok := s.files[path+"/index.html"]; ok {
		return api.Resolved{Kind: api.ResolvedRedirect, Location: "/" + path + "/"}
	}
	return api.Resolved{Kind: api.ResolvedNotFound}
}

// loadDir 递归读入 dir，键为相对 root 的路径，对齐上游 load_dir。
func loadDir(root, dir string, files map[string]api.Asset) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if err := loadDir(root, path, files); err != nil {
				return err
			}
			continue
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(body)
		files[relative] = api.Asset{
			Body:        body,
			ContentType: contentType(relative),
			ETag:        `"` + crypto.Hex(digest[:16]) + `"`,
			Immutable:   strings.HasPrefix(relative, "assets/"),
		}
	}
	return nil
}

// contentType 按相对路径的扩展名给出 content-type，对齐上游 content_type。
func contentType(path string) string {
	index := strings.LastIndexByte(path, '.')
	if index < 0 {
		return "text/plain; charset=utf-8"
	}
	switch path[index+1:] {
	case "html":
		return "text/html; charset=utf-8"
	case "js", "mjs":
		return "text/javascript; charset=utf-8"
	case "css":
		return "text/css; charset=utf-8"
	case "json":
		return "application/json"
	case "svg":
		return "image/svg+xml"
	case "png":
		return "image/png"
	case "jpg", "jpeg":
		return "image/jpeg"
	case "webp":
		return "image/webp"
	case "ico":
		return "image/x-icon"
	case "woff2":
		return "font/woff2"
	case "woff":
		return "font/woff"
	case "txt":
		return "text/plain; charset=utf-8"
	case "wasm":
		return "application/wasm"
	case "mp3":
		return "audio/mpeg"
	case "ogg":
		return "audio/ogg"
	case "wav":
		return "audio/wav"
	default:
		return "application/octet-stream"
	}
}
