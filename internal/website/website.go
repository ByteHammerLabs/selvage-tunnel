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

// Site is an in-memory static website. The name is distinct from the
// api.Website interface.
type Site struct {
	files map[string]api.Asset
}

// Load reads the entire directory tree under root.
func Load(root string) (*Site, error) {
	files := map[string]api.Asset{}
	if err := loadDir(root, root, files); err != nil {
		return nil, err
	}
	return &Site{files: files}, nil
}

// IsEmpty reports whether the site has no files.
func (s *Site) IsEmpty() bool {
	return len(s.files) == 0
}

// Len reports the number of files in the site.
func (s *Site) Len() int {
	return len(s.files)
}

// Resolve applies Cloudflare's default static-asset HTML rules to path.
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

// loadDir recursively loads dir, keying files by their path relative to root.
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

// contentType returns the content type for the extension of path.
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
