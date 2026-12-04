package website

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ByteHammerLabs/selvage-tunnel/internal/api"
)

var _ api.Website = (*Site)(nil)

// site 建出与上游 resolves_like_cloudflare_assets 完全一致的目录形状。
func site(t *testing.T) *Site {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "index.html", "home")
	write(t, dir, "install", "#!/bin/sh")
	write(t, dir, "about.html", "about")
	write(t, dir, "assets/app-1234.js", "js")
	write(t, dir, "docs/index.html", "docs")
	site, err := Load(dir)
	if err != nil {
		t.Fatalf("loading the site: %v", err)
	}
	return site
}

// write 在 root 下按相对路径写文件，必要时建目录。
func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
}

// body 把解析结果压成可断言的字符串，对齐上游测试的同名辅助函数。
func body(resolved api.Resolved) string {
	switch resolved.Kind {
	case api.ResolvedFile:
		return string(resolved.Asset.Body)
	case api.ResolvedRedirect:
		return "-> " + resolved.Location
	default:
		return "404"
	}
}

// TestResolvesLikeCloudflareAssets 移植上游 resolves_like_cloudflare_assets 的全部断言。
func TestResolvesLikeCloudflareAssets(t *testing.T) {
	site := site(t)
	for _, test := range []struct {
		path string
		want string
	}{
		{"/", "home"},
		{"/index.html", "-> /"},
		{"/install", "#!/bin/sh"},
		{"/about", "about"},
		{"/about.html", "-> /about"},
		{"/docs", "-> /docs/"},
		{"/docs/", "docs"},
		{"/docs/index.html", "-> /docs/"},
		{"/nope", "404"},
	} {
		if got := body(site.Resolve(test.path)); got != test.want {
			t.Errorf("resolve(%q) = %q, want %q", test.path, got, test.want)
		}
	}
	resolved := site.Resolve("/assets/app-1234.js")
	if resolved.Kind != api.ResolvedFile {
		t.Fatalf("resolve(/assets/app-1234.js) kind = %d, want file", resolved.Kind)
	}
	if !resolved.Asset.Immutable {
		t.Errorf("assets/app-1234.js is not immutable")
	}
	if resolved.Asset.ContentType != "text/javascript; charset=utf-8" {
		t.Errorf("content type = %q, want text/javascript; charset=utf-8", resolved.Asset.ContentType)
	}
}

// TestContentTypes 锁定上游 content_type 的 17 个扩展名与两个兜底分支。
func TestContentTypes(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{"index.html", "text/html; charset=utf-8"},
		{"app.js", "text/javascript; charset=utf-8"},
		{"app.mjs", "text/javascript; charset=utf-8"},
		{"app.css", "text/css; charset=utf-8"},
		{"data.json", "application/json"},
		{"logo.svg", "image/svg+xml"},
		{"logo.png", "image/png"},
		{"photo.jpg", "image/jpeg"},
		{"photo.jpeg", "image/jpeg"},
		{"photo.webp", "image/webp"},
		{"favicon.ico", "image/x-icon"},
		{"font.woff2", "font/woff2"},
		{"font.woff", "font/woff"},
		{"robots.txt", "text/plain; charset=utf-8"},
		{"app.wasm", "application/wasm"},
		{"sound.mp3", "audio/mpeg"},
		{"sound.ogg", "audio/ogg"},
		{"sound.wav", "audio/wav"},
		{"install", "text/plain; charset=utf-8"},
		{"archive.zip", "application/octet-stream"},
		{"trailing.", "application/octet-stream"},
		{"nested.dir/file", "application/octet-stream"},
	} {
		if got := contentType(test.path); got != test.want {
			t.Errorf("contentType(%q) = %q, want %q", test.path, got, test.want)
		}
	}
}

// TestEtagsAreContentHashes 锁定 etag 形状：引号包住 16 字节 SHA-256 的小写 hex。
func TestEtagsAreContentHashes(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "one.txt", "same")
	write(t, dir, "two.txt", "same")
	write(t, dir, "three.txt", "different")
	site, err := Load(dir)
	if err != nil {
		t.Fatalf("loading the site: %v", err)
	}
	shape := regexp.MustCompile(`^"[0-9a-f]{32}"$`)
	for _, name := range []string{"one.txt", "two.txt", "three.txt"} {
		resolved := site.Resolve("/" + name)
		if resolved.Kind != api.ResolvedFile {
			t.Fatalf("resolve(/%s) kind = %d, want file", name, resolved.Kind)
		}
		if !shape.MatchString(resolved.Asset.ETag) {
			t.Errorf("%s: etag %q does not match %s", name, resolved.Asset.ETag, shape)
		}
	}
	first := site.Resolve("/one.txt").Asset.ETag
	second := site.Resolve("/two.txt").Asset.ETag
	third := site.Resolve("/three.txt").Asset.ETag
	if first != second {
		t.Errorf("equal bodies have different etags: %q vs %q", first, second)
	}
	if first == third {
		t.Errorf("different bodies share the etag %q", first)
	}
}

// TestLoadsNestedDirectories 锁定多层目录、Len / IsEmpty 与 assets/ 前缀只认相对路径。
func TestLoadsNestedDirectories(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a/b/c.txt", "deep")
	write(t, dir, "assets/nested/app.js", "js")
	write(t, dir, "assets.js", "not immutable")
	site, err := Load(dir)
	if err != nil {
		t.Fatalf("loading the site: %v", err)
	}
	if site.IsEmpty() {
		t.Fatalf("site with three files reports empty")
	}
	if site.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", site.Len())
	}
	for _, test := range []struct {
		path      string
		immutable bool
	}{
		{"/assets/nested/app.js", true},
		{"/assets.js", false},
	} {
		resolved := site.Resolve(test.path)
		if resolved.Kind != api.ResolvedFile {
			t.Fatalf("resolve(%s) kind = %d, want file", test.path, resolved.Kind)
		}
		if resolved.Asset.Immutable != test.immutable {
			t.Errorf("resolve(%s).Immutable = %t, want %t", test.path, resolved.Asset.Immutable, test.immutable)
		}
	}
	empty, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("loading the empty site: %v", err)
	}
	if !empty.IsEmpty() || empty.Len() != 0 {
		t.Errorf("empty site: IsEmpty() = %t, Len() = %d", empty.IsEmpty(), empty.Len())
	}
}

// TestResolveRejectsUnknownHtml 锁定 `.html` 但表里没有该键时直接 404（不落到无扩展名分支）。
func TestResolveRejectsUnknownHtml(t *testing.T) {
	site := site(t)
	if got := body(site.Resolve("/ghost.html")); got != "404" {
		t.Errorf("resolve(/ghost.html) = %q, want 404", got)
	}
	if got := body(site.Resolve("/docs/ghost.html")); got != "404" {
		t.Errorf("resolve(/upstreamghost.html) = %q, want 404", got)
	}
}

// TestLoadReportsMissingRoot 锁定读目录失败时的上下文文案。
func TestLoadReportsMissingRoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := Load(missing); err == nil {
		t.Fatalf("loading %s succeeded", missing)
	} else if !strings.Contains(err.Error(), "reading") || !strings.Contains(err.Error(), "missing") {
		t.Errorf("error %q does not mention reading the missing root", err)
	}
}
