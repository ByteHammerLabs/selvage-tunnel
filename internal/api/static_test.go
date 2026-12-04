package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeWebsite map[string]Resolved

// Resolve 实现 Website 接口。
func (f fakeWebsite) Resolve(path string) Resolved {
	if resolved, ok := f[path]; ok {
		return resolved
	}
	return Resolved{Kind: ResolvedNotFound}
}

// staticApp 建出只带静态站点的 App。
func staticApp(site Website) *App {
	return &App{Website: site}
}

// staticSite 覆盖三种解析结果：不可变资产、可变页面、重定向。
func staticSite() fakeWebsite {
	return fakeWebsite{
		"/assets/app-1234.js": {
			Kind: ResolvedFile,
			Asset: Asset{
				Body:        []byte("js"),
				ContentType: "text/javascript; charset=utf-8",
				ETag:        `"0123456789abcdef0123456789abcdef"`,
				Immutable:   true,
			},
		},
		"/about": {
			Kind: ResolvedFile,
			Asset: Asset{
				Body:        []byte("about"),
				ContentType: "text/html; charset=utf-8",
				ETag:        `"fedcba9876543210fedcba9876543210"`,
			},
		},
		"/docs": {Kind: ResolvedRedirect, Location: "/upstream"},
	}
}

// TestStaticFileServesAssets 锁定 200 的四个响应头与响应体。
func TestStaticFileServesAssets(t *testing.T) {
	response := staticApp(staticSite()).staticFile(httptest.NewRequest(http.MethodGet, "/assets/app-1234.js", nil))
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	if string(response.Body) != "js" {
		t.Errorf("body = %q, want %q", response.Body, "js")
	}
	if got := response.Header.Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("content type = %q", got)
	}
	if got := response.Header.Get("ETag"); got != `"0123456789abcdef0123456789abcdef"` {
		t.Errorf("etag = %q", got)
	}
	if got := response.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("cache control = %q", got)
	}
}

// TestStaticFileRevalidatesMutablePages 锁定非 assets/ 文件的 must-revalidate 缓存策略。
func TestStaticFileRevalidatesMutablePages(t *testing.T) {
	response := staticApp(staticSite()).staticFile(httptest.NewRequest(http.MethodGet, "/about", nil))
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	if got := response.Header.Get("Cache-Control"); got != "public, max-age=0, must-revalidate" {
		t.Errorf("cache control = %q", got)
	}
}

// TestStaticFileHonoursIfNoneMatch 锁定 304：命中即无实体，但 ETag 与缓存策略仍要带。
func TestStaticFileHonoursIfNoneMatch(t *testing.T) {
	for _, test := range []struct {
		name   string
		header string
		want   int
	}{
		{"exact", `"0123456789abcdef0123456789abcdef"`, http.StatusNotModified},
		{"list", `W/"deadbeef", "0123456789abcdef0123456789abcdef"`, http.StatusNotModified},
		{"miss", `"deadbeef"`, http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, "/assets/app-1234.js", nil)
		request.Header.Set("If-None-Match", test.header)
		response := staticApp(staticSite()).staticFile(request)
		if response.Status != test.want {
			t.Errorf("%s: status = %d, want %d", test.name, response.Status, test.want)
		}
		if got := response.Header.Get("ETag"); got != `"0123456789abcdef0123456789abcdef"` {
			t.Errorf("%s: etag = %q", test.name, got)
		}
		if got := response.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("%s: cache control = %q", test.name, got)
		}
		if test.want == http.StatusNotModified && len(response.Body) != 0 {
			t.Errorf("%s: 304 carried a body %q", test.name, response.Body)
		}
	}
}

// TestStaticFileRedirectsKeepsQuery 锁定 307 与查询串透传。
func TestStaticFileRedirectsKeepsQuery(t *testing.T) {
	response := staticApp(staticSite()).staticFile(httptest.NewRequest(http.MethodGet, "/docs?from=nav", nil))
	if response.Status != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307", response.Status)
	}
	if got := response.Header.Get("Location"); got != "/upstream?from=nav" {
		t.Errorf("location = %q", got)
	}
	if len(response.Body) != 0 {
		t.Errorf("307 carried a body %q", response.Body)
	}
}

// TestStaticFileFallsBackToNotFound 锁定 404 的三个来源：未命中、非 GET/HEAD、站点未装配。
func TestStaticFileFallsBackToNotFound(t *testing.T) {
	for _, test := range []struct {
		name   string
		app    *App
		method string
		path   string
	}{
		{"miss", staticApp(staticSite()), http.MethodGet, "/nope"},
		{"post", staticApp(staticSite()), http.MethodPost, "/assets/app-1234.js"},
		{"no website", staticApp(nil), http.MethodGet, "/assets/app-1234.js"},
	} {
		response := test.app.staticFile(httptest.NewRequest(test.method, test.path, nil))
		if response.Status != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", test.name, response.Status)
		}
		if string(response.Body) != "Not found" {
			t.Errorf("%s: body = %q, want %q", test.name, response.Body, "Not found")
		}
	}
}

// TestStaticFileAcceptsHead 锁定 HEAD 与 GET 同路径（响应体由上层剥掉）。
func TestStaticFileAcceptsHead(t *testing.T) {
	response := staticApp(staticSite()).staticFile(httptest.NewRequest(http.MethodHead, "/about", nil))
	if response.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Status)
	}
	if got := response.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("content type = %q", got)
	}
}
