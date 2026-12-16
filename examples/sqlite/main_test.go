package main_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"example.com/acl-demo/bootstrap"
)

func readResponse(t *testing.T, resp *http.Response, err error, status int) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status {
		t.Fatalf("%s returned %s, want %d: %.240s", resp.Request.URL, resp.Status, status, body)
	}
	return string(body)
}

func TestSessionAccess(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	app, err := bootstrap.New("http://" + server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	server.Config.Handler = app
	server.Start()
	defer server.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(server.URL)
	html := readResponse(t, res, err, 200)
	for asset, content := range map[string]string{"/demo.js": "fetch(", "/demo.css": ".terminal"} {
		res, err := client.Get(server.URL + asset)
		if !strings.Contains(readResponse(t, res, err, 200), content) {
			t.Fatalf("missing asset %s", asset)
		}
	}
	res, err = client.PostForm(server.URL+"/sessions/editor", nil)
	readResponse(t, res, err, 403)
	if res.Header.Get("X-CSRF-Error") != "token-mismatch" {
		t.Fatal("expected rejection by the web CSRF middleware")
	}

	token := regexp.MustCompile(`name="_token" value="([^"]+)"`)
	for i, profile := range []struct {
		name   string
		status [4]int
	}{
		{"Guest", [4]int{401, 401, 403, 403}},
		{"Contributor", [4]int{401, 200, 403, 200}},
		{"Editor", [4]int{200, 200, 200, 200}},
		{"Guest", [4]int{401, 401, 403, 403}},
	} {
		path := "/sessions/" + strings.ToLower(profile.name)
		if i != 0 {
			match := token.FindStringSubmatch(html)
			if len(match) != 2 {
				t.Fatal("profile page missing CSRF token")
			}
			res, err = client.PostForm(server.URL+path, url.Values{"_token": {match[1]}})
			html = readResponse(t, res, err, 200)
		}
		if !strings.Contains(html, `formaction="`+path+`" aria-pressed="true"`) {
			t.Fatalf("%s not selected", profile.name)
		}
		for n, route := range []string{"role", "permission", "any", "authorize"} {
			req, err := http.NewRequest(http.MethodGet, server.URL+"/checks/"+route, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
			req.Header.Set("Accept", "application/json")
			res, err := client.Do(req)
			body := readResponse(t, res, err, profile.status[n])
			if !json.Valid([]byte(body)) || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
				t.Fatalf("invalid JSON response from %s: %s", route, body)
			}
			switch profile.status[n] {
			case 200:
				var response struct {
					Allowed bool
					User    string
				}
				if json.Unmarshal([]byte(body), &response) != nil || !response.Allowed || response.User != profile.name {
					t.Fatalf("%s on %s: %s", profile.name, route, body)
				}
			case 401:
				if !strings.Contains(body, "INSUFFICIENT_PERMISSIONS") {
					t.Fatalf("missing ACL denial for %s: %s", route, body)
				}
			}
		}
		if profile.name == "Editor" {
			// A different browser stays signed out while this session is privileged.
			res, err := server.Client().Get(server.URL + "/checks/permission")
			readResponse(t, res, err, 401)
		}
	}
}
