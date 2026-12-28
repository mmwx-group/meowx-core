package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMkcloudLocalOnly(t *testing.T) {
	dir := t.TempDir()
	old := panelStatePath
	panelStatePath = filepath.Join(dir, "panel.json")
	defer func() { panelStatePath = old }()
	t.Setenv("MEOWX_MKCLOUD_RESULT", filepath.Join(dir, "result.json"))
	for _, args := range [][]string{{"set", "42"}, {"status"}, {"remove", "42"}} {
		result, err := mkcloudMain(args, strings.NewReader("pwl_example123"))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(result)
		if strings.Contains(string(data), "pwl_") || !strings.Contains(string(data), `"enabled":false`) {
			t.Fatal("credential or enabled by default")
		}
		if file, err := os.Stat(filepath.Join(dir, "mkcloud.json")); err != nil || file.Mode().Perm() != 0600 {
			t.Fatal("bad permissions")
		}
	}
	if _, err := mkcloudMain([]string{"set", "1&host=other"}, strings.NewReader("pwl_example123")); err == nil {
		t.Fatal("bad ID accepted")
	}
	if _, err := mkcloudMain([]string{"set", "2"}, strings.NewReader("wrong")); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestMkcloudRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip", "/reject":
			if r.Header.Get("X-API-Key") != "" {
				t.Error("secret leaked")
			}
			if r.URL.Path == "/ip" {
				w.Write([]byte("8.8.8.8"))
			} else {
				w.Write([]byte("192.168.0.1"))
			}
		case "/redirect":
			http.Redirect(w, r, "/ip", http.StatusTemporaryRedirect)
		case "/error":
			w.Write([]byte(`{"code":2,"msg":"pwl_example123"}`))
		case "/index.php":
			var data map[string]any
			if r.Method != "POST" || r.URL.RawQuery != "m=provincewhitelist&hosting_id=42" || r.Header.Get("X-API-Key") != "pwl_example123" || json.NewDecoder(r.Body).Decode(&data) != nil || data["api"] != float64(1) || data["api_action"] != "add_whitelist" || data["ip"] != "8.8.8.8" {
				t.Error("unexpected request")
			}
			w.Write([]byte(`{"code":0,"removed_ip":"1.1.1.1/32"}`))
		default:
			t.Error("unexpected URL")
		}
	}))
	defer server.Close()
	client := mkcloudClient()
	client.Transport = server.Client().Transport
	if mkcloudExit(client, []string{server.URL + "/reject"}) != "" {
		t.Fatal("accepted private IP")
	}
	ip := mkcloudExit(client, []string{server.URL + "/ip"})
	for _, path := range []string{"/index.php", "/redirect", "/error"} {
		r := mkcloudAdd(context.Background(), client, server.URL+path, "42", "pwl_example123", ip)
		if path == "/index.php" {
			if r.Removed != "1.1.1.1/32" || r.IP != "8.8.8.8" {
				t.Fatalf("bad result: %v", r)
			}
		} else if r.Error == "" || strings.Contains(r.Error, "pwl_") {
			t.Fatal("bad error handling")
		}
	}
}
