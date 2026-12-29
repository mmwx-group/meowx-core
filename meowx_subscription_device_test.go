package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDeviceFetchTrustAndIsolation(t *testing.T) {
	dir := t.TempDir()
	old := panelStatePath
	panelStatePath = filepath.Join(dir, "panel.json")
	defer func() { panelStatePath = old }()
	var hits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("wrong"))
	}))
	defer other.Close()
	var mu sync.Mutex
	var registered string
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := r.Header.Get(subscriptionDeviceHeader)
		if r.URL.Query().Get("device_token") != "" {
			if key != "" || r.Header.Get("X-MeowX-Device-Platform") != "" {
				t.Error("manual link got automatic identity")
			}
		} else {
			data, err := base64.RawURLEncoding.DecodeString(key)
			if err != nil || len(data) != 32 || registered != "" && key != registered {
				t.Error("bad or changing identity")
			}
			registered = key
			if r.Header.Get("X-MeowX-Device-Platform") != "openwrt" || r.Header.Get("X-MeowX-Mesh") != "on" || r.Header.Get("mmwx-refresh") != "push" {
				t.Error("lost request headers")
			}
		}
		switch r.URL.Path {
		case "/x/redirect":
			http.Redirect(w, r, "/api/user/package-subscribe?assignment_id=9", 302)
			return
		case "/x/untrusted":
			http.Redirect(w, r, other.URL+"/x/exfil", 302)
			return
		case "/x/rejected":
			http.Error(w, "must not echo: "+key, 409)
			return
		}
		w.Header().Set("X-MeowX-Device-Key", key)
		w.Header().Set("Set-Cookie", "must-not-store")
		w.Header().Set("Mmwx-Sub-Rev", "new")
		w.Write([]byte("proxies: []"))
	}))
	defer master.Close()
	fetch := func(raw string, want int) {
		t.Helper()
		f, err := os.CreateTemp(dir, "h")
		if err != nil {
			t.Error(err)
			return
		}
		f.Close()
		var out bytes.Buffer
		got := subscriptionFetch([]string{"openwrt", f.Name()}, strings.NewReader(raw+"\nMeowX\non\npush"), &out, master.Client())
		if got != want {
			t.Errorf("got exit %d, want %d", got, want)
		}
		header, _ := os.ReadFile(f.Name())
		if want == 0 && (out.String() != "proxies: []" || string(header) != "Mmwx-Sub-Rev: new\r\n") {
			t.Error("unexpected metadata/body")
		}
		if want == 3 && out.Len() != 0 || want == 22 && (out.Len() != 3 || out.String() != "409" && out.String() != "302") {
			t.Error("unsafe error")
		}
	}
	fetch(master.URL+"/x/first", 3)
	if err := (&panelState{Base: master.URL, Token: "auth", SubBase: other.URL}).save(); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{other.URL + "/x/untrusted", master.URL + "/outside", master.URL + "/x/../other", strings.Replace(master.URL, "https:", "http:", 1) + "/x/id", strings.Replace(master.URL, "://", "://user@", 1) + "/x/test"} {
		fetch(raw, 3)
	}
	fetch(master.URL+"/api/user/device-subscribe?device_token=manual", 0)
	if _, err := os.Stat(filepath.Join(dir, "subscription-devices")); !os.IsNotExist(err) {
		t.Fatal("manual or unrelated request minted identity")
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); fetch(master.URL+"/x/redirect", 0) }()
	}
	wg.Wait()
	fetch(master.URL+"/x/untrusted", 22)
	fetch(master.URL+"/x/rejected", 22)
	if hits.Load() != 0 {
		t.Fatal("redirect crossed origin")
	}
	files, err := os.ReadDir(filepath.Join(dir, "subscription-devices"))
	if err != nil || len(files) != 1 {
		t.Fatal("identity not persistent")
	}
	fi, _ := files[0].Info()
	if fi.Mode().Perm() != 0600 {
		t.Fatal("identity accessible to other users")
	}
	path := filepath.Join(dir, "subscription-devices", fi.Name())
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	fetch(master.URL+"/x/retry", 1)
}
func TestDeviceCanonicalOrigin(t *testing.T) {
	parse := func(v string) string {
		u, e := url.Parse(v)
		if e != nil {
			t.Fatal(e)
		}
		return subscriptionOrigin(u)
	}
	if parse("https://EXAMPLE.org") != parse("https://example.org:443") || parse("https://example.org") == parse("https://example.org:444") {
		t.Fatal("origin mismatch")
	}
}
