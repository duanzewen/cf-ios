package core

import (
	"github.com/gorilla/websocket"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadLimitedRejectsOversize(t *testing.T) {
	if _, err := readLimited(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("oversize must fail")
	}
	data, err := readLimited(strings.NewReader("1234"), 4)
	if err != nil || string(data) != "1234" {
		t.Fatalf("boundary: %q %v", data, err)
	}
}

func TestPrivateEngineAuthenticationAndSnapshot(t *testing.T) {
	dir := t.TempDir()
	page, err := staticFiles.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), append(page, []byte("<!-- aide-asset-test -->")...), 0600); err != nil {
		t.Fatal(err)
	}
	address, err := Start(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(address)
	origin := "http://" + parsed.Host
	client := &http.Client{CheckRedirect: func(r *http.Request, v []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(origin + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("unauthenticated status %d", response.StatusCode)
	}
	response, err = client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 303 {
		t.Fatalf("bootstrap status %d", response.StatusCode)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("session cookie restrictions")
	}
	request, _ := http.NewRequest("GET", origin+"/", nil)
	request.AddCookie(cookies[0])
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(body), "mobile_snapshot") || !strings.Contains(string(body), "aide-asset-test") {
		t.Fatal("UI must load with session")
	}
	headers := http.Header{"Origin": []string{"https://attacker.example"}, "Cookie": []string{cookies[0].String()}}
	wsURL := "ws://" + parsed.Host + "/ws"
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, headers)
	if conn != nil {
		conn.Close()
		t.Fatal("cross-origin WebSocket accepted")
	}
	if err == nil || response.StatusCode != 403 {
		t.Fatal("cross-origin WebSocket must fail")
	}
	headers.Set("Origin", origin)
	conn, _, err = websocket.DefaultDialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var message struct {
		Type string
		Data struct {
			Results []ScanResult
			Running bool
		}
	}
	if err := conn.ReadJSON(&message); err != nil {
		t.Fatal(err)
	}
	if message.Type != "mobile_snapshot" || message.Data.Running {
		t.Fatalf("unexpected snapshot %#v", message)
	}
	again, err := Start(t.TempDir(), true)
	if err != nil || again != address {
		t.Fatal("engine start must be idempotent")
	}
}
