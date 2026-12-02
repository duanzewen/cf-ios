package core

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

//go:embed ips-v4.txt ips-v6.txt locations.json
var bundledData embed.FS

var runtimeMu sync.Mutex
var mobileMode bool
var activeWS *websocket.Conn // wsMutex protects connection and snapshot.
var serverURL string
var speedRunning int32
var speedLimit int32 = 1
var lastProgress any
var speedResults = make(map[string]map[string]string)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errors.New("资源超过大小限制")
	}
	return data, err
}

// Start starts one private local engine; calling again returns the same session.
func Start(dir string, mobile bool) (string, error) {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	if serverURL != "" {
		return serverURL, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	dataDir = dir
	mobileMode = mobile
	for _, name := range []string{"ips-v4.txt", "ips-v6.txt", "locations.json"} {
		if _, err := os.Stat(dataPath(name)); os.IsNotExist(err) {
			data, err := bundledData.ReadFile(name)
			if err != nil {
				return "", err
			}
			if err := os.WriteFile(dataPath(name), data, 0600); err != nil {
				return "", err
			}
		}
	}
	initLocations()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		listener.Close()
		return "", err
	}
	token := hex.EncodeToString(secret)
	origin := "http://" + listener.Addr().String()
	upgrader.CheckOrigin = func(r *http.Request) bool { return r.Header.Get("Origin") == origin }
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// A short-lived bootstrap capability becomes an HttpOnly session cookie.
		if r.URL.Query().Get("token") == token {
			http.SetCookie(w, &http.Cookie{Name: "cf_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		data, err := staticFiles.ReadFile("index.html")
		if mobileMode {
			if page, readErr := os.ReadFile(dataPath("index.html")); readErr == nil {
				data, err = page, nil
			}
		}
		if err != nil {
			http.Error(w, "界面加载失败", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://flagcdn.com; connect-src 'self' ws://"+listener.Addr().String()+"; frame-src 'none'; object-src 'none'; base-uri 'none'")
		w.Write(data)
	})
	mux.HandleFunc("/ws", handleWebSocket)
	mux.HandleFunc("/api/myip", handleMyIP)
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, Status())
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != listener.Addr().String() {
			http.Error(w, "无效来源", 403)
			return
		}
		cookie, err := r.Cookie("cf_session")
		candidate := r.URL.Query().Get("token")
		if candidate == "" && err == nil {
			candidate = cookie.Value
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) != 1 {
			http.Error(w, "无效会话", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	serverURL = origin + "/?token=" + url.QueryEscape(token)
	go srv.Serve(listener)
	return serverURL, nil
}

func clearMobileSnapshot() {
	wsMutex.Lock()
	lastProgress = nil
	speedResults = make(map[string]map[string]string)
	wsMutex.Unlock()
	scanMutex.Lock()
	scanResults = nil
	scanMutex.Unlock()
}

func rememberMobileMessage(kind string, data any) {
	if !mobileMode {
		return
	}
	if kind == "scan_progress" {
		lastProgress = data
	}
	if kind == "speed_test_result" {
		if result, ok := data.(map[string]string); ok {
			speedResults[result["ip"]+":"+result["port"]] = result
		}
	}
}

func attachMobileClient(ws *websocket.Conn) {
	wsMutex.Lock()
	defer wsMutex.Unlock()
	if activeWS != nil {
		activeWS.Close()
	}
	activeWS = ws
	scanMutex.Lock()
	results := append([]ScanResult{}, scanResults...)
	scanMutex.Unlock()
	taskMutex.Lock()
	running := isTaskRunning
	taskMutex.Unlock()
	ws.SetWriteDeadline(time.Now().Add(3 * time.Second))
	// One snapshot prevents live batches interleaving while the UI restores.
	ws.WriteJSON(map[string]any{"type": "mobile_snapshot", "data": map[string]any{
		"results": results, "running": running, "paused": scanCtrl.IsPaused(), "progress": lastProgress, "speeds": speedResults,
	}})
}

func Status() string {
	taskMutex.Lock()
	running := isTaskRunning
	taskMutex.Unlock()
	scanMutex.Lock()
	count := len(scanResults)
	scanMutex.Unlock()
	result, _ := json.Marshal(map[string]any{"running": running, "paused": scanCtrl.IsPaused(), "speedRunning": atomic.LoadInt32(&speedRunning), "count": count})
	return string(result)
}

func Abort() { atomic.StoreInt32(&scanAborted, 1); scanCtrl.Reset() }

func Desktop(dir string) error {
	address, err := Start(dir, false)
	if err != nil {
		return err
	}
	fmt.Println("Cloudflare 优选工具：", strings.Split(address, "/?")[0], "（首次打开请使用完整地址）", address)
	select {}
}
