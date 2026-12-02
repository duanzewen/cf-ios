package core

import (
	"bufio"
	"bytes"
	"context"
	corand "crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// ----------------------- 嵌入静态文件 -----------------------

//go:embed index.html
var staticFiles embed.FS

// ----------------------- 数据类型定义 -----------------------

// DataCenterInfo 数据中心信息
type DataCenterInfo struct {
	DataCenter string
	Region     string
	City       string
	IPCount    int
	MinLatency int // 毫秒
}

// ScanResult 扫描结果
type ScanResult struct {
	IP          string
	Port        int
	DataCenter  string
	Country     string
	CFType      string
	Region      string
	City        string
	LatencyStr  string
	TCPDuration time.Duration
	ASN         string
	ASOrg       string
	ExitIP      string // VLESS 隧道出口 IP（/cdn-cgi/trace 的 ip=）
	ExitLoc     string // VLESS 隧道出口位置（/cdn-cgi/trace 的 loc=）
}

// TestResult 测试结果
type TestResult struct {
	IP         string
	Port       int
	MinLatency time.Duration
	MaxLatency time.Duration
	AvgLatency time.Duration
	LossRate   float64
	Speed      string
}

// location 位置信息
type location struct {
	Iata   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	Cca2   string  `json:"cca2"`
	Region string  `json:"region"`
	City   string  `json:"city"`
}

type probeResult struct {
	Response   *http.Response
	TLS        bool
	DataCenter string
}

type speedTarget struct {
	Scheme string
	Domain string
	Path   string
}

type scanController struct {
	mu     sync.Mutex
	cond   *sync.Cond
	paused bool
}

func newScanController() *scanController {
	c := &scanController{}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *scanController) Pause() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused {
		return false
	}
	c.paused = true
	return true
}

func (c *scanController) Resume() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.paused {
		return false
	}
	c.paused = false
	c.cond.Broadcast()
	return true
}

func (c *scanController) Reset() {
	c.mu.Lock()
	c.paused = false
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *scanController) IsPaused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paused
}

// ----------------------- 全局变量 -----------------------

var (
	// 扫描结果存储
	scanResults []ScanResult
	scanMutex   sync.Mutex

	// 位置信息映射
	locationMap map[string]location
	locationMu  sync.RWMutex

	// WebSocket 升级器
	upgrader = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	// WebSocket 写入锁
	wsMutex sync.Mutex

	// 随机数生成器
	randomMu        sync.Mutex
	randomGenerator = rand.New(rand.NewSource(time.Now().UnixNano()))

	// 扫描控制
	scanCtrl = newScanController()

	// 全局任务锁
	taskMutex     sync.Mutex
	isTaskRunning bool

	// 运行参数
	httpPort     int
	dataDir      string
	speedTestURL string
	probeDomain  string // 延迟探测使用的优选域名（SNI/Host）
	probeUUID    string // 延迟探测路径使用的 UUID
	portPool     []int  // 扫描端口池（支持多端口/端口段）

	detailedTestMutex     sync.Mutex
	isDetailedTestRunning bool

	// 扫描中被丢弃的"假可用"IP 计数（有响应但非 Cloudflare）
	nonCFCount int64
	// VLESS 握手失败的 IP 计数
	vlessFailCount int64
	// 任务取消标志（暂停后换列表重新扫描时使用）
	scanAborted int32
	// 各阶段失败计数
	tcpFailCount int64
	tlsFailCount int64
	// 单 IP 测速并发信号量
	speedSem chan struct{}
)

func clampConc(v, def, max int) int {
	if v < 1 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

var (
	// WS 路径（VLESS 握手用）
	wsPath string
	// 是否启用 VLESS 握手验证（UUID 有效时启用）
	vlessGateEnabled bool
)

var cfDefaultTLSPorts = []int{443, 2053, 2083, 2087, 2096, 8443}

// parsePortPool 解析端口表达式："443"、"443,8488"、"5-999"、"443,2053-2096"、"0"(随机CF端口)
func parsePortPool(expr string) []int {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	if expr == "0" {
		return append([]int(nil), cfDefaultTLSPorts...)
	}
	seen := make(map[int]bool)
	var pool []int
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			pool = append(pool, p)
		}
	}
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if bounds := strings.SplitN(part, "-", 2); len(bounds) == 2 {
			lo, errLo := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, errHi := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if errLo == nil && errHi == nil && lo <= hi && hi-lo <= 65535 {
				for p := lo; p <= hi; p++ {
					add(p)
				}
				continue
			}
		}
		if p, err := strconv.Atoi(part); err == nil {
			add(p)
		}
	}
	return pool
}

// pickPort 为未指定端口的 IP 随机挑一个端口；端口池为空则用默认值
func pickPort(defaultPort int) int {
	if len(portPool) == 0 {
		return defaultPort
	}
	if len(portPool) == 1 {
		return portPool[0]
	}
	return portPool[nextRandomIntn(len(portPool))]
}

func dataPath(name string) string {
	if dataDir == "" {
		return name
	}
	return filepath.Join(dataDir, name)
}

func vlessTargetLimit(maxTargets int) int {
	return maxTargets
}

func tryStartDetailedTest() bool {
	detailedTestMutex.Lock()
	defer detailedTestMutex.Unlock()
	if isDetailedTestRunning {
		return false
	}
	isDetailedTestRunning = true
	return true
}

func finishDetailedTest() {
	detailedTestMutex.Lock()
	isDetailedTestRunning = false
	detailedTestMutex.Unlock()
}

// ----------------------- 主函数 -----------------------

// ----------------------- WebSocket 处理 -----------------------

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		fmt.Println("WebSocket 升级失败:", err)
		return
	}
	defer ws.Close()
	// 连接断开时唤醒暂停中的任务，避免 isTaskRunning 永久卡死
	defer func() {
		if !mobileMode {
			scanCtrl.Reset()
		}
		wsMutex.Lock()
		if activeWS == ws {
			activeWS = nil
		}
		wsMutex.Unlock()
	}()
	ws.SetReadLimit(8 << 20)
	if mobileMode {
		attachMobileClient(ws)
	}

	for {
		// 读取客户端消息
		_, msg, err := ws.ReadMessage()
		if err != nil {
			break
		}

		var request struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(msg, &request); err != nil {
			continue
		}

		// 根据消息类型分发任务
		switch request.Type {
		case "start_task":
			var params struct {
				IPType       int    `json:"ipType"`
				TcpConc      int    `json:"tcpConc"`
				TlsConc      int    `json:"tlsConc"`
				V2Conc       int    `json:"v2Conc"`
				SpeedConc    int    `json:"speedConc"`
				Port         int    `json:"port"`
				Ports        string `json:"ports"`
				MaxTargets   int    `json:"maxTargets"`
				Delay        int    `json:"delay"`
				SpeedURL     string `json:"speedUrl"`
				LocalContent string `json:"localContent"`
				Domain       string `json:"domain"`
				UUID         string `json:"uuid"`
				WSPath       string `json:"wsPath"`
				ConfirmVLESS bool   `json:"confirmVLESS"`
			}
			if err := json.Unmarshal(request.Data, &params); err != nil {
				sendWSMessage(ws, "error", "请求参数格式无效")
				continue
			}
			if params.SpeedURL == "" {
				sendWSMessage(ws, "error", "缺少测速 URL，请在网页中填写后再开始扫描")
				continue
			}
			if mobileMode {
				params.TcpConc = clampConc(params.TcpConc, 32, 128)
				params.TlsConc = clampConc(params.TlsConc, 16, 64)
				params.V2Conc = clampConc(params.V2Conc, 4, 16)
				params.SpeedConc = clampConc(params.SpeedConc, 1, 2)
				params.MaxTargets = clampConc(params.MaxTargets, 512, 10000)
				params.Delay = clampConc(params.Delay, 1000, 10000)
			}
			if params.ConfirmVLESS {
				if _, err := parseUUIDBytes(strings.TrimSpace(params.UUID)); err != nil {
					sendWSMessage(ws, "error", "VLESS 验证需要有效的 UUID")
					continue
				}
				params.MaxTargets = vlessTargetLimit(params.MaxTargets)
			}
			taskMutex.Lock()
			if isTaskRunning {
				taskMutex.Unlock()
				sendWSMessage(ws, "test_busy", "已有任务正在运行")
				continue
			}
			isTaskRunning = true
			taskMutex.Unlock()
			atomic.StoreInt32(&scanAborted, 0)
			clearMobileSnapshot()
			scanCtrl.Reset()
			atomic.StoreInt32(&speedLimit, int32(clampConc(params.SpeedConc, 1, 2)))
			probeDomain = params.Domain
			vlessGateEnabled = params.ConfirmVLESS
			probeUUID, wsPath = "", ""
			if vlessGateEnabled {
				probeUUID, wsPath = strings.TrimSpace(params.UUID), params.WSPath
			}
			portPool = parsePortPool(params.Ports)
			if portPool == nil && params.Port >= 1 && params.Port <= 65535 {
				portPool = []int{params.Port}
			}
			defaultPort := params.Port
			if len(portPool) > 0 {
				defaultPort = portPool[0]
			} else if defaultPort < 1 || defaultPort > 65535 {
				defaultPort = 443
			}
			go runUnifiedTask(ws, params.IPType,
				clampConc(params.TcpConc, 100, 500),
				clampConc(params.TlsConc, 50, 300),
				clampConc(params.V2Conc, 10, 100),
				clampConc(params.SpeedConc, 3, 20),
				defaultPort, params.MaxTargets, params.Delay, params.LocalContent)

		case "pause_task":
			taskMutex.Lock()
			running := isTaskRunning
			taskMutex.Unlock()
			if !running {
				sendWSMessage(ws, "task_idle", map[string]bool{"idle": true})
				sendWSMessage(ws, "log", "当前没有正在运行的扫描任务")
				continue
			}
			if scanCtrl.Pause() {
				sendCurrentScanSummary(ws, true)
			} else {
				sendWSMessage(ws, "log", "扫描已处于暂停状态")
			}

		case "resume_task":
			taskMutex.Lock()
			running := isTaskRunning
			taskMutex.Unlock()
			if !running {
				sendWSMessage(ws, "task_idle", map[string]bool{"idle": true})
				sendWSMessage(ws, "log", "当前没有正在运行的扫描任务")
				continue
			}
			if scanCtrl.Resume() {
				sendWSMessage(ws, "log", "继续扫描中...")
			} else {
				sendWSMessage(ws, "log", "当前没有处于暂停状态的扫描任务")
			}

		case "compact_ipv4":
			go compactIPv4Library(ws)

		case "reset_resources":
			go resetResources(ws)

		case "start_test":
			var params struct {
				DC    string `json:"dc"`
				Port  int    `json:"port"`
				Delay int    `json:"delay"`
			}
			if err := json.Unmarshal(request.Data, &params); err != nil {
				sendWSMessage(ws, "error", "请求参数格式无效")
				continue
			}
			go runDetailedTest(ws, params.DC, params.Port, params.Delay)

		case "start_speed_test":
			var params struct {
				IP       string `json:"ip"`
				Port     int    `json:"port"`
				SpeedURL string `json:"speedUrl"`
			}
			if err := json.Unmarshal(request.Data, &params); err != nil {
				sendWSMessage(ws, "error", "请求参数格式无效")
				continue
			}
			if params.SpeedURL == "" {
				sendWSMessage(ws, "speed_test_result", map[string]string{
					"ip":    params.IP,
					"speed": "缺少测速 URL",
				})
				sendWSMessage(ws, "log", "测速失败: 未提供测速 URL")
				continue
			}
			if net.ParseIP(params.IP) == nil || params.Port < 1 || params.Port > 65535 {
				sendWSMessage(ws, "error", "测速 IP 或端口无效")
				continue
			}
			taskMutex.Lock()
			busy := isTaskRunning && !scanCtrl.IsPaused()
			taskMutex.Unlock()
			if busy {
				sendWSMessage(ws, "speed_test_result", map[string]string{"ip": params.IP, "port": strconv.Itoa(params.Port), "speed": "请先暂停扫描"})
				continue
			}
			go runSpeedTest(ws, params.IP, params.Port, params.SpeedURL)

		case "abort_task":
			taskMutex.Lock()
			running := isTaskRunning
			taskMutex.Unlock()
			if !running {
				sendWSMessage(ws, "task_aborted", map[string]bool{"aborted": true})
				continue
			}
			atomic.StoreInt32(&scanAborted, 1)
			scanCtrl.Reset()
			sendWSMessage(ws, "log", "正在取消当前任务...")

		case "load_library":
			var params struct {
				Library string `json:"library"`
				ASN     string `json:"asn"`
			}
			if err := json.Unmarshal(request.Data, &params); err != nil {
				sendWSMessage(ws, "error", "请求参数格式无效")
				continue
			}
			go loadIPLibrary(ws, params.Library, params.ASN)
		}
	}
}

func sendWSMessage(ws *websocket.Conn, msgType string, data any) {
	wsMutex.Lock()
	defer wsMutex.Unlock()
	rememberMobileMessage(msgType, data)
	if mobileMode {
		ws = activeWS
	}
	if ws == nil {
		return
	}
	ws.SetWriteDeadline(time.Now().Add(3 * time.Second))
	ws.WriteJSON(map[string]any{"type": msgType, "data": data})
}

// ----------------------- IP 库 -----------------------

// loadIPLibrary 按选择载入 IP 库：CF 官方 v4/v6 或自定义 AS 号的网段列表
func loadIPLibrary(ws *websocket.Conn, library, asn string) {
	var content string
	switch library {
	case "cf_v4", "cf_v6":
		filename, apiURL := dataPath("ips-v4.txt"), "https://www.baipiao.eu.org/cloudflare/ips-v4"
		if library == "cf_v6" {
			filename, apiURL = dataPath("ips-v6.txt"), "https://www.baipiao.eu.org/cloudflare/ips-v6"
		}
		name := "CF 官方列表 v4"
		if library == "cf_v6" {
			name = "CF 官方列表 v6"
		}
		sendWSMessage(ws, "log", fmt.Sprintf("正在载入 %s ...", name))
		if _, err := os.Stat(filename); os.IsNotExist(err) {
			var err error
			content, err = getURLContent(apiURL)
			if err != nil {
				sendWSMessage(ws, "error", "下载 IP 库失败: "+err.Error())
				return
			}
			if err := saveToFile(filename, content); err != nil {
				sendWSMessage(ws, "log", "警告: 保存IP文件失败: "+err.Error())
			}
		} else {
			var err error
			content, err = getFileContent(filename)
			if err != nil {
				sendWSMessage(ws, "error", "读取 IP 库失败: "+err.Error())
				return
			}
		}
	case "url":
		if !strings.HasPrefix(asn, "http://") && !strings.HasPrefix(asn, "https://") {
			sendWSMessage(ws, "error", "URL 必须以 http:// 或 https:// 开头")
			return
		}
		sendWSMessage(ws, "log", "正在从 URL 载入 IP 列表 ...")
		var err error
		content, err = getURLContent(asn)
		if err != nil {
			sendWSMessage(ws, "error", "下载 IP 列表失败: "+err.Error())
			return
		}
	case "as":
		asnNum := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
		if !isDecimal(asnNum) {
			sendWSMessage(ws, "error", "请输入有效的 AS 号（纯数字，如 3258）")
			return
		}
		sendWSMessage(ws, "log", fmt.Sprintf("正在载入 AS%s 网段列表 ...", asnNum))
		var err error
		content, err = fetchASPrefixes(asnNum)
		if err != nil {
			sendWSMessage(ws, "error", "获取 AS"+asnNum+" 网段失败: "+err.Error())
			return
		}
	default:
		sendWSMessage(ws, "error", "未知的 IP 库类型")
		return
	}

	sendWSMessage(ws, "ip_library", map[string]any{
		"content": content,
		"count":   countNonEmptyLines(content),
	})
}

func countNonEmptyLines(content string) int {
	count := 0
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

var (
	asPrefixCache   = make(map[string]string)
	asPrefixCacheMu sync.Mutex
)

// fetchASPrefixes 拉取指定 AS 宣告的全部网段（bgpview 优先，RIPEstat 兜底）
func fetchASPrefixes(asn string) (string, error) {
	asPrefixCacheMu.Lock()
	if cached, ok := asPrefixCache[asn]; ok {
		asPrefixCacheMu.Unlock()
		return cached, nil
	}
	asPrefixCacheMu.Unlock()

	// 优先 bgp.tools（更新最快、包含精细打散的 CIDR），RIPEstat 兜底
	prefixes, source, err := bgpToolsPrefixes(asn)
	if err != nil {
		prefixes, err = ripestatPrefixes(asn)
		source = "RIPEstat"
		if err != nil {
			prefixes, err = bgpviewPrefixes(asn)
			source = "bgpview"
			if err != nil {
				return "", err
			}
		}
	}
	if len(prefixes) == 0 {
		return "", fmt.Errorf("AS%s 没有宣告任何网段", asn)
	}
	content := fmt.Sprintf("# source: %s\n", source) + strings.Join(prefixes, "\n") + "\n"
	asPrefixCacheMu.Lock()
	asPrefixCache[asn] = content
	asPrefixCacheMu.Unlock()
	return content, nil
}

// bgpToolsPrefixes 通过 bgp.tools API 拉取 AS 宣告的全部网段
// （文档要求标识性 User-Agent；轻量使用无需 API Key）
func bgpToolsPrefixes(asn string) ([]string, string, error) {
	type bgpToolsResp struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
			Type   string `json:"type"`
		} `json:"prefixes"`
	}
	endpoint := "https://api.bgp.tools/prefixes/AS" + asn
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, "", err
	}
	// bgp.tools 要求可识别的 UA，便于失控时联系；纯脚本默认 UA 会被拒绝
	req.Header.Set("User-Agent", "cf-ip-optimizer/1.0 (local CF scan tool; contact via github issues)")
	resp, err := bgpToolsClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("bgp.tools HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:minInt2(len(body), 120)])))
	}
	var parsed bgpToolsResp
	if json.Unmarshal(body, &parsed) != nil {
		return nil, "", fmt.Errorf("bgp.tools 响应解析失败")
	}
	var prefixes []string
	for _, p := range parsed.Prefixes {
		if _, _, err := net.ParseCIDR(p.Prefix); err == nil {
			prefixes = append(prefixes, p.Prefix)
		}
	}
	if len(prefixes) == 0 {
		return nil, "", fmt.Errorf("bgp.tools 未返回任何网段")
	}
	return prefixes, "bgp.tools", nil
}

var bgpToolsClient = &http.Client{Timeout: 15 * time.Second}

func minInt2(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func bgpviewPrefixes(asn string) ([]string, error) {
	type bgpviewResp struct {
		Status string `json:"status"`
		Data   struct {
			V4 []struct {
				Prefix string `json:"prefix"`
			} `json:"ipv4_prefixes"`
			V6 []struct {
				Prefix string `json:"prefix"`
			} `json:"ipv6_prefixes"`
		} `json:"data"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.bgpview.io/asn/"+asn+"/prefixes", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var parsed bgpviewResp
	if json.Unmarshal(body, &parsed) != nil || parsed.Status != "ok" {
		return nil, fmt.Errorf("bgpview 响应异常")
	}
	var prefixes []string
	for _, p := range parsed.Data.V4 {
		prefixes = append(prefixes, p.Prefix)
	}
	for _, p := range parsed.Data.V6 {
		prefixes = append(prefixes, p.Prefix)
	}
	return prefixes, nil
}

func ripestatPrefixes(asn string) ([]string, error) {
	type ripeResp struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS"+asn, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var parsed ripeResp
	if json.Unmarshal(body, &parsed) != nil {
		return nil, fmt.Errorf("RIPEstat 响应异常")
	}
	var prefixes []string
	for _, p := range parsed.Data.Prefixes {
		if p.Prefix != "" {
			prefixes = append(prefixes, p.Prefix)
		}
	}
	return prefixes, nil
}

// ----------------------- VLESS WebSocket 握手验证 -----------------------

// parseUUIDBytes 校验并解析 UUID 为 16 字节
func parseUUIDBytes(uuidStr string) ([]byte, error) {
	hexStr := strings.ReplaceAll(strings.TrimSpace(uuidStr), "-", "")
	if len(hexStr) != 32 {
		return nil, fmt.Errorf("UUID 长度无效")
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// wsFrame 构造 WebSocket 帧（客户端帧自动掩码）
func wsFrame(opcode byte, payload []byte, mask bool) []byte {
	out := []byte{0x80 | opcode}
	n := len(payload)
	if n < 126 {
		out = append(out, byte(n))
	} else if n <= 0xffff {
		out = append(out, 126, byte(n>>8), byte(n))
	} else {
		out = append(out, 127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if mask {
		out[1] |= 0x80
		key := make([]byte, 4)
		rand.Read(key)
		out = append(out, key...)
		masked := make([]byte, n)
		for i, b := range payload {
			masked[i] = b ^ key[i%4]
		}
		out = append(out, masked...)
	} else {
		out = append(out, payload...)
	}
	return out
}

func wsReadFrameLen(reader *bufio.Reader, first byte) (int64, error) {
	ln := int64(first & 0x7f)
	if ln == 126 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(reader, ext); err != nil {
			return 0, err
		}
		ln = int64(ext[0])<<8 | int64(ext[1])
	} else if ln == 127 {
		ext := make([]byte, 8)
		if _, err := io.ReadFull(reader, ext); err != nil {
			return 0, err
		}
		ln = 0
		for _, b := range ext {
			ln = ln<<8 | int64(b)
		}
	}
	if ln < 0 || ln > 4<<20 {
		return 0, fmt.Errorf("WS 帧过大")
	}
	return ln, nil
}

// vlessHandshake 对候选 IP 执行真实的 VLESS over WebSocket 握手：
// TCP → TLS(SNI=优选域名) → WS Upgrade(Host+Path) → 发送带 UUID 的 VLESS 头
// （隧道连接 www.cloudflare.com:80 拉取 trace，解析出口 IP/位置）→ 收到合法 VLESS 响应帧即握手成功
type exitInfo struct {
	IP  string
	Loc string
}

func vlessHandshake(ip string, port int) (exitInfo, error) {
	host := strings.TrimSpace(probeDomain)
	if host == "" {
		host = "speed.cloudflare.com"
	}
	path := strings.TrimSpace(wsPath)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	uuidBytes, err := parseUUIDBytes(probeUUID)
	if err != nil {
		return exitInfo{}, nil // UUID 无效时跳过验证（start_task 已提示）
	}

	scheme := "http"
	if isTLSPort(port) || !isHTTPPort(port) {
		scheme = "https"
	}

	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return exitInfo{}, err
	}
	defer conn.Close()
	if scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			return exitInfo{}, err
		}
		conn = tlsConn
	}
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReader(conn)

	// WebSocket Upgrade
	keyBytes := make([]byte, 16)
	corand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	req, err := http.NewRequest("GET", "http://"+host+path, nil)
	if err != nil {
		return exitInfo{}, err
	}
	req.Host = host
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", wsKey)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if err := req.Write(conn); err != nil {
		return exitInfo{}, err
	}
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return exitInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return exitInfo{}, fmt.Errorf("WS 升级被拒绝 (HTTP %d)", resp.StatusCode)
	}

	// VLESS 请求头：version(1) + UUID(16) + addonLen(1) + cmd(TCP) + port + domain + HTTP payload
	// 目标用 ip-api.com:80（自有服务器，纯 HTTP，返回出口 IP + 国家；
	// CF 自家的 trace/HTTP 端口已全部强制 HTTPS，speed.cloudflare.com 又会被 Worker 本地测速模式拦截）
	targetHost := "ip-api.com"
	var vless []byte
	vless = append(vless, 0x00)
	vless = append(vless, uuidBytes...)
	vless = append(vless, 0x00)
	vless = append(vless, 0x01)
	vless = append(vless, 0x00, 0x50)
	vless = append(vless, 0x02, byte(len(targetHost)))
	vless = append(vless, targetHost...)
	var crlf = string([]byte{13, 10})
	httpReq := "GET /json?fields=query,countryCode HTTP/1.1" + crlf +
		"Host: ip-api.com" + crlf +
		"User-Agent: Mozilla/5.0" + crlf +
		"Connection: close" + crlf + crlf
	payload := append(vless, httpReq...)
	if _, err := conn.Write(wsFrame(0x2, payload, true)); err != nil {
		return exitInfo{}, err
	}

	// 读取服务端帧，直到收到合法 VLESS 响应（version=0 且 addonLen=0）
	var acc []byte
	for {
		b0, err := reader.ReadByte()
		if err != nil {
			return exitInfo{}, fmt.Errorf("无 VLESS 响应")
		}
		b1, err := reader.ReadByte()
		if err != nil {
			return exitInfo{}, fmt.Errorf("无 VLESS 响应")
		}
		opcode := b0 & 0x0f
		ln, err := wsReadFrameLen(reader, b1)
		if err != nil {
			return exitInfo{}, err
		}
		if b1&0x80 != 0 && ln > 0 {
			if _, err := io.CopyN(io.Discard, reader, int64(4+ln)); err != nil {
				return exitInfo{}, err
			}
			continue
		}
		framePayload := make([]byte, ln)
		if ln > 0 {
			if _, err := io.ReadFull(reader, framePayload); err != nil {
				return exitInfo{}, err
			}
		}
		switch opcode {
		case 0x8:
			return exitInfo{}, fmt.Errorf("连接被关闭（UUID 或 WS 路径无效）")
		case 0x9:
			if _, err := conn.Write(wsFrame(0xA, framePayload, true)); err != nil {
				return exitInfo{}, err
			}
		case 0x1, 0x2:
			acc = append(acc, framePayload...)
			if len(acc) >= 2 {
				if acc[0] != 0x00 || acc[1] != 0x00 {
					return exitInfo{}, fmt.Errorf("VLESS 响应异常")
				}
				// VLESS 握手成功；继续读取隧道内的 HTTP 响应，解析出口 IP
				info := exitInfo{}
				deadline := time.Now().Add(4 * time.Second)
				conn.SetReadDeadline(deadline)
				var exitBuf []byte
				exitBuf = append(exitBuf, acc[2:]...)
				for {
					if parseExitHTTP(exitBuf, &info) {
						return info, nil
					}
					if time.Now().After(deadline) || len(exitBuf) > 64<<10 {
						return info, nil // 拿不到完整响应也算握手成功
					}
					fb0, err := reader.ReadByte()
					if err != nil {
						return info, nil
					}
					fb1, err := reader.ReadByte()
					if err != nil {
						return info, nil
					}
					fop := fb0 & 0x0f
					fln, err := wsReadFrameLen(reader, fb1)
					if err != nil {
						return info, nil
					}
					if fb1&0x80 != 0 && fln > 0 { // 掩码帧（服务端一般不掩码）
						if _, err := io.CopyN(io.Discard, reader, int64(4+fln)); err != nil {
							return info, nil
						}
						continue
					}
					fp := make([]byte, fln)
					if fln > 0 {
						if _, err := io.ReadFull(reader, fp); err != nil {
							return info, nil
						}
					}
					if fop == 0x8 {
						return info, nil
					}
					exitBuf = append(exitBuf, fp...)
				}
			}
		}
	}
}

// parseExitHTTP 从隧道内的 HTTP 响应中解析出口信息
// ip-api.com 返回：{"query":"出口IP","countryCode":"JP",...}
func parseExitHTTP(body []byte, info *exitInfo) bool {
	sep := []byte{13, 10, 13, 10}
	idx := bytes.Index(body, sep)
	if idx < 0 {
		return false
	}
	text := string(body[idx+len(sep):])
	if q := strings.Index(text, `"query":"`); q >= 0 {
		rest := text[q+len(`"query":"`):]
		if j := strings.Index(rest, `"`); j > 0 {
			if ip := net.ParseIP(rest[:j]); ip != nil {
				info.IP = ip.String()
			}
		}
	}
	if c := strings.Index(text, `"countryCode":"`); c >= 0 {
		rest := text[c+len(`"countryCode":"`):]
		if j := strings.Index(rest, `"`); j > 0 {
			info.Loc = strings.ToUpper(rest[:j])
		}
	}
	return info.IP != ""
}

// ----------------------- 本机公网 IP / 运营商 -----------------------

type myIPCacheEntry struct {
	ip string
	at time.Time
}

var (
	myIPCacheMu sync.Mutex
	myIPCache   = map[string]myIPCacheEntry{}
	ipInfoCache = map[string]ipInfoEntry{}
)

type ipInfoEntry struct {
	country string
	org     string
	at      time.Time
}

func handleMyIP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	family := r.URL.Query().Get("family")
	if family != "4" && family != "6" {
		family = "4"
	}

	ip := detectPublicIP(family)
	country, org := "", ""
	if ip != "" {
		country, org = lookupIPOrg(ip)
	}
	json.NewEncoder(w).Encode(map[string]string{
		"ip":      ip,
		"country": country,
		"org":     org,
		"carrier": detectCarrier(org),
	})
}

// detectPublicIP 多源探测本机公网 IP（服务端发起，不受浏览器 CORS 限制）
func detectPublicIP(family string) string {
	myIPCacheMu.Lock()
	if entry, ok := myIPCache[family]; ok && time.Since(entry.at) < time.Minute {
		myIPCacheMu.Unlock()
		return entry.ip
	}
	myIPCacheMu.Unlock()

	endpoints := []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://api-ipv4.ip.sb/ip",
		"https://www.cloudflare.com/cdn-cgi/trace",
	}
	if family == "6" {
		endpoints = []string{
			"https://api6.ipify.org",
			"https://ipv6.icanhazip.com",
			"https://api-ipv6.ip.sb/ip",
		}
	}

	for _, endpoint := range endpoints {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := dohClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		resp.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		text := strings.TrimSpace(string(body))
		if strings.HasPrefix(text, "ip=") {
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, "ip=") {
					text = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
					break
				}
			}
		}
		ip := net.ParseIP(text)
		if ip == nil {
			continue
		}
		if family == "4" && ip.To4() == nil {
			continue
		}
		if family == "6" && ip.To4() != nil {
			continue
		}
		myIPCacheMu.Lock()
		myIPCache[family] = myIPCacheEntry{ip: ip.String(), at: time.Now()}
		myIPCacheMu.Unlock()
		return ip.String()
	}
	return ""
}

// lookupIPOrg 查 IP 归属（ipinfo 优先，ip-api 兜底），返回 (国家代码, 组织名)
func lookupIPOrg(ip string) (string, string) {
	myIPCacheMu.Lock()
	if entry, ok := ipInfoCache[ip]; ok && time.Since(entry.at) < 10*time.Minute {
		myIPCacheMu.Unlock()
		return entry.country, entry.org
	}
	myIPCacheMu.Unlock()

	country, org := "", ""
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://ipinfo.io/"+ip+"/json", nil)
	if err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if resp, err := dohClient.Do(req); err == nil {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
			resp.Body.Close()
			if err == nil {
				var parsed struct {
					Country string `json:"country"`
					Org     string `json:"org"`
				}
				if json.Unmarshal(body, &parsed) == nil {
					country = strings.TrimSpace(parsed.Country)
					org = strings.TrimSpace(strings.ReplaceAll(parsed.Org, ",", " "))
				}
			}
		}
	}
	if org == "" {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		req2, err := http.NewRequestWithContext(ctx2, "GET", "http://ip-api.com/json/"+ip+"?fields=countryCode,isp", nil)
		if err == nil {
			if resp, err := dohClient.Do(req2); err == nil {
				body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
				resp.Body.Close()
				if err == nil {
					var parsed struct {
						CountryCode string `json:"countryCode"`
						Isp         string `json:"isp"`
					}
					if json.Unmarshal(body, &parsed) == nil {
						country = strings.TrimSpace(parsed.CountryCode)
						org = strings.TrimSpace(parsed.Isp)
					}
				}
			}
		}
	}

	myIPCacheMu.Lock()
	ipInfoCache[ip] = ipInfoEntry{country: country, org: org, at: time.Now()}
	myIPCacheMu.Unlock()
	return country, org
}

// detectCarrier 从组织名识别国内运营商
func detectCarrier(org string) string {
	lower := strings.ToLower(org)
	switch {
	case strings.Contains(lower, "china mobile") || strings.Contains(lower, "cmcc") || strings.Contains(lower, "cmi ") ||
		strings.Contains(org, "中国移动") || strings.Contains(org, "移动") || strings.Contains(lower, "tietong") || strings.Contains(org, "铁通"):
		return "移动"
	case strings.Contains(lower, "unicom") || strings.Contains(org, "中国联通") || strings.Contains(org, "联通"):
		return "联通"
	case strings.Contains(lower, "china telecom") || strings.Contains(lower, "chinanet") || strings.Contains(org, "中国电信") ||
		strings.Contains(org, "电信") || strings.Contains(lower, "ctcloud"):
		return "电信"
	}
	return ""
}

// ----------------------- 核心逻辑 -----------------------

func initLocations() {
	initLocationsWithWS(nil)
}

func initLocationsWithWS(ws *websocket.Conn) {
	filename := dataPath("locations.json")
	url := "https://www.baipiao.eu.org/cloudflare/locations"
	var locations []location
	var body []byte
	var err error

	if _, err = os.Stat(filename); os.IsNotExist(err) {
		msg := fmt.Sprintf("本地 %s 不存在，正在下载 locations 数据...", filename)
		fmt.Println(msg)
		if ws != nil {
			sendWSMessage(ws, "log", msg)
		}
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Get(url)
		if err != nil {
			fmt.Println("获取位置信息失败:", err)
			return
		}
		defer resp.Body.Close()
		body, err = readLimited(resp.Body, 8<<20)
		if err != nil {
			fmt.Println("读取响应内容失败:", err)
			return
		}
		if err := saveToFile(filename, string(body)); err != nil {
			fmt.Println("保存位置信息文件失败:", err)
		} else {
			msg = fmt.Sprintf("locations 数据下载完成，已保存到 %s", filename)
			fmt.Println(msg)
			if ws != nil {
				sendWSMessage(ws, "log", msg)
			}
		}
	} else {
		msg := fmt.Sprintf("读取本地 %s 文件...", filename)
		fmt.Println(msg)
		if ws != nil {
			sendWSMessage(ws, "log", msg)
		}
		body, err = os.ReadFile(filename)
		if err != nil {
			fmt.Println("读取本地位置文件失败:", err)
			return
		}
	}

	if err := json.Unmarshal(body, &locations); err != nil {
		fmt.Println("解析位置信息JSON失败:", err)
		return
	}

	loadedMap := make(map[string]location)
	for _, loc := range locations {
		loadedMap[loc.Iata] = loc
	}

	locationMu.Lock()
	locationMap = loadedMap
	locationMu.Unlock()

	msg := fmt.Sprintf("已加载 %d 个数据中心位置信息", len(loadedMap))
	fmt.Println(msg)
	if ws != nil {
		sendWSMessage(ws, "log", msg)
	}
}

func buildDCListFromScanResults() []DataCenterInfo {
	scanMutex.Lock()
	defer scanMutex.Unlock()

	sort.Slice(scanResults, func(i, j int) bool {
		return scanResults[i].TCPDuration < scanResults[j].TCPDuration
	})

	dcMap := make(map[string]*DataCenterInfo)
	for _, res := range scanResults {
		if _, ok := dcMap[res.DataCenter]; !ok {
			dcMap[res.DataCenter] = &DataCenterInfo{
				DataCenter: res.DataCenter,
				Region:     res.Region,
				City:       res.City,
				IPCount:    0,
				MinLatency: 999999,
			}
		}
		info := dcMap[res.DataCenter]
		info.IPCount++
		lat, _ := strconv.Atoi(strings.TrimSuffix(res.LatencyStr, " ms"))
		if lat < info.MinLatency {
			info.MinLatency = lat
		}
	}

	var dcList []DataCenterInfo
	for _, info := range dcMap {
		dcList = append(dcList, *info)
	}
	sort.Slice(dcList, func(i, j int) bool {
		return dcList[i].MinLatency < dcList[j].MinLatency
	})

	return dcList
}

func sendCurrentScanSummary(ws *websocket.Conn, paused bool) {
	scanMutex.Lock()
	resultsCount := len(scanResults)
	scanMutex.Unlock()

	if paused {
		sendWSMessage(ws, "scan_paused", map[string]bool{"paused": true})
	}

	if resultsCount == 0 {
		if paused {
			// 暂停时还没有有效结果：仅提示，不发 error（避免前端把暂停状态重置回空闲）
			sendWSMessage(ws, "log", "已暂停扫描，当前还没有扫描到有效 IP")
		}
		return
	}

	dcList := buildDCListFromScanResults()
	if paused {
		sendWSMessage(ws, "log", "扫描已暂停，已整理当前已扫描到的 IP")
	}
	sendWSMessage(ws, "scan_complete_wait_dc", dcList)
}

func compactIPv4Library(ws *websocket.Conn) {
	taskMutex.Lock()
	if isTaskRunning {
		taskMutex.Unlock()
		sendWSMessage(ws, "error", "已有任务正在运行，请等待完成后再试")
		return
	}
	isTaskRunning = true
	taskMutex.Unlock()
	defer func() {
		taskMutex.Lock()
		isTaskRunning = false
		taskMutex.Unlock()
	}()

	filename := dataPath("ips-v4.txt")
	apiURL := "https://www.baipiao.eu.org/cloudflare/ips-v4"
	var content string
	var err error

	if _, err = os.Stat(filename); os.IsNotExist(err) {
		sendWSMessage(ws, "log", fmt.Sprintf("本地 %s 不存在，正在下载...", filename))
		content, err = getURLContent(apiURL)
		if err != nil {
			sendWSMessage(ws, "error", "下载 IPv4 列表失败: "+err.Error())
			return
		}
	} else {
		sendWSMessage(ws, "log", fmt.Sprintf("读取本地 %s 文件...", filename))
		content, err = getFileContent(filename)
		if err != nil {
			sendWSMessage(ws, "error", "读取本地 IPv4 列表失败: "+err.Error())
			return
		}
	}

	ipList := parseIPList(content)
	if len(ipList) == 0 {
		sendWSMessage(ws, "error", "IPv4 地址库为空，无法精简")
		return
	}

	subnetStates := initSubnetStates(ipList)
	validSubnets := make(map[string]bool)
	emptyRounds := 0
	pass := 1
	maxThreads := 100

	for {
		toScan := getSubnetsToScan(subnetStates)
		if len(toScan) == 0 {
			break
		}

		ipsToTest := generateOneIPPerSubnet(toScan)
		totalToScan := len(ipsToTest)
		sendWSMessage(ws, "log", fmt.Sprintf("IPv4 精简第 %d 轮开始，本轮待测 %d 个子网", pass, totalToScan))
		sendWSMessage(ws, "compact_ipv4_progress", map[string]any{
			"pass":    pass,
			"current": 0,
			"total":   totalToScan,
			"found":   len(validSubnets),
			"status":  fmt.Sprintf("精简第 %d 轮", pass),
		})
		validIPs := scanLiteIPv4s(ws, ipsToTest, maxThreads, pass, len(validSubnets))

		if len(validIPs) == 0 {
			emptyRounds++
			sendWSMessage(ws, "log", fmt.Sprintf("第 %d 轮未发现有效 IPv4 子网", pass))
			if emptyRounds >= 2 {
				sendWSMessage(ws, "log", "连续 2 轮未发现有效 IPv4 子网，停止精简")
				break
			}
		} else {
			emptyRounds = 0
			sendWSMessage(ws, "log", fmt.Sprintf("第 %d 轮发现 %d 个有效 IPv4 子网", pass, len(validIPs)))
		}

		for _, ip := range validIPs {
			subnet := extractSubnet(ip)
			if subnet == "" {
				continue
			}
			subnetStates[subnet].found = true
			validSubnets[subnet] = true
		}
		sendWSMessage(ws, "log", fmt.Sprintf("第 %d 轮结束，累计保留 %d 个 IPv4 子网", pass, len(validSubnets)))
		pass++
	}

	sendWSMessage(ws, "compact_ipv4_progress", map[string]any{
		"pass":    pass - 1,
		"current": len(validSubnets),
		"total":   len(validSubnets),
		"found":   len(validSubnets),
		"status":  "精简完成",
	})

	if len(validSubnets) == 0 {
		sendWSMessage(ws, "error", "未发现可保留的有效 IPv4 子网")
		return
	}

	var subnets []string
	for subnet := range validSubnets {
		subnets = append(subnets, subnet)
	}
	sort.Slice(subnets, func(i, j int) bool {
		ip1 := strings.TrimSuffix(subnets[i], "/24")
		ip2 := strings.TrimSuffix(subnets[j], "/24")
		parts1 := strings.Split(ip1, ".")
		parts2 := strings.Split(ip2, ".")
		for k := range 4 {
			n1, _ := strconv.Atoi(parts1[k])
			n2, _ := strconv.Atoi(parts2[k])
			if n1 != n2 {
				return n1 < n2
			}
		}
		return false
	})

	compactContent := strings.Join(subnets, "\n") + "\n"
	if err := saveToFile(filename, compactContent); err != nil {
		sendWSMessage(ws, "error", "写入精简后的 IPv4 地址库失败: "+err.Error())
		return
	}

	sendWSMessage(ws, "compact_ipv4_done", map[string]any{
		"count": len(subnets),
		"file":  filename,
	})
	sendWSMessage(ws, "log", fmt.Sprintf("IPv4 地址库精简完成，已保留 %d 个 /24 子网并覆盖原文件", len(subnets)))
}

func resetResources(ws *websocket.Conn) {
	taskMutex.Lock()
	if isTaskRunning {
		taskMutex.Unlock()
		sendWSMessage(ws, "error", "已有任务正在运行，请等待完成后再试")
		return
	}
	isTaskRunning = true
	taskMutex.Unlock()
	defer func() {
		taskMutex.Lock()
		isTaskRunning = false
		taskMutex.Unlock()
	}()

	files := []string{
		dataPath("locations.json"),
		dataPath("ips-v4.txt"),
		dataPath("ips-v6.txt"),
	}

	deleted := make([]string, 0, len(files))
	for _, file := range files {
		if err := os.Remove(file); err != nil {
			if !os.IsNotExist(err) {
				sendWSMessage(ws, "error", fmt.Sprintf("删除资源文件失败: %s: %v", file, err))
				return
			}
			continue
		}
		deleted = append(deleted, filepath.Base(file))
	}

	locationMu.Lock()
	locationMap = nil
	locationMu.Unlock()
	sendWSMessage(ws, "reset_resources_done", map[string]any{
		"deleted": deleted,
	})
	sendWSMessage(ws, "log", "资源目录已重置，后续运行会重新联网下载 locations、IPv4、IPv6 数据")
}

func runUnifiedTask(ws *websocket.Conn, ipType int, tcpConc, tlsConc, v2Conc, speedConc, defaultPort, maxTargets, maxDelay int, localContent string) {

	defer func() {
		scanCtrl.Reset()
		taskMutex.Lock()
		isTaskRunning = false
		taskMutex.Unlock()
		if atomic.LoadInt32(&scanAborted) == 1 {
			sendWSMessage(ws, "task_aborted", map[string]bool{"aborted": true})
		}
	}()

	atomic.StoreInt64(&tcpFailCount, 0)
	atomic.StoreInt64(&tlsFailCount, 0)
	atomic.StoreInt64(&nonCFCount, 0)
	atomic.StoreInt64(&vlessFailCount, 0)
	sendWSMessage(ws, "log", "开始扫描任务...")

	// 确定文件名和URL
	var filename, apiURL string
	if ipType == 6 {
		filename = dataPath("ips-v6.txt")
		apiURL = "https://www.baipiao.eu.org/cloudflare/ips-v6"
	} else {
		filename = dataPath("ips-v4.txt")
		apiURL = "https://www.baipiao.eu.org/cloudflare/ips-v4"
	}

	var content string
	var err error

	if localContent != "" {
		content = localContent
		sendWSMessage(ws, "log", fmt.Sprintf("使用待选列表（%d 行）开始扫描...", countNonEmptyLines(content)))
	} else if _, err = os.Stat(filename); os.IsNotExist(err) {
		sendWSMessage(ws, "log", fmt.Sprintf("本地 %s 不存在，正在下载...", filename))
		content, err = getURLContent(apiURL)
		if err != nil {
			sendWSMessage(ws, "error", "下载 IP 列表失败: "+err.Error())
			return
		}
		// 保存到本地
		if err := saveToFile(filename, content); err != nil {
			sendWSMessage(ws, "log", "警告: 保存IP文件失败: "+err.Error())
		}
	} else {
		sendWSMessage(ws, "log", fmt.Sprintf("读取本地 %s 文件...", filename))
		content, err = getFileContent(filename)
		if err != nil {
			sendWSMessage(ws, "error", "读取本地 IP 列表失败: "+err.Error())
			return
		}
	}

	targets := parseIPTargets(content, defaultPort)

	// 拆分：精确 IP 直接保留；网段按待测数量生成随机 IP（一个网段可出多个）
	var exactTargets []ipTarget
	var subnetTargets []ipTarget
	for _, t := range targets {
		if strings.Contains(t.IP, "/") && net.ParseIP(strings.SplitN(t.IP, "/", 2)[0]) != nil {
			subnetTargets = append(subnetTargets, t)
			continue
		}
		if net.ParseIP(t.IP) != nil {
			exactTargets = append(exactTargets, t)
		}
	}

	// 打乱网段顺序，让抽样覆盖整个列表
	for i := len(subnetTargets) - 1; i > 0; i-- {
		j := nextRandomIntn(i + 1)
		subnetTargets[i], subnetTargets[j] = subnetTargets[j], subnetTargets[i]
	}

	expanded := make([]ipTarget, 0, len(exactTargets)+len(subnetTargets))
	seenIP := make(map[string]bool, len(exactTargets))
	for _, t := range exactTargets {
		// 同一 IP 允许多个端口（IP:端口 各自独立），仅对完全相同的 IP+端口去重
		key := t.IP + ":" + strconv.Itoa(t.Port)
		if !seenIP[key] {
			seenIP[key] = true
			expanded = append(expanded, t)
			if mobileMode && len(expanded) >= maxTargets {
				break
			}
		}
	}

	// 轮流从各网段生成随机 IP，直到凑满待测数量（0 = 每个网段取一个直到扫完）
	rounds := 1
	if maxTargets > 0 {
		rounds = 8192
	}
	for round := 0; round < rounds; round++ {
		added := 0
		for i := range subnetTargets {
			if maxTargets > 0 && len(expanded) >= maxTargets {
				break
			}
			t := subnetTargets[i]
			var got []ipTarget
			if base := net.ParseIP(strings.SplitN(t.IP, "/", 2)[0]); base != nil && base.To4() != nil {
				got = getRandomIPv4Targets([]ipTarget{t})
			} else {
				got = getRandomIPv6Targets([]ipTarget{t})
			}
			if len(got) > 0 && !seenIP[got[0].IP] {
				seenIP[got[0].IP] = true
				expanded = append(expanded, got[0])
				added++
			}
		}
		if maxTargets > 0 && len(expanded) >= maxTargets {
			break
		}
		if added == 0 {
			break // 所有网段的可用随机 IP 已取尽
		}
	}
	if vlessGateEnabled && len(expanded) > vlessTargetLimit(maxTargets) {
		expanded = expanded[:vlessTargetLimit(maxTargets)]
	}
	targets = expanded
	scanMutex.Lock()
	scanResults = []ScanResult{}
	scanMutex.Unlock()

	initLocationsWithWS(ws)

	probeHost := strings.TrimSpace(probeDomain)
	if probeHost == "" {
		probeHost = "speed.cloudflare.com"
	}
	mode := "本轮不做 VLESS 验证"
	if vlessGateEnabled {
		if maxTargets > 0 {
			mode = fmt.Sprintf("已确认 VLESS 验证，最多 %d 个目标", maxTargets)
		} else {
			mode = "已确认 VLESS 验证，目标数无限制"
		}
	}
	sendWSMessage(ws, "log", fmt.Sprintf("扫描 %d 个目标：TCP并发 %d → TLS并发 %d（探测域名 %s，超时 %d ms）；%s", len(targets), tcpConc, tlsConc, probeHost, maxDelay, mode))

	total := len(targets)
	var processed int64
	bumpProgress := func() {
		p := atomic.AddInt64(&processed, 1)
		if p%10 == 0 || p == int64(total) {
			sendWSMessage(ws, "scan_progress", map[string]int{
				"current": int(p),
				"total":   total,
			})
		}
	}

	// 批量发送扫描结果，避免逐条消息刷爆浏览器
	resultCh := make(chan ScanResult, v2Conc+16)
	collectorDone := make(chan struct{})
	go collectScanResults(ws, resultCh, collectorDone)

	pauseGate := func() bool {
		scanCtrl.mu.Lock()
		for scanCtrl.paused && atomic.LoadInt32(&scanAborted) == 0 {
			scanCtrl.cond.Wait()
		}
		scanCtrl.mu.Unlock()
		return atomic.LoadInt32(&scanAborted) == 1
	}

	type tcpCtx struct {
		target ipTarget
		conn   net.Conn
	}
	type tlsCtx struct {
		target  ipTarget
		latency time.Duration
		cfRay   string
	}

	tcpOut := make(chan *tcpCtx, tcpConc)
	tlsOut := make(chan *tlsCtx, tlsConc)

	var pipelineWG sync.WaitGroup
	pipelineWG.Add(3)

	// ---------- 阶段 1：TCP 拨号 ----------
	go func() {
		defer pipelineWG.Done()
		defer close(tcpOut)
		var st sync.WaitGroup
		sem := make(chan struct{}, tcpConc)
		for _, target := range targets {
			if pauseGate() {
				break
			}
			sem <- struct{}{}
			st.Add(1)
			go func(t ipTarget) {
				defer st.Done()
				defer func() { <-sem }()
				conn, err := (&net.Dialer{Timeout: 3 * time.Second}).Dial("tcp", net.JoinHostPort(t.IP, strconv.Itoa(t.Port)))
				if err != nil {
					atomic.AddInt64(&tcpFailCount, 1)
					bumpProgress()
					return
				}
				tcpOut <- &tcpCtx{target: t, conn: conn}
			}(target)
		}
		st.Wait()
	}()

	// ---------- 阶段 2：TLS SNI + HTTP 探测（延迟 + CF 验证 + 数据中心）----------
	go func() {
		defer pipelineWG.Done()
		defer close(tlsOut)
		var st sync.WaitGroup
		sem := make(chan struct{}, tlsConc)
		for pc := range tcpOut {
			if pauseGate() {
				bumpProgress()
				continue
			}
			sem <- struct{}{}
			st.Add(1)
			go func(pc *tcpCtx) {
				defer st.Done()
				defer func() { <-sem }()
				defer pc.conn.Close()
				if pauseGate() {
					bumpProgress()
					return
				}

				scheme := "http"
				if isTLSPort(pc.target.Port) || !isHTTPPort(pc.target.Port) {
					scheme = "https"
				}
				host := strings.TrimSpace(probeDomain)
				if host == "" {
					host = "speed.cloudflare.com"
				}
				uuidPath := "/"
				if u := strings.TrimSpace(probeUUID); u != "" {
					uuidPath = "/" + strings.TrimPrefix(u, "/")
				}

				if scheme == "https" {
					tlsConn := tls.Client(pc.conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
					tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
					if err := tlsConn.Handshake(); err != nil {
						atomic.AddInt64(&tlsFailCount, 1)
						bumpProgress()
						return
					}
					pc.conn = tlsConn
				}
				pc.conn.SetDeadline(time.Now().Add(6 * time.Second))

				// 3 次请求取最小 TTFB，避免单次抖动
				reader := bufio.NewReader(pc.conn)
				minTTFB := time.Duration(0)
				var firstResp *http.Response
				for i := 0; i < 3; i++ {
					req, err := http.NewRequest("GET", scheme+"://"+host+uuidPath, nil)
					if err != nil {
						break
					}
					req.Host = host
					req.Header.Set("User-Agent", "Mozilla/5.0")
					t0 := time.Now()
					if err := req.Write(pc.conn); err != nil {
						break
					}
					resp, err := http.ReadResponse(reader, req)
					if err != nil {
						break
					}
					lat := time.Since(t0)
					if i == 0 {
						firstResp = resp
					} else {
						io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
						resp.Body.Close()
					}
					if minTTFB == 0 || lat < minTTFB {
						minTTFB = lat
					}
				}
				if minTTFB == 0 || firstResp == nil {
					atomic.AddInt64(&tlsFailCount, 1)
					bumpProgress()
					return
				}
				io.Copy(io.Discard, io.LimitReader(firstResp.Body, 64<<10))
				firstResp.Body.Close()

				latency := minTTFB
				if maxDelay > 0 && latency > time.Duration(maxDelay)*time.Millisecond {
					bumpProgress()
					return
				}
				cfRay := strings.TrimSpace(firstResp.Header.Get("CF-RAY"))
				if cfRay == "" && !strings.EqualFold(firstResp.Header.Get("Server"), "cloudflare") {
					atomic.AddInt64(&nonCFCount, 1)
					bumpProgress()
					return
				}
				tlsOut <- &tlsCtx{target: pc.target, latency: latency, cfRay: cfRay}
			}(pc)
		}
		st.Wait()
	}()

	// ---------- 阶段 3：WS Upgrade + VLESS UUID 握手（真实 V2 可用性）----------
	go func() {
		defer pipelineWG.Done()
		var st sync.WaitGroup
		sem := make(chan struct{}, v2Conc)
		for tc := range tlsOut {
			if pauseGate() {
				bumpProgress()
				continue
			}
			sem <- struct{}{}
			st.Add(1)
			go func(tc *tlsCtx) {
				defer st.Done()
				defer func() { <-sem }()
				if pauseGate() {
					bumpProgress()
					return
				}
				exitIP, exitLoc := "", ""
				if vlessGateEnabled {
					exit, err := vlessHandshake(tc.target.IP, tc.target.Port)
					if err != nil {
						atomic.AddInt64(&vlessFailCount, 1)
						bumpProgress()
						return
					}
					exitIP = exit.IP
					if exitIP != "" {
						if country, _ := lookupIPOrg(exitIP); country != "" {
							exitLoc = country
						}
					}
				}

				t := tc.target
				dataCenter := t.DataCenter
				country := t.Country
				region := t.Region
				city := t.City
				if parts := strings.Split(tc.cfRay, "-"); len(parts) >= 2 {
					if candidate := strings.TrimSpace(parts[len(parts)-1]); candidate != "" {
						dataCenter = candidate
						locationMu.RLock()
						loc := locationMap[dataCenter]
						locationMu.RUnlock()
						if loc.Iata != "" {
							country = loc.Cca2
							region = loc.Region
							city = loc.City
						}
					}
				}
				// ASN/组织：优先用 IP 库自带信息（CloudflareST CSV），否则 DNS 查询
				asn, asnOrg := t.ASN, t.ASOrg
				if asn == "" && asnOrg == "" {
					asn, asnOrg = lookupASN(t.IP)
				}
				res := ScanResult{
					IP:          t.IP,
					Port:        t.Port,
					DataCenter:  dataCenter,
					Country:     country,
					CFType:      classifyCloudflareTarget(t.IP, nil),
					Region:      region,
					City:        city,
					LatencyStr:  fmt.Sprintf("%d ms", tc.latency.Milliseconds()),
					TCPDuration: tc.latency,
					ASN:         asn,
					ASOrg:       asnOrg,
					ExitIP:      exitIP,
					ExitLoc:     exitLoc,
				}
				scanMutex.Lock()
				scanResults = append(scanResults, res)
				scanMutex.Unlock()
				bumpProgress()
				resultCh <- res
			}(tc)
		}
		st.Wait()
	}()

	pipelineWG.Wait()
	close(resultCh)
	<-collectorDone

	// 若收尾时仍处于暂停状态，挂起等待恢复，保证"继续扫描"能接上
	scanCtrl.mu.Lock()
	for scanCtrl.paused && atomic.LoadInt32(&scanAborted) == 0 {
		scanCtrl.cond.Wait()
	}
	scanCtrl.mu.Unlock()

	if atomic.LoadInt32(&scanAborted) == 1 {
		sendWSMessage(ws, "log", "任务已取消")
		return
	}

	// ---------------- Bug Fix: 检查是否有结果 ----------------
	scanMutex.Lock()
	resultsCount := len(scanResults)
	scanMutex.Unlock()

	if resultsCount == 0 {
		msg := "扫描完成，但未发现任何有效IP。请检查网络状态或尝试更换IP类型/增加延迟阈值。"
		var stageNotes []string
		if d := atomic.LoadInt64(&tcpFailCount); d > 0 {
			stageNotes = append(stageNotes, fmt.Sprintf("TCP失败 %d", d))
		}
		if d := atomic.LoadInt64(&tlsFailCount); d > 0 {
			stageNotes = append(stageNotes, fmt.Sprintf("TLS/HTTP失败 %d", d))
		}
		if d := atomic.LoadInt64(&nonCFCount); d > 0 {
			stageNotes = append(stageNotes, fmt.Sprintf("非Cloudflare %d", d))
		}
		if vlessGateEnabled {
			if d := atomic.LoadInt64(&vlessFailCount); d > 0 {
				stageNotes = append(stageNotes, fmt.Sprintf("VLESS握手失败 %d", d))
			}
		}
		if len(stageNotes) > 0 {
			msg += "各阶段过滤：" + strings.Join(stageNotes, " · ")
		}
		sendWSMessage(ws, "error", msg)
		return
	}
	// ------------------------------------------------------

	var stageNotes []string
	if dropped := atomic.LoadInt64(&tcpFailCount); dropped > 0 {
		stageNotes = append(stageNotes, fmt.Sprintf("TCP失败 %d", dropped))
	}
	if dropped := atomic.LoadInt64(&tlsFailCount); dropped > 0 {
		stageNotes = append(stageNotes, fmt.Sprintf("TLS/HTTP失败 %d", dropped))
	}
	if dropped := atomic.LoadInt64(&nonCFCount); dropped > 0 {
		stageNotes = append(stageNotes, fmt.Sprintf("非Cloudflare %d", dropped))
	}
	if vlessGateEnabled {
		if failed := atomic.LoadInt64(&vlessFailCount); failed > 0 {
			stageNotes = append(stageNotes, fmt.Sprintf("VLESS握手失败 %d", failed))
		}
	}
	if len(stageNotes) > 0 {
		sendWSMessage(ws, "log", "各阶段过滤："+strings.Join(stageNotes, " · "))
	}
	if vlessGateEnabled {
		sendWSMessage(ws, "log", "扫描完成，所有结果均已通过 VLESS 握手验证（真实 V2 可用）")
	} else {
		sendWSMessage(ws, "log", "扫描完成；结果是候选，未验证 VLESS 可用性")
	}
	sendCurrentScanSummary(ws, false)
}

// collectScanResults 将扫描结果攒批后发送，避免海量单条消息拖垮浏览器
func collectScanResults(ws *websocket.Conn, ch <-chan ScanResult, done chan<- struct{}) {
	defer close(done)
	batch := make([]ScanResult, 0, 256)
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		sendWSMessage(ws, "scan_result_batch", batch)
		batch = make([]ScanResult, 0, 256)
	}

	for {
		select {
		case res, ok := <-ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, res)
			if len(batch) >= 400 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// ----------------------- ASN 归属解析 -----------------------

type asnInfo struct {
	ASN string
	Org string
}

// asnCache 按网段缓存（IPv4 按 /24，IPv6 按 /64），减少重复查询
var asnCache sync.Map

type asnCacheEntry struct {
	info asnInfo
	at   time.Time
}

func lookupASN(ip string) (string, string) {
	key := asnCacheKey(ip)
	if key == "" {
		return "", ""
	}
	if cached, ok := asnCache.Load(key); ok {
		entry := cached.(asnCacheEntry)
		// 查询失败的条目短 TTL，稍后重试；成功的长期缓存
		if entry.info.ASN != "" || time.Since(entry.at) < 45*time.Second {
			return entry.info.ASN, entry.info.Org
		}
	}
	info := queryASNOnline(ip)
	asnCache.Store(key, asnCacheEntry{info: info, at: time.Now()})
	return info.ASN, info.Org
}

// queryASNOnline 多级回退：系统 DNS TXT → DoH(Cloudflare/Google) → ipinfo → ip-api
func queryASNOnline(ip string) asnInfo {
	query := cymruQueryName(ip)
	if query != "" {
		if info := cymruViaSystemDNS(query); info.ASN != "" {
			return enrichASOrg(ip, info)
		}
		if info := cymruViaDoH(query); info.ASN != "" {
			return enrichASOrg(ip, info)
		}
	}
	if info := httpASOrg(ip); info.ASN != "" {
		return info
	}
	return asnInfo{}
}

// enrichASOrg Cymru 部分记录缺少组织名（只有 ASxxx 回退值），用 HTTP 源补全
func enrichASOrg(ip string, info asnInfo) asnInfo {
	if info.Org != "" && !strings.HasPrefix(info.Org, "AS") {
		return info
	}
	if httpInfo := httpASOrg(ip); httpInfo.ASN != "" {
		return httpInfo
	}
	return info
}

func cymruViaSystemDNS(query string) asnInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	txts, err := (&net.Resolver{}).LookupTXT(ctx, query)
	if err != nil || len(txts) == 0 {
		return asnInfo{}
	}
	return parseCymruTXT(txts[0])
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

var dohClient = &http.Client{Timeout: 3 * time.Second}

func cymruViaDoH(query string) asnInfo {
	endpoints := []string{
		"https://cloudflare-dns.com/dns-query?name=" + url.QueryEscape(query) + "&type=TXT",
		"https://dns.google/resolve?name=" + url.QueryEscape(query) + "&type=TXT",
	}
	for _, endpoint := range endpoints {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, err := readLimited(resp.Body, 8<<20)
		resp.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		var dr dohResponse
		if json.Unmarshal(body, &dr) != nil || dr.Status != 0 {
			continue
		}
		for _, answer := range dr.Answer {
			if answer.Type != 16 {
				continue
			}
			info := parseCymruTXT(strings.Trim(answer.Data, `"`))
			if info.ASN != "" {
				return info
			}
		}
	}
	return asnInfo{}
}

// parseASOrgString 解析 ipinfo/ip-api 返回的 "AS3258 xTom Japan Corporation" 形式
func parseASOrgString(value string) asnInfo {
	fields := strings.SplitN(strings.TrimSpace(value), " ", 2)
	if len(fields) == 0 {
		return asnInfo{}
	}
	asn := strings.TrimPrefix(strings.ToUpper(fields[0]), "AS")
	if !isDecimal(asn) {
		return asnInfo{}
	}
	org := ""
	if len(fields) > 1 {
		org = strings.TrimSpace(fields[1])
	}
	if org == "" {
		org = "AS" + asn
	}
	return asnInfo{ASN: asn, Org: org}
}

func httpASOrg(ip string) asnInfo {
	type orgResponse struct {
		Org string `json:"org"`
		As  string `json:"as"`
	}
	endpoints := []string{
		"https://ipinfo.io/" + ip + "/json",
		"http://ip-api.com/json/" + ip + "?fields=as",
	}
	for _, endpoint := range endpoints {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := dohClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		var dr orgResponse
		if json.Unmarshal(body, &dr) != nil {
			continue
		}
		if info := parseASOrgString(dr.Org); info.ASN != "" {
			return info
		}
		if info := parseASOrgString(dr.As); info.ASN != "" {
			return info
		}
	}
	return asnInfo{}
}

func asnCacheKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return parsed.To16().Mask(net.CIDRMask(64, 128)).String()
}

func cymruQueryName(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	}
	h := parsed.To16()
	if h == nil {
		return ""
	}
	var labels []string
	for i := 15; i >= 0; i-- {
		labels = append(labels, fmt.Sprintf("%x.%x", h[i]&0x0f, h[i]>>4))
	}
	return strings.Join(labels, ".") + ".origin6.asn.cymru.com"
}

func parseCymruTXT(record string) asnInfo {
	fields := strings.Split(record, "|")
	trimmed := make([]string, len(fields))
	for i, field := range fields {
		trimmed[i] = strings.TrimSpace(field)
	}
	if len(trimmed) == 0 {
		return asnInfo{}
	}
	asnField := strings.Fields(trimmed[0])
	if len(asnField) == 0 {
		return asnInfo{}
	}
	asn := strings.TrimPrefix(strings.ToUpper(asnField[0]), "AS")
	if !isDecimal(asn) {
		return asnInfo{}
	}
	// 字段: 0=ASN 1=网段 2=国家 3=注册局 4=分配日期 5=组织名（部分记录缺失）
	org := ""
	if len(trimmed) >= 6 {
		org = trimmed[5]
	}
	if org == "" {
		org = "AS" + asn
	}
	return asnInfo{ASN: asn, Org: org}
}

func runDetailedTest(ws *websocket.Conn, selectedDC string, port int, delay int) {
	if !tryStartDetailedTest() {
		sendWSMessage(ws, "test_busy", map[string]string{
			"message": "当前已有数据测试任务，请等待完成后再试",
		})
		return
	}
	defer finishDetailedTest()

	var testIPList []ipTarget
	scanMutex.Lock()
	for _, res := range scanResults {
		if selectedDC == "" || res.DataCenter == selectedDC {
			testPort := res.Port
			if testPort == 0 {
				testPort = port
			}
			testIPList = append(testIPList, ipTarget{IP: res.IP, Port: testPort})
		}
	}
	scanMutex.Unlock()

	if len(testIPList) == 0 {
		sendWSMessage(ws, "error", "没有找到可测试的 IP 地址")
		return
	}

	sendWSMessage(ws, "log", fmt.Sprintf("开始对 %s 的 %d 个 IP 进行详细测试...", selectedDC, len(testIPList)))

	var results []TestResult
	var resMutex sync.Mutex

	var wg sync.WaitGroup
	wg.Add(len(testIPList))
	thread := make(chan struct{}, 50)
	var count int
	total := len(testIPList)

	for _, target := range testIPList {
		thread <- struct{}{}
		go func(target ipTarget) {
			ip := target.IP
			defer func() {
				<-thread
				wg.Done()
				scanMutex.Lock()
				count++
				currentCount := count
				scanMutex.Unlock()
				if currentCount%5 == 0 || currentCount == total {
					sendWSMessage(ws, "test_progress", map[string]int{
						"current": currentCount,
						"total":   total,
					})
				}
			}()

			dialer := &net.Dialer{Timeout: time.Duration(delay) * time.Millisecond}
			successCount := 0
			totalLatency := time.Duration(0)
			minLatency := time.Duration(math.MaxInt64)
			maxLatency := time.Duration(0)

			for range 10 {
				start := time.Now()
				conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(target.Port)))
				if err != nil {
					continue
				}
				latency := time.Since(start)
				if latency > time.Duration(delay)*time.Millisecond {
					conn.Close()
					continue
				}
				successCount++
				totalLatency += latency
				if latency < minLatency {
					minLatency = latency
				}
				if latency > maxLatency {
					maxLatency = latency
				}
				conn.Close()
			}

			if successCount > 0 {
				avgLatency := totalLatency / time.Duration(successCount)
				lossRate := float64(10-successCount) / 10.0
				res := TestResult{
					IP:         ip,
					Port:       target.Port,
					MinLatency: minLatency,
					MaxLatency: maxLatency,
					AvgLatency: avgLatency,
					LossRate:   lossRate,
				}
				sendWSMessage(ws, "test_result", res)

				resMutex.Lock()
				results = append(results, res)
				resMutex.Unlock()
			}
		}(target)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].LossRate != results[j].LossRate {
			return results[i].LossRate < results[j].LossRate
		}

		minI := time.Duration(math.Round(float64(results[i].MinLatency) / float64(time.Millisecond)))
		minJ := time.Duration(math.Round(float64(results[j].MinLatency) / float64(time.Millisecond)))
		if minI != minJ {
			return minI < minJ
		}

		if results[i].MaxLatency != results[j].MaxLatency {
			return results[i].MaxLatency < results[j].MaxLatency
		}

		return results[i].AvgLatency < results[j].AvgLatency
	})

	sendWSMessage(ws, "test_complete", results)
}

func runSpeedTest(ws *websocket.Conn, ip string, port int, testURL string) {
	for {
		active := atomic.LoadInt32(&speedRunning)
		if active >= atomic.LoadInt32(&speedLimit) {
			sendWSMessage(ws, "speed_test_result", map[string]string{"ip": ip, "port": strconv.Itoa(port), "speed": "测速忙，请稍后重试"})
			return
		}
		if atomic.CompareAndSwapInt32(&speedRunning, active, active+1) {
			break
		}
	}
	defer atomic.AddInt32(&speedRunning, -1)
	sendWSMessage(ws, "log", fmt.Sprintf("开始对 IP %s 端口 %d 进行测速...", ip, port))
	if testURL == "" {
		sendWSMessage(ws, "speed_test_result", map[string]string{
			"ip":    ip,
			"port":  strconv.Itoa(port),
			"speed": "缺少测速 URL",
		})
		sendWSMessage(ws, "log", "测速失败: 未提供测速 URL")
		return
	}

	candidates := []string{
		testURL,
		"speed.cloudflare.com/__down?bytes=99999999",
		"cf.090227.xyz/__down?bytes=99999999",
		"speed.okl.abrdns.com/__down?bytes=99999999",
	}
	if mobileMode {
		candidates = []string{testURL}
	}
	var resp *http.Response
	var err error
	for _, candidate := range candidates {
		target, parseErr := parseSpeedURL(candidate, port)
		if parseErr != nil {
			err = parseErr
			continue
		}

		client := http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialer := &net.Dialer{Timeout: 3 * time.Second}
					return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
				},
				TLSHandshakeTimeout: 5 * time.Second,
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: !mobileMode,
					ServerName:         target.Domain,
				},
				DisableKeepAlives: true,
			},
			Timeout:       10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		}

		fullURL := fmt.Sprintf("%s://%s%s", target.Scheme, target.Domain, target.Path)
		req, requestErr := http.NewRequest("GET", fullURL, nil)
		if requestErr != nil {
			err = requestErr
			continue
		}
		req.Host = target.Domain
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err = client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			err = fmt.Errorf("测速 URL 返回 HTTP %s", resp.Status)
			resp.Body.Close()
			resp = nil
		}
	}
	if err != nil || resp == nil {
		sendWSMessage(ws, "speed_test_result", map[string]string{
			"ip":    ip,
			"port":  strconv.Itoa(port),
			"speed": "连接错误",
		})
		if err == nil {
			err = fmt.Errorf("未收到有效测速响应")
		}
		sendWSMessage(ws, "log", "测速失败: "+err.Error())
		return
	}
	defer resp.Body.Close()

	buf := make([]byte, 32*1024)
	var totalBytes int64
	readStart := time.Now()
	timeout := time.After(5 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	done := false
	for !done {
		select {
		case <-timeout:
			done = true
		case <-ticker.C:
			now := time.Now()
			elapsed := now.Sub(readStart).Seconds()
			avgSpeed := 0.0
			if elapsed > 0 {
				avgSpeed = float64(totalBytes) * 8 / elapsed / 1024 / 1024
			}
			// 实时上报累计平均下载速度
			sendWSMessage(ws, "speed_test_progress", map[string]string{
				"ip":    ip,
				"port":  strconv.Itoa(port),
				"speed": fmt.Sprintf("%.2f Mbps", avgSpeed),
			})
		default:
			n, err := resp.Body.Read(buf)
			if n > 0 {
				totalBytes += int64(n)
			}
			if err != nil {
				done = true
			}
		}
	}

	// 最终结果：整段下载的平均速度（总字节 ÷ 总耗时）
	elapsed := time.Since(readStart).Seconds()
	avgSpeed := 0.0
	if elapsed > 0 {
		avgSpeed = float64(totalBytes) * 8 / elapsed / 1024 / 1024
	}
	speedStr := fmt.Sprintf("%.2f Mbps", avgSpeed)
	sendWSMessage(ws, "speed_test_result", map[string]string{
		"ip":    ip,
		"port":  strconv.Itoa(port),
		"speed": speedStr,
	})
	sendWSMessage(ws, "log", fmt.Sprintf("IP %s 测速完成: %s", ip, speedStr))
}

func parseSpeedURL(rawURL string, port int) (speedTarget, error) {
	scheme := "http"
	if isTLSPort(port) || !isHTTPPort(port) {
		scheme = "https"
	}

	testURL := strings.TrimSpace(rawURL)
	if !strings.Contains(testURL, "://") {
		testURL = scheme + "://" + testURL
	}
	parsedURL, err := url.Parse(testURL)
	if err != nil {
		return speedTarget{}, err
	}
	if parsedURL.Hostname() == "" {
		return speedTarget{}, fmt.Errorf("测速 URL 缺少域名")
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return speedTarget{}, fmt.Errorf("测速 URL 仅支持 HTTP 或 HTTPS")
	}
	path := parsedURL.RequestURI()
	if path == "" {
		path = "/"
	}
	return speedTarget{Scheme: parsedURL.Scheme, Domain: parsedURL.Hostname(), Path: path}, nil
}

func getURLContent(targetURL string) (string, error) {
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Get(targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body, 8<<20)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// getFileContent 读取本地文件内容
func getFileContent(filename string) (string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// saveToFile 保存内容到文件
func saveToFile(filename, content string) error {
	dir := filepath.Dir(filename)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(filename, []byte(content), 0644)
}

type ipTarget struct {
	IP         string
	Port       int
	DataCenter string
	Country    string
	Region     string
	City       string
	ASN        string
	ASOrg      string
}

func parseIPTargets(content string, defaultPort int) []ipTarget {
	var targets []ipTarget
	useCloudflareST := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		rawLine := strings.TrimSpace(scanner.Text())
		// CloudflareST 导出的 CSV：带表头（含 ASN号码/ASN组织 列）
		if strings.Contains(rawLine, "IP地址") && strings.Contains(rawLine, "ASN组织") {
			useCloudflareST = true
			continue
		}
		if useCloudflareST {
			if target, ok := parseCloudflareSTCSVRow(rawLine, defaultPort); ok {
				targets = append(targets, target)
				continue
			}
		}
		lineParts := strings.SplitN(rawLine, "#", 2)
		line := strings.TrimSpace(lineParts[0])
		comment := ""
		if len(lineParts) == 2 {
			comment = strings.TrimSpace(lineParts[1])
		}
		if line == "" {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' })
		var target ipTarget
		addressIndex := -1
		for index, field := range fields {
			field = strings.TrimSpace(field)
			if host, portText, err := net.SplitHostPort(field); err == nil && net.ParseIP(host) != nil {
				target.IP = host
				target.Port, _ = strconv.Atoi(portText)
				addressIndex = index
				break
			}
			if target.IP == "" && net.ParseIP(strings.Trim(field, "[]")) != nil {
				target.IP = strings.Trim(field, "[]")
				addressIndex = index
				continue
			}
			if target.IP != "" && target.Port == 0 {
				if parsedPort, err := strconv.Atoi(field); err == nil && parsedPort > 0 && parsedPort <= 65535 {
					target.Port = parsedPort
				}
			}
			if target.IP == "" {
				if _, _, err := net.ParseCIDR(field); err == nil {
					target.IP = field
					addressIndex = index
				}
			}
		}
		if target.IP != "" {
			if strings.EqualFold(target.IP, "ip") || strings.EqualFold(target.IP, "address") {
				continue
			}
			if target.Port == 0 {
				target.Port = pickPort(defaultPort)
			}
			providerFields := strings.Split(line, ",")
			if len(providerFields) > 1 {
				providerFields = trimCSVFields(providerFields)
			}
			if parseProviderCSVMetadata(providerFields, 0, &target) {
				targets = append(targets, target)
				continue
			}
			metadataFields := append(strings.Fields(comment), fields[addressIndex+1:]...)
			metadata := strings.Fields(strings.Join(metadataFields, " "))
			if len(metadata) > 0 && target.DataCenter == "" {
				target.DataCenter = metadata[0]
			}
			if len(metadata) > 1 {
				target.Country = metadata[1]
			}
			if len(metadata) > 2 {
				target.Region = metadata[2]
			}
			if len(metadata) > 3 {
				target.City = strings.Join(metadata[3:], " ")
			}
			targets = append(targets, target)
		}
	}
	return targets
}

// parseCloudflareSTCSVRow 解析 CloudflareST 导出的单行 CSV（引号内含逗号的 ASN组织 由 encoding/csv 处理）
// 列: 0 IP地址, 2 端口号, 9 IP类型, 10 数据中心, 11 源IP位置, 12 地区, 13 城市, 14 ASN号码, 15 ASN组织
func parseCloudflareSTCSVRow(line string, defaultPort int) (ipTarget, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "\ufeff") && strings.Contains(line, "IP地址") {
		return ipTarget{}, false
	}
	record, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(record) < 15 {
		return ipTarget{}, false
	}
	ip := strings.TrimSpace(record[0])
	if net.ParseIP(ip) == nil {
		return ipTarget{}, false
	}
	target := ipTarget{IP: ip, Port: pickPort(defaultPort)}
	if portText := strings.TrimSpace(record[2]); portText != "" {
		if port, err := strconv.Atoi(portText); err == nil && port > 0 && port <= 65535 {
			target.Port = port
		}
	}
	if len(record) > 10 {
		target.DataCenter = strings.TrimSpace(record[10])
	}
	if len(record) > 11 {
		target.Country = strings.TrimSpace(record[11])
	}
	if len(record) > 12 {
		target.Region = strings.TrimSpace(record[12])
	}
	if len(record) > 13 {
		target.City = strings.TrimSpace(record[13])
	}
	if len(record) > 14 {
		target.ASN = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(record[14])), "AS"))
	}
	if len(record) > 15 {
		target.ASOrg = strings.TrimSpace(record[15])
	}
	return target, true
}

func trimCSVFields(fields []string) []string {
	for index := range fields {
		fields[index] = strings.TrimSpace(fields[index])
	}
	return fields
}

func parseProviderCSVMetadata(fields []string, addressIndex int, target *ipTarget) bool {
	if addressIndex < 0 || addressIndex+5 >= len(fields) || len(fields) < 6 {
		return false
	}
	country := strings.ToUpper(strings.TrimSpace(fields[addressIndex+2]))
	asn := strings.ToUpper(strings.TrimSpace(fields[addressIndex+3]))
	if len(country) != 2 || asn == "" || !strings.HasPrefix(asn, "AS") && !isDecimal(asn) {
		return false
	}

	dataCenter := strings.TrimSpace(fields[addressIndex+5])
	if dataCenter == "" {
		return false
	}
	target.Country = country
	target.DataCenter = dataCenter
	location := strings.TrimSpace(fields[addressIndex+5])
	if open := strings.Index(location, "("); open >= 0 && strings.HasSuffix(location, ")") {
		target.DataCenter = strings.TrimSpace(location[:open])
		target.City = strings.TrimSuffix(strings.TrimSpace(location[open+1:]), ")")
	}
	return true
}

func isDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func parseIPList(content string) []string {
	targets := parseIPTargets(content, 0)
	var ips []string
	for _, target := range targets {
		ips = append(ips, target.IP)
	}
	return ips
}

func nextRandomIntn(n int) int {
	randomMu.Lock()
	defer randomMu.Unlock()
	return randomGenerator.Intn(n)
}

type subnetState struct {
	subnet  string
	usedIPs map[int]bool
	found   bool
}

func initSubnetStates(ipList []string) map[string]*subnetState {
	states := make(map[string]*subnetState)
	for _, subnet := range ipList {
		subnet = strings.TrimSpace(subnet)
		if subnet == "" {
			continue
		}
		states[subnet] = &subnetState{
			subnet:  subnet,
			usedIPs: make(map[int]bool),
		}
	}
	return states
}

func getSubnetsToScan(states map[string]*subnetState) []*subnetState {
	var toScan []*subnetState
	for _, state := range states {
		if !state.found {
			toScan = append(toScan, state)
		}
	}
	return toScan
}

func generateOneIPPerSubnet(states []*subnetState) []string {
	var ips []string
	for _, state := range states {
		lastOctet := nextRandomIntn(256)
		for state.usedIPs[lastOctet] && len(state.usedIPs) < 256 {
			lastOctet = (lastOctet + 1) % 256
		}
		state.usedIPs[lastOctet] = true

		baseIP := strings.TrimSuffix(state.subnet, "/24")
		octets := strings.Split(baseIP, ".")
		if len(octets) != 4 {
			continue
		}
		octets[3] = fmt.Sprintf("%d", lastOctet)
		ips = append(ips, strings.Join(octets, "."))
	}
	return ips
}

func scanLiteIPv4s(ws *websocket.Conn, ipList []string, maxThreads int, currentPass int, foundCount int) []string {
	var wg sync.WaitGroup
	wg.Add(len(ipList))
	resultChan := make(chan string, len(ipList))
	thread := make(chan struct{}, maxThreads)
	var count int
	var mu sync.Mutex
	total := len(ipList)

	for _, ip := range ipList {
		thread <- struct{}{}
		go func(ip string) {
			defer func() {
				<-thread
				wg.Done()
				mu.Lock()
				count++
				current := count
				mu.Unlock()
				if current == 1 || current%10 == 0 || current == total {
					sendWSMessage(ws, "compact_ipv4_progress", map[string]any{
						"pass":    currentPass,
						"current": current,
						"total":   total,
						"found":   foundCount,
						"status":  fmt.Sprintf("精简第 %d 轮", currentPass),
					})
				}
			}()

			dialer := &net.Dialer{Timeout: 1 * time.Second}
			conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, "80"))
			if err != nil {
				return
			}
			conn.Close()
			sendWSMessage(ws, "log", fmt.Sprintf("第 %d 轮发现有效 IP: %s", currentPass, ip))
			resultChan <- ip
		}(ip)
	}

	wg.Wait()
	close(resultChan)

	var validIPs []string
	for ip := range resultChan {
		validIPs = append(validIPs, ip)
	}
	return validIPs
}

func extractSubnet(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
	}
	return ""
}

func getRandomIPv4s(ipList []string) []string {
	var randomIPs []string
	for _, subnet := range ipList {
		subnet = strings.TrimSpace(subnet)
		if subnet == "" {
			continue
		}
		if ip := net.ParseIP(subnet); ip != nil && ip.To4() != nil {
			randomIPs = append(randomIPs, ip.String())
			continue
		}
		baseIP := strings.TrimSuffix(subnet, "/24")
		octets := strings.Split(baseIP, ".")
		if len(octets) >= 4 {
			octets[3] = fmt.Sprintf("%d", nextRandomIntn(256))
			randomIPs = append(randomIPs, strings.Join(octets, "."))
		}
	}
	return randomIPs
}

func getRandomIPv6s(ipList []string) []string {
	var randomIPs []string
	for _, subnet := range ipList {
		subnet = strings.TrimSpace(subnet)
		if subnet == "" {
			continue
		}
		if ip := net.ParseIP(subnet); ip != nil && ip.To4() == nil {
			randomIPs = append(randomIPs, ip.String())
			continue
		}
		baseIP := strings.TrimSuffix(subnet, "/48")
		sections := strings.Split(baseIP, ":")
		if len(sections) >= 3 {
			sections = sections[:3]
			for i := 3; i < 8; i++ {
				sections = append(sections, fmt.Sprintf("%x", nextRandomIntn(65536)))
			}
			randomIPs = append(randomIPs, strings.Join(sections, ":"))
		}
	}
	return randomIPs
}

func getRandomIPv4Targets(targets []ipTarget) []ipTarget {
	var result []ipTarget
	for _, target := range targets {
		if ip := net.ParseIP(target.IP); ip != nil && ip.To4() != nil {
			result = append(result, target)
			continue
		}
		baseIP := strings.TrimSuffix(target.IP, "/24")
		octets := strings.Split(baseIP, ".")
		if len(octets) == 4 {
			octets[3] = fmt.Sprintf("%d", nextRandomIntn(256))
			target.IP = strings.Join(octets, ".")
			result = append(result, target)
		}
	}
	return result
}

func getRandomIPv6Targets(targets []ipTarget) []ipTarget {
	var result []ipTarget
	for _, target := range targets {
		if ip := net.ParseIP(target.IP); ip != nil && ip.To4() == nil {
			result = append(result, target)
			continue
		}
		baseIP := strings.TrimSuffix(target.IP, "/48")
		sections := strings.Split(baseIP, ":")
		if len(sections) >= 3 {
			sections = sections[:3]
			for i := 3; i < 8; i++ {
				sections = append(sections, fmt.Sprintf("%x", nextRandomIntn(65536)))
			}
			target.IP = strings.Join(sections, ":")
			result = append(result, target)
		}
	}
	return result
}

func isTLSPort(port int) bool {
	return port == 443 || port == 2053 || port == 2083 || port == 2087 || port == 2096 || port == 8443
}

// probeTarget 通过优选域名（+UUID 路径）对目标 IP 发起完整 HTTP 请求，
// 用于测量真实可用的端到端延迟（TCP + TLS + 响应头 TTFB）
// probeTarget 通过优选域名（+UUID 路径）对目标 IP 发起完整 HTTP 请求测量延迟。
// 同一条连接上连续发送 3 次请求（keep-alive），取最小的响应头 TTFB，
// 排除 TLS 握手与单次抖动，得到稳定的真实可用延迟。
func probeTarget(ip string, port int) (probeResult, time.Duration, error) {
	scheme := "http"
	// 已知 TLS 端口走 HTTPS；未知端口（如自定义 8488）默认也按 HTTPS 处理
	if isTLSPort(port) || !isHTTPPort(port) {
		scheme = "https"
	}
	host := strings.TrimSpace(probeDomain)
	if host == "" {
		host = "speed.cloudflare.com"
	}
	path := "/"
	if uuidText := strings.TrimSpace(probeUUID); uuidText != "" {
		path = "/" + strings.TrimPrefix(uuidText, "/")
	}

	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return probeResult{}, 0, err
	}
	if scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			return probeResult{}, 0, err
		}
		conn = tlsConn
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	minLatency := time.Duration(0)
	var firstResp *http.Response
	const attempts = 3
	for i := 0; i < attempts; i++ {
		req, err := http.NewRequest("GET", scheme+"://"+host+path, nil)
		if err != nil {
			conn.Close()
			return probeResult{}, 0, err
		}
		req.Host = host
		req.Header.Set("User-Agent", "Mozilla/5.0")

		start := time.Now()
		if err := req.Write(conn); err != nil {
			break // 服务端可能不支持 keep-alive，用已成功的结果
		}
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			break
		}
		latency := time.Since(start)
		if i == 0 {
			firstResp = resp
		}
		if minLatency == 0 || latency < minLatency {
			minLatency = latency
		}
		// 排空响应体以便复用连接（保留第一次响应的 CF-RAY 头用于识别数据中心）
		if i > 0 {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
	}

	if minLatency == 0 || firstResp == nil {
		return probeResult{}, 0, fmt.Errorf("探测无响应")
	}
	return probeResult{Response: firstResp, TLS: scheme == "https"}, minLatency, nil
}

func isHTTPPort(port int) bool {
	return port == 80 || port == 8080 || port == 8880 || port == 2052 || port == 2082 || port == 2086 || port == 2095
}

func classifyCloudflareTarget(ip string, resp *http.Response) string {
	// 到达这一步的 IP 都已通过 VLESS 握手验证（真实可用），
	// 官方网段标记为官方 IP，其余为反代 IP
	if isCloudflareAddress(ip) {
		return "官方IP"
	}
	return "反代IP"
}

func isCloudflareAddress(value string) bool {
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	for _, cidr := range []string{
		"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13",
		"104.24.0.0/14", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
		"162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
		"190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17", "2400:cb00::/32",
		"2606:4700::/32", "2803:f800::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	} {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}
