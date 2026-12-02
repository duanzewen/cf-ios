package core

import (
	"testing"
)

func TestVLESSTargetLimit(t *testing.T) {
	for _, pair := range [][2]int{{0, 5}, {-1, 5}, {2, 2}, {5, 5}, {100000, 5}} {
		if got := vlessTargetLimit(pair[0]); got != pair[1] {
			t.Errorf("vlessTargetLimit(%d) = %d; want %d", pair[0], got, pair[1])
		}
	}
}

func TestParseIPListSupportsIPAndCIDR(t *testing.T) {
	got := parseIPTargets("1.2.3.4:443\n[2606:4700:8391:8c88:3a7b:3079:f5bc:281d]:8443\n104.16.0.0/24 # comment\nnot-an-ip\n", 80)
	if len(got) != 3 || got[0].IP != "1.2.3.4" || got[0].Port != 443 || got[1].IP != "2606:4700:8391:8c88:3a7b:3079:f5bc:281d" || got[1].Port != 8443 || got[2].Port != 80 {
		t.Fatalf("parseIPList() = %#v, want IP and CIDR entries", got)
	}
}

func TestParseIPTargetsSupportsCSV(t *testing.T) {
	got := parseIPTargets("ip,port\n1.2.3.4,443\n2606:4700::1,8443\n179.253.226.64:52534#LAX-US\n", 80)
	if len(got) != 3 || got[0].IP != "1.2.3.4" || got[0].Port != 443 || got[1].IP != "2606:4700::1" || got[1].Port != 8443 || got[2].IP != "179.253.226.64" || got[2].Port != 52534 {
		t.Fatalf("parseIPTargets() = %#v, want CSV IP/port pairs", got)
	}
}

func TestParseIPTargetsSupportsIPv4PortComment(t *testing.T) {
	got := parseIPTargets("179.253.226.64:52534#LAX-US\n", 443)
	if len(got) != 1 || got[0].IP != "179.253.226.64" || got[0].Port != 52534 {
		t.Fatalf("parseIPTargets() = %#v, want IPv4 port with comment", got)
	}
}

func TestParseIPTargetsSupportsProviderCSV(t *testing.T) {
	content := "38.107.236.25,443,US,AS49791,Newserverlife LLC,SJC (美国-圣何塞),2606:2040:3800:a5::6,,2606:2040:3800:a5::6,仅IPv6\n" +
		"213.155.8.60,8443,UA,49791,Newserverlife LLC,DFW (美国-达拉斯),2606:2040:1000:7:be24:11ff:feaa:2f05,,2606:2040:1000:7:be24:11ff:feaa:2f05,仅IPv6\n"
	got := parseIPTargets(content, 443)
	if len(got) != 2 {
		t.Fatalf("parseIPTargets() returned %d targets, want 2", len(got))
	}
	if got[0].Country != "US" || got[0].DataCenter != "SJC" || got[0].City != "美国-圣何塞" {
		t.Fatalf("first provider target = %#v, want US/SJC/美国-圣何塞", got[0])
	}
	if got[1].Port != 8443 || got[1].Country != "UA" || got[1].DataCenter != "DFW" || got[1].City != "美国-达拉斯" {
		t.Fatalf("second provider target = %#v, want 8443/UA/DFW/美国-达拉斯", got[1])
	}
}

func TestParseSpeedURLKeepsDomainAndQuery(t *testing.T) {
	got, err := parseSpeedURL("speed.cloudflare.com:8443/__down?bytes=99999999", 443)
	if err != nil {
		t.Fatalf("parseSpeedURL() error = %v", err)
	}
	if got.Scheme != "https" || got.Domain != "speed.cloudflare.com" || got.Path != "/__down?bytes=99999999" {
		t.Fatalf("parseSpeedURL() = %#v, want HTTPS domain and query path", got)
	}
}

func TestRandomIPv4sKeepsExactIPs(t *testing.T) {
	got := getRandomIPv4s([]string{"1.2.3.4"})
	if len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("getRandomIPv4s() = %#v, want exact IP", got)
	}
}

func TestRandomIPv6sKeepsExactIPs(t *testing.T) {
	got := getRandomIPv6s([]string{"2001:db8::1"})
	if len(got) != 1 || got[0] != "2001:db8::1" {
		t.Fatalf("getRandomIPv6s() = %#v, want exact IP", got)
	}
}

func TestClassifyCloudflareTarget(t *testing.T) {
	// VLESS 握手通过后的 IP：官方网段 → 官方IP，其余 → 反代IP
	if got := classifyCloudflareTarget("104.16.0.1", nil); got != "官方IP" {
		t.Fatalf("classifyCloudflareTarget() = %q, want 官方IP", got)
	}
	if got := classifyCloudflareTarget("45.59.187.71", nil); got != "反代IP" {
		t.Fatalf("classifyCloudflareTarget() = %q, want 反代IP", got)
	}
}

func TestCymruASNParsing(t *testing.T) {
	info := parseCymruTXT(" AS13335 | 104.16.0.0/13 | US | arin | 2010-07-09 | CLOUDFLARENET - Cloudflare, Inc., US")
	if info.ASN != "13335" || info.Org != "CLOUDFLARENET - Cloudflare, Inc., US" {
		t.Fatalf("parseCymruTXT() = %#v, want 13335 / CLOUDFLARENET", info)
	}
	info = parseCymruTXT("AS64512 | 2001:db8::/32 | US | arin | 2010-07-09")
	if info.ASN != "64512" || info.Org != "AS64512" {
		t.Fatalf("parseCymruTXT() = %#v, want 64512 with AS fallback org", info)
	}
	info = parseCymruTXT("not-an-asn | x")
	if info.ASN != "" || info.Org != "" {
		t.Fatalf("parseCymruTXT() = %#v, want empty for invalid record", info)
	}
}

func TestASNCacheKeyPrefixes(t *testing.T) {
	if got := asnCacheKey("104.16.1.1"); got != "104.16.1.0" {
		t.Fatalf("asnCacheKey(v4) = %q, want 104.16.1.0", got)
	}
	if got := asnCacheKey("2606:4700:8391:8c88:3a7b:3079:f5bc:281d"); got != "2606:4700:8391:8c88::" {
		t.Fatalf("asnCacheKey(v6) = %q, want /64 prefix", got)
	}
}

func TestParseCloudflareSTCSVRow(t *testing.T) {
	header := "IP地址,OriginalInput,端口号,TLS,丢包率,扫描方式,网络延迟,下载速度,出站IP,IP类型,数据中心,源IP位置,地区,城市,ASN号码,ASN组织"
	if _, ok := parseCloudflareSTCSVRow(header, 443); ok {
		t.Fatalf("header row should not parse as a target")
	}

	row := "45.94.40.106,,8443,true,0%,TCPing,66ms,-,2a12:a303:11a:5c::a,IPv6,NRT,JP,Asia Pacific,Tokyo,AS3258,xTom Japan Corporation"
	got, ok := parseCloudflareSTCSVRow(row, 443)
	if !ok {
		t.Fatalf("parseCloudflareSTCSVRow() failed for valid row")
	}
	if got.IP != "45.94.40.106" || got.Port != 8443 || got.ASN != "3258" || got.ASOrg != "xTom Japan Corporation" {
		t.Fatalf("parseCloudflareSTCSVRow() = %#v", got)
	}

	rowQuoted := "123.57.60.124,,443,true,0%,TCPing,30ms,-,123.57.60.124,IPv4,LAX,CN,North America,Los Angeles,AS37963,\"Hangzhou Alibaba Advertising Co.,Ltd.\""
	got, ok = parseCloudflareSTCSVRow(rowQuoted, 443)
	if !ok || got.ASOrg != "Hangzhou Alibaba Advertising Co.,Ltd." || got.ASN != "37963" {
		t.Fatalf("parseCloudflareSTCSVRow() quoted org = %#v", got)
	}
}

func TestParsePortPool(t *testing.T) {
	if got := parsePortPool(""); got != nil {
		t.Fatalf("parsePortPool(\"\") = %v, want nil", got)
	}
	if got := parsePortPool("0"); len(got) != 6 || got[0] != 443 {
		t.Fatalf("parsePortPool(\"0\") = %v, want 6 CF TLS ports", got)
	}
	if got := parsePortPool("443"); len(got) != 1 || got[0] != 443 {
		t.Fatalf("parsePortPool(\"443\") = %v", got)
	}
	got := parsePortPool("443,8488,443")
	if len(got) != 2 || got[0] != 443 || got[1] != 8488 {
		t.Fatalf("parsePortPool(\"443,8488,443\") = %v, want dedup [443 8488]", got)
	}
	got = parsePortPool("5-9")
	if len(got) != 5 || got[0] != 5 || got[4] != 9 {
		t.Fatalf("parsePortPool(\"5-9\") = %v", got)
	}
	got = parsePortPool("443,2053-2055")
	if len(got) != 4 {
		t.Fatalf("parsePortPool(\"443,2053-2055\") = %v", got)
	}
}

func TestParseIPTargetsSameIPMultiPort(t *testing.T) {
	content := "91.110.174.251:25161#in-40065-CNSERVERS LLC-\n" +
		"91.110.174.251:26161#in-40065-CNSERVERS LLC-\n" +
		"91.110.174.251:25301#de-40065-CNSERVERS LLC-\n" +
		"91.110.174.251:25221#au-40065-CNSERVERS LLC-\n"
	got := parseIPTargets(content, 443)
	if len(got) != 4 {
		t.Fatalf("parseIPTargets() = %d targets, want 4 (same IP, different ports)", len(got))
	}
	ports := map[int]bool{}
	for _, tg := range got {
		if tg.IP != "91.110.174.251" {
			t.Fatalf("IP = %q, want 91.110.174.251", tg.IP)
		}
		ports[tg.Port] = true
	}
	for _, want := range []int{25161, 26161, 25301, 25221} {
		if !ports[want] {
			t.Fatalf("missing port %d in %v", want, ports)
		}
	}
}
