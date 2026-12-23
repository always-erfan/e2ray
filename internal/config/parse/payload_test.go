package parse

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/always-erfan/e2ray/internal/config/detect"
	"github.com/always-erfan/e2ray/internal/config/normalize"
	"github.com/always-erfan/e2ray/internal/config/validate"
	"github.com/always-erfan/e2ray/internal/model"
)

func TestDetectFormats(t *testing.T) {
	cases := []struct {
		name string
		data string
		want model.ImportFormat
	}{
		{"vless link", "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#A", model.FormatShareLink},
		{"happ add", "happ://add/abc123", model.FormatHappAdd},
		{"happ encrypted", "happ://crypt3/abcdef", model.FormatHappEncrypted},
		{"openvpn", "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n", model.FormatOpenVPN},
		{"wireguard", "[Interface]\nPrivateKey = aaa\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bbb\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n", model.FormatWireGuard},
		{"openconnect xml", "<openconnect><server>vpn.example.com</server><username>alice</username></openconnect>", model.FormatOpenConnect},
		{"openconnect keyvalue", "host=vpn.example.com\nprotocol=anyconnect\nusername=alice\n", model.FormatOpenConnect},
		{"sing-box json", `{"outbounds":[{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}]}`, model.FormatSingBoxJSON},
		{"xray json", `{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}]}`, model.FormatXrayJSON},
		{"clash", "proxies:\n  - name: A\n    type: trojan\n    server: example.com\n    port: 443\n    password: secret\n", model.FormatClashYAML},
		{"hiddify yaml", "mixed-port: 12334\nproxies: []\n", model.FormatClashYAML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detect.Detect([]byte(tc.data))
			if got.Format != tc.want {
				t.Fatalf("Detect(%s) = %s (%s), want %s", tc.name, got.Format, got.Reason, tc.want)
			}
		})
	}
	if d := detect.Detect([]byte("")); d.Format != model.FormatUnknown {
		t.Fatalf("empty payload detected as %s", d.Format)
	}
	if d := detect.Detect([]byte{0, 1, 2}); d.Format != model.FormatUnknown {
		t.Fatalf("binary payload detected as %s", d.Format)
	}
	multi := detect.Detect([]byte("vless://11111111-1111-1111-1111-111111111111@a.com:443#A\ntrojan://pass@b.com:443#B\n"))
	if !multi.Multi || multi.Count != 2 {
		t.Fatalf("multi detection = %+v", multi)
	}
}

func TestParseShareLinksAndSubscription(t *testing.T) {
	link := "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fws#Node%20A"
	res, err := Parse([]byte(link), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 1 {
		t.Fatalf("profiles = %d", len(res.Profiles))
	}
	p := res.Profiles[0]
	if p.Protocol != model.ProtocolVLESS || p.Server != "example.com" || p.Port != 443 || p.UUID == "" || p.Engine != model.EngineSingBox {
		t.Fatalf("profile = %+v", p)
	}
	if !p.TLS.Enabled || p.TLS.ServerName != "example.com" || p.Transport.Type != "ws" || p.Transport.Path != "/ws" {
		t.Fatalf("tls/transport = %+v / %+v", p.TLS, p.Transport)
	}
	if p.Name != "Node A" {
		t.Fatalf("name = %q", p.Name)
	}

	lines := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#A",
		"trojan://pass-word@b.example.com:8443?sni=b.example.com#B",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@c.example.com:8388#C",
		"socks://dXNlcjpwYXNz@d.example.com:1080#D",
		"http://user:pass@e.example.com:8080#E",
		"hysteria2://hy-pass@f.example.com:443?sni=f.example.com#F",
		"tuic://11111111-1111-1111-1111-111111111111:tuic-pass@g.example.com:443#G",
		"ssh://alice:ssh-pass@h.example.com:22#H",
		"wireguard://privkey@i.example.com:51820?publickey=pubkey&address=10.0.0.2%2F32#I",
	}, "\n")
	res, err = Parse([]byte(lines), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 9 {
		for _, e := range res.Errors {
			t.Logf("parse error: %+v", e)
		}
		t.Fatalf("profiles = %d, want 9", len(res.Profiles))
	}
	byProto := map[model.Protocol]*model.Profile{}
	for _, p := range res.Profiles {
		byProto[p.Protocol] = p
	}
	for _, proto := range []model.Protocol{model.ProtocolVLESS, model.ProtocolTrojan, model.ProtocolShadowsocks, model.ProtocolSocks, model.ProtocolHTTP, model.ProtocolHysteria2, model.ProtocolTUIC, model.ProtocolSSH, model.ProtocolWireGuard} {
		if byProto[proto] == nil {
			t.Errorf("missing protocol %s", proto)
		}
	}
	for _, p := range res.Profiles {
		if v := validate.Profile(p); !v.Valid {
			t.Errorf("%s profile failed validation: %v", p.Protocol, v.Errors)
		}
	}
	if byProto[model.ProtocolTrojan] == nil || res.Secrets[byProto[model.ProtocolTrojan].ID].Password != "pass-word" {
		t.Fatal("trojan password was not split into secrets")
	}
	if byProto[model.ProtocolSSH].Engine != model.EngineSSH {
		t.Fatalf("SSH engine = %s", byProto[model.ProtocolSSH].Engine)
	}

	// Base64 encoded subscription of share links.
	b64 := base64.StdEncoding.EncodeToString([]byte("vless://11111111-1111-1111-1111-111111111111@a.example.com:443#A\ntrojan://pass@b.example.com:443#B\n"))
	res, err = Parse([]byte(b64), model.SourceSubscription, "https://sub.example/list", "sub-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 2 {
		t.Fatalf("subscription profiles = %d", len(res.Profiles))
	}
	for _, p := range res.Profiles {
		if p.Source != model.SourceSubscription || p.SubscriptionID != "sub-1" {
			t.Fatalf("subscription tagging failed: %+v", p)
		}
	}
}

func TestParseStructuredFormats(t *testing.T) {
	singbox := `{
      "outbounds": [
        {"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","tls":{"enabled":true,"server_name":"example.com"}},
        {"type":"trojan","tag":"trojan","server":"t.example.com","server_port":443,"password":"secret","tls":{"enabled":true}}
      ]
    }`
	res, err := Parse([]byte(singbox), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) < 2 {
		t.Fatalf("sing-box profiles = %d: %+v", len(res.Profiles), res.Errors)
	}
	if res.Detection.Format != model.FormatSingBoxJSON {
		t.Fatalf("format = %s", res.Detection.Format)
	}

	xray := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"x.example.com"}}}]}`
	res, err = Parse([]byte(xray), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) == 0 || res.Profiles[0].Server != "x.example.com" || res.Profiles[0].Port != 443 {
		t.Fatalf("xray profiles = %+v, err=%v", res.Profiles, err)
	}

	clash := `proxies:
  - name: "Clash TLS"
    type: trojan
    server: c.example.com
    port: 443
    password: clash-secret
    sni: c.example.com
    skip-cert-verify: false
  - name: "Clash WS"
    type: vless
    server: w.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    network: ws
    ws-opts:
      path: /chat
      headers:
        Host: cdn.example.com
`
	res, err = Parse([]byte(clash), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 2 {
		t.Fatalf("clash profiles = %d: %+v", len(res.Profiles), res.Errors)
	}
	var ws *model.Profile
	for _, p := range res.Profiles {
		if p.Transport.Type == "ws" {
			ws = p
		}
	}
	if ws == nil || ws.Transport.Path != "/chat" || ws.Transport.Headers["Host"] != "cdn.example.com" {
		t.Fatalf("clash ws profile = %+v", ws)
	}

	ovpn := `client
dev tun
proto udp
remote vpn.example.com 1194
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
fake-ca
-----END CERTIFICATE-----
</ca>
<key>
-----BEGIN ENCRYPTED PRIVATE KEY-----
fake-key
-----END ENCRYPTED PRIVATE KEY-----
</key>
`
	res, err = Parse([]byte(ovpn), model.SourceFile, "/tmp/test.ovpn", "")
	if err != nil {
		t.Fatal(err)
	}
	p := res.Profiles[0]
	if p.Protocol != model.ProtocolOpenVPN || p.Engine != model.EngineOpenVPN || p.Server != "vpn.example.com" || p.Port != 1194 {
		t.Fatalf("openvpn profile = %+v", p)
	}
	if sec := res.Secrets[p.ID]; sec.Extra["inlineCA"] == "" || sec.Extra["inlineKey"] == "" {
		t.Fatalf("openvpn secrets = %+v", sec)
	}

	wg := `[Interface]
PrivateKey = priv-key-value
Address = 10.7.0.2/32
DNS = 1.1.1.1
[Peer]
PublicKey = peer-public-key
AllowedIPs = 0.0.0.0/0
Endpoint = wg.example.com:51820
`
	res, err = Parse([]byte(wg), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	p = res.Profiles[0]
	if p.Protocol != model.ProtocolWireGuard || p.Server != "wg.example.com" || p.Port != 51820 {
		t.Fatalf("wireguard profile = %+v", p)
	}
	if sec := res.Secrets[p.ID]; sec.PrivateKey != "priv-key-value" {
		t.Fatalf("wireguard secrets = %+v", sec)
	}
	if p.Metadata["publicKey"] != "peer-public-key" {
		t.Fatalf("wireguard public key metadata = %+v", p.Metadata)
	}

	oc := "host=oc.example.com\nport=4443\nprotocol=anyconnect\nusername=alice\npassword=oc-secret\n"
	res, err = Parse([]byte(oc), model.SourceClipboard, "", "")
	if err != nil {
		t.Fatal(err)
	}
	p = res.Profiles[0]
	if p.Protocol != model.ProtocolOpenConnect || p.Server != "oc.example.com" || p.Port != 4443 || p.Engine != model.EngineOpenConnect {
		t.Fatalf("openconnect profile = %+v", p)
	}
	if sec := res.Secrets[p.ID]; sec.Password != "oc-secret" {
		t.Fatalf("openconnect secrets = %+v", sec)
	}
}

func TestNormalizeAndValidate(t *testing.T) {
	p := &model.Profile{
		ID: "p1", Protocol: model.ProtocolTrojan, Server: " example.com ", Port: 443,
		Metadata: map[string]string{"password": "pw", "token": "tok", "flow": "xtls-rprx-vision"},
	}
	out, sec, err := normalize.Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	if out.Server != "example.com" || out.Name != "example.com" || out.Engine != model.EngineSingBox {
		t.Fatalf("normalized = %+v", out)
	}
	if sec.Password != "pw" || sec.Extra["token"] != "tok" {
		t.Fatalf("secrets = %+v", sec)
	}
	if _, leaked := out.Metadata["password"]; leaked {
		t.Fatal("secret remained in profile metadata")
	}
	if out.Metadata["flow"] != "xtls-rprx-vision" {
		t.Fatalf("non-secret metadata lost: %+v", out.Metadata)
	}
	if !out.HasCredentials || len(out.CredentialKeys) != 1 || out.CredentialKeys[0] != "password" {
		t.Fatalf("credential flags = %+v keys=%v", out, out.CredentialKeys)
	}
	if out.Routing.Mode != "rule" || out.DNS.Mode != "tunnel" || out.Transport.Type != "tcp" {
		t.Fatalf("defaults missing: %+v", out)
	}
	reqs := normalize.Requirements(out, model.Secrets{})
	if len(reqs) != 1 || reqs[0].Key != "password" || !reqs[0].Required {
		t.Fatalf("requirements = %+v", reqs)
	}
	if _, _, err := normalize.Normalize(&model.Profile{Port: 70000}); err == nil {
		t.Fatal("out-of-range port accepted")
	}
	if _, _, err := normalize.Normalize(nil); err == nil {
		t.Fatal("nil profile accepted")
	}

	bad := &model.Profile{Name: "Bad", Protocol: model.ProtocolVLESS, Engine: model.EngineSingBox, Server: "bad host", Port: 0}
	res := validate.Profile(bad)
	if res.Valid || len(res.Errors) < 2 {
		t.Fatalf("validation = %+v", res)
	}
	if r := validate.Profile(nil); r.Valid {
		t.Fatal("nil profile validated")
	}
	if validate.Profile(&model.Profile{Name: "U", Protocol: model.ProtocolUnknown, Engine: model.EngineSingBox}).Valid {
		t.Fatal("unknown protocol validated")
	}
	if !validate.SupportedEngine(model.EngineSingBox) || validate.SupportedEngine("nope") {
		t.Fatal("supported engine check wrong")
	}
	if n, err := validate.ParsePort(" 443 "); err != nil || n != 443 {
		t.Fatalf("ParsePort = %d, %v", n, err)
	}
	if _, err := validate.ParsePort("0"); err == nil {
		t.Fatal("port 0 accepted")
	}
}
