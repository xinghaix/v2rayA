package serverObj

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func init() {
	FromLinkRegister("shadowsocks", NewShadowsocks)
	FromLinkRegister("ss", NewShadowsocks)
	EmptyRegister("shadowsocks", func() (ServerObj, error) {
		return new(Shadowsocks), nil
	})
	EmptyRegister("ss", func() (ServerObj, error) {
		return new(Shadowsocks), nil
	})
}

type Shadowsocks struct {
	Name     string `json:"name"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Password string `json:"password"`
	Cipher   string `json:"cipher"`
	Plugin   Sip003 `json:"plugin"`
	Protocol string `json:"protocol"`
	Backend  string `json:"backend,omitempty"` // "" (follow system), "daeuniverse", "v2ray"
}

func NewShadowsocks(link string) (ServerObj, error) {
	return ParseSSURL(link)
}

func ParseSSURL(u string) (data *Shadowsocks, err error) {
	// parse attempts to parse ss:// links
	parse := func(content string) (v *Shadowsocks, ok bool) {
		// try to parse in the format of ss://BASE64(method:password)@server:port/?plugin=xxxx#name
		u, err := url.Parse(content)
		if err != nil {
			return nil, false
		}
		if u.User == nil {
			return nil, false
		}
		username := u.User.Username()
		if password, ok := u.User.Password(); ok {
			username += ":" + password
		} else if decoded, err := common.Base64URLDecode(username); err == nil {
			username = decoded
		} else if decodedStd, err := common.Base64StdDecode(username); err == nil {
			username = decodedStd
		}
		arr := strings.SplitN(username, ":", 2)
		if len(arr) != 2 {
			return nil, false
		}
		cipher := arr[0]
		password := arr[1]
		var sip003 Sip003
		q := u.Query()
		plugin := q.Get("plugin")
		if len(plugin) > 0 {
			sip003 = ParseSip003(plugin)
			if (sip003.Name == "v2ray-plugin" && sip003.Opts.Tls == "tls") ||
				(sip003.Name == "simple-obfs" && sip003.Opts.Obfs == "tls") {
				if !sip003.Opts.AllowInsecure && parseAllowInsecure(q) {
					sip003.Opts.AllowInsecure = true
				}
				if sip003.Opts.PinnedPeerCertSha256 == "" {
					sip003.Opts.PinnedPeerCertSha256 = firstNonEmpty(q.Get("pinnedPeerCertSha256"), q.Get("pinned_peer_cert_sha256"))
				}
				if sip003.Opts.VerifyPeerCertByName == "" {
					sip003.Opts.VerifyPeerCertByName = firstNonEmpty(q.Get("verifyPeerCertByName"), q.Get("verify_peer_cert_by_name"))
				}
			}
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil {
			return nil, false
		}
		return &Shadowsocks{
			Cipher:   strings.ToLower(cipher),
			Password: password,
			Server:   u.Hostname(),
			Port:     port,
			Name:     u.Fragment,
			Plugin:   sip003,
			Protocol: "shadowsocks",
			Backend:  u.Query().Get("v2raya-backend"),
		}, true
	}
	var (
		v  *Shadowsocks
		ok bool
	)
	content := u
	// try to parse the ss:// link, if it fails, base64 decode first
	if v, ok = parse(content); !ok {
		if len(content) <= len("ss://") {
			return nil, fmt.Errorf("%w: ss link too short", ErrInvalidParameter)
		}
		// 进行base64解码，并unmarshal到VmessInfo上
		t := content[5:]
		var l, r string
		if ind := strings.Index(t, "#"); ind > -1 {
			l = t[:ind]
			r = t[ind+1:]
		} else {
			l = t
		}
		l, err = common.Base64StdDecode(l)
		if err != nil {
			l, err = common.Base64URLDecode(l)
			if err != nil {
				return nil, fmt.Errorf("%w: ss link userinfo is not base64(method:password); expected ss://BASE64(method:password)@host:port or ss://method:password@host:port", ErrInvalidParameter)
			}
		}
		t = "ss://" + l
		if len(r) > 0 {
			t += "#" + r
		}
		v, ok = parse(t)
	}
	if !ok {
		return nil, fmt.Errorf("%w: ss link payload is not method:password@host:port; expected ss://BASE64(method:password)@host:port or ss://method:password@host:port", ErrInvalidParameter)
	}
	if !ssCipherSupported(v.Cipher) {
		return nil, common.Coded("LINK_UNSUPPORTED_CIPHER", fmt.Errorf("cipher %q is not supported by the core; use aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, xchacha20-ietf-poly1305 or a 2022-blake3 method", v.Cipher), map[string]interface{}{"cipher": v.Cipher})
	}
	return v, nil
}

// ssCipherSupported lists what xray-core's shadowsocks outbound accepts
// (infra/conf/shadowsocks.go): the AEAD ciphers and SS2022. The stream ciphers
// (rc4-md5, aes-*-cfb, chacha20-ietf) and none/plain fail at core start.
func ssCipherSupported(cipher string) bool {
	switch cipher {
	case "aes-128-gcm", "aes-256-gcm",
		"chacha20-poly1305", "chacha20-ietf-poly1305",
		"xchacha20-poly1305", "xchacha20-ietf-poly1305",
		"aead_aes_128_gcm", "aead_aes_256_gcm", "aead_chacha20_poly1305", "aead_xchacha20_poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return true
	}
	return false
}

func (s *Shadowsocks) ConfigurationMC(info PriorInfo) (c Configuration, err error) {
	v2rayServer := coreObj.Server{
		Address:  s.Server,
		Port:     s.Port,
		Method:   s.Cipher,
		Password: s.Password,
	}
	udpSupport := false
	var proxySettings *coreObj.ProxySettings
	var extraOutbounds []coreObj.OutboundObject
	var chain []string
	switch s.Plugin.Name {
	case "simple-obfs":
		v2rayServer.Address = "127.0.0.1"
		v2rayServer.Port = info.PluginPort

		tcp := url.URL{
			Scheme: "tcp",
			Host:   net.JoinHostPort("127.0.0.1", strconv.Itoa(info.PluginPort)),
		}
		simpleObfs := url.URL{
			Scheme: "simple-obfs",
			Host:   net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
			RawQuery: url.Values{
				"obfs": []string{s.Plugin.Opts.Obfs},
				"host": []string{s.Plugin.Opts.Host},
				"uri":  []string{s.Plugin.Opts.Path},
			}.Encode(),
		}
		chain = append(chain, tcp.String(), simpleObfs.String())
		switch s.Plugin.Opts.Obfs {
		case "http", "tls":
		default:
			return c, fmt.Errorf("unsupported obfs %v of plugin %v", s.Plugin.Opts.Obfs, s.Plugin.Name)
		}
	case "v2ray-plugin":
		dialerTag := info.Tag + "-dialer"
		proxySettings = &coreObj.ProxySettings{
			Tag: dialerTag,
		}
		streamSettings := &coreObj.StreamSettings{}
		host := s.Plugin.Opts.Host
		if host == "" {
			host = "cloudflare.com"
		}
		path := s.Plugin.Opts.Path
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if s.Plugin.Opts.Tls == "tls" {
			tlsSettings, tlsErr := s.buildTLSSettings(host, info.AutoPinnedCertSha256)
			if tlsErr != nil {
				return c, tlsErr
			}
			streamSettings.Security = "tls"
			streamSettings.TLSSettings = tlsSettings
		}
		switch s.Plugin.Opts.Obfs {
		case "quic":
			return c, fmt.Errorf("quic is not yet supported")
		default:
			// "websocket" or ""
			streamSettings.Network = "ws"
			streamSettings.WsSettings = &coreObj.WsSettings{
				Path: path,
				Host: host,
			}
		}
		if streamSettings.Sockopt == nil {
			streamSettings.Sockopt = &coreObj.Sockopt{}
		}
		streamSettings.Sockopt.DomainStrategy = "AsIs"
		extraOutbounds = append(extraOutbounds, coreObj.OutboundObject{
			Tag:      dialerTag,
			Protocol: "freedom",
			Settings: coreObj.Settings{
				Redirect: net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
			},
			StreamSettings: streamSettings,
			Mux: &coreObj.Mux{
				Enabled:     true,
				Concurrency: 1,
			},
		})
	case "":
		// no plugin
		udpSupport = true
	default:
		return c, fmt.Errorf("unsupported plugin %v", s.Plugin.Name)
	}
	return Configuration{
		CoreOutbound: coreObj.OutboundObject{
			Tag:      info.Tag,
			Protocol: "shadowsocks",
			Settings: coreObj.Settings{
				Servers: []coreObj.Server{v2rayServer},
			},
			ProxySettings: proxySettings,
		},
		ExtraOutbounds: extraOutbounds,
		PluginChain:    strings.Join(chain, ","),
		UDPSupport:     udpSupport,
	}, nil
}

func (s *Shadowsocks) ConfigurationMT(info PriorInfo) (c Configuration, err error) {
	v2rayServer := coreObj.Server{
		Address:  s.Server,
		Port:     s.Port,
		Method:   s.Cipher,
		Password: s.Password,
	}
	udpSupport := true
	var v2StreamSettings *coreObj.StreamSettings
	var v2Mux *coreObj.Mux
	switch s.Plugin.Name {
	case "simple-obfs":
		host := s.Plugin.Opts.Host
		if host == "" {
			host = "cloudflare.com"
		}
		path := s.Plugin.Opts.Path
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		v2StreamSettings = &coreObj.StreamSettings{}
		tcpSettings := coreObj.TCPSettings{
			Header: coreObj.TCPHeader{
				Type: "http",
				Request: coreObj.HTTPRequest{
					Version: "1.1",
					Method:  "GET",
					Path:    strings.Split(path, ","),
					Headers: coreObj.HTTPReqHeader{
						Host: strings.Split(host, ","),
						UserAgent: []string{
							"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/527.36 (KHTML, like Gecko) Chrome/55.2883.75 Safari/537.36",
							"Mozilla/5.0 (iPhone; CPU iPhone OS 10_0_2 like Mac OS X) AppleWebKit/601.1 (KHTML, like Gecko) CriOS/53.0.2785.109 Mobile/14A456 Safari/601.46",
						},
						AcceptEncoding: []string{"gzip, deflate"},
						Connection:     []string{"keep-alive"},
						Pragma:         "no-cache",
					},
				},
				Response: coreObj.HTTPResponse{
					Version: "1.1",
					Status:  "200",
					Reason:  "OK",
					Headers: coreObj.HTTPRespHeader{
						ContentType:      []string{"application/octet-stream", "video/mpeg"},
						TransferEncoding: []string{"chunked"},
						Connection:       []string{"keep-alive"},
						Pragma:           "no-cache",
					},
				},
			},
		}
		switch s.Plugin.Opts.Obfs {
		case "http":
			v2StreamSettings.Network = "tcp"
			v2StreamSettings.TCPSettings = &tcpSettings
		case "tls":
			tlsSettings, tlsErr := s.buildTLSSettings(host, info.AutoPinnedCertSha256)
			if tlsErr != nil {
				return c, tlsErr
			}
			v2StreamSettings.Security = "tls"
			v2StreamSettings.TLSSettings = tlsSettings
		default:
			return c, fmt.Errorf("unsupported obfs %v of plugin %v", s.Plugin.Opts.Obfs, s.Plugin.Name)
		}
	case "v2ray-plugin":
		v2StreamSettings = &coreObj.StreamSettings{}
		host := s.Plugin.Opts.Host
		if host == "" {
			host = "cloudflare.com"
		}
		path := s.Plugin.Opts.Path
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if s.Plugin.Opts.Tls == "tls" {
			tlsSettings, tlsErr := s.buildTLSSettings(host, info.AutoPinnedCertSha256)
			if tlsErr != nil {
				return c, tlsErr
			}
			v2StreamSettings.Security = "tls"
			v2StreamSettings.TLSSettings = tlsSettings
		}
		v2Mux = &coreObj.Mux{
			Enabled:     true,
			Concurrency: 1,
		}
		switch s.Plugin.Opts.Obfs {
		case "quic":
			return c, fmt.Errorf("quic is not yet supported")
		default:
			// "websocket" or ""
			v2StreamSettings.Network = "ws"
			v2StreamSettings.WsSettings = &coreObj.WsSettings{
				Path: path,
				Host: host,
			}
		}
	case "":
		// no plugin
	default:
		return c, fmt.Errorf("unsupported plugin %v", s.Plugin.Name)
	}
	return Configuration{
		CoreOutbound: coreObj.OutboundObject{
			Tag:      info.Tag,
			Protocol: "shadowsocks",
			Settings: coreObj.Settings{
				Servers: []coreObj.Server{v2rayServer},
			},
			StreamSettings: v2StreamSettings,
			Mux:            v2Mux,
		},
		UDPSupport: udpSupport,
	}, nil
}

func (s *Shadowsocks) GetBackend() string {
	return s.Backend
}

func (s *Shadowsocks) ValidateCompatibility() error {
	if !ssCipherSupported(s.Cipher) {
		return fmt.Errorf("unsupported cipher %q", s.Cipher)
	}
	switch s.Plugin.Name {
	case "":
		return nil
	case "simple-obfs":
		switch s.Plugin.Opts.Obfs {
		case "http", "tls":
			return nil
		default:
			return fmt.Errorf("unsupported obfs %v of plugin %v", s.Plugin.Opts.Obfs, s.Plugin.Name)
		}
	case "v2ray-plugin":
		if s.Plugin.Opts.Obfs == "quic" {
			return fmt.Errorf("unsupported plugin obfs: quic is not yet supported")
		}
		return nil
	default:
		return fmt.Errorf("unsupported plugin %v", s.Plugin.Name)
	}
}

func (s *Shadowsocks) Configuration(info PriorInfo) (c Configuration, err error) {
	return s.ConfigurationMT(info)
}

// exportToChainURL is kept for the ConfigurationMC path used by non-xray variants.
func (s *Shadowsocks) exportToChainURL() string {
	u := &url.URL{
		Scheme:   "ss",
		User:     url.User(base64.RawURLEncoding.EncodeToString([]byte(s.Cipher + ":" + s.Password))),
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Fragment: s.Name,
	}
	if s.Plugin.Name != "" {
		q := u.Query()
		q.Set("plugin", s.Plugin.String())
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (s *Shadowsocks) ExportToURL() string {
	u := &url.URL{
		Scheme:   "ss",
		User:     url.User(base64.RawURLEncoding.EncodeToString([]byte(s.Cipher + ":" + s.Password))),
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Fragment: s.Name,
	}
	q := u.Query()
	if s.Plugin.Name != "" {
		q.Set("plugin", s.Plugin.String())
	}
	if s.Backend != "" {
		q.Set("v2raya-backend", s.Backend)
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (s *Shadowsocks) NeedPluginPort() bool {
	return false
}

func (s *Shadowsocks) GetProtocol() string {
	return s.Protocol
}

func (s *Shadowsocks) ProtoToShow() string {
	ciph := s.Cipher
	if ciph == "chacha20-ietf-poly1305" || ciph == "chacha20-poly1305" {
		ciph = "c20p1305"
	}
	if ciph == "xchacha20-ietf-poly1305" || ciph == "xchacha20-poly1305" {
		ciph = "xc20p1305"
	}
	if s.Plugin.Name != "" {
		return fmt.Sprintf("SS(%v+%v)", ciph, s.Plugin.Name)
	}
	return fmt.Sprintf("SS(%v)", ciph)
}

func (s *Shadowsocks) GetHostname() string {
	return s.Server
}

func (s *Shadowsocks) GetPort() int {
	return s.Port
}

func (s *Shadowsocks) GetName() string {
	return s.Name
}

func (s *Shadowsocks) SetName(name string) {
	s.Name = name
}

func (s *Shadowsocks) usesTLS() bool {
	switch s.Plugin.Name {
	case "v2ray-plugin":
		return s.Plugin.Opts.Tls == "tls"
	case "simple-obfs":
		return s.Plugin.Opts.Obfs == "tls"
	default:
		return false
	}
}

func (s *Shadowsocks) buildTLSSettings(host, autoPin string) (*coreObj.TLSSettings, error) {
	effectivePin := effectiveAutoPin(
		s.Plugin.Opts.PinnedPeerCertSha256,
		s.Plugin.Opts.VerifyPeerCertByName,
		s.Plugin.Opts.AllowInsecure,
		autoPin,
	)
	pins, err := coreObj.PinnedPeerCertSha256Hex(effectivePin)
	if err != nil {
		return nil, err
	}
	return &coreObj.TLSSettings{
		ServerName:           host,
		PinnedPeerCertSha256: pins,
		VerifyPeerCertByName: s.Plugin.Opts.VerifyPeerCertByName,
	}, nil
}

func (s *Shadowsocks) IsSkipCertVerify() bool {
	return s.usesTLS() && s.Plugin.Opts.AllowInsecure
}

func (s *Shadowsocks) GetPinnedPeerCertSha256() string {
	if !s.usesTLS() {
		return ""
	}
	return s.Plugin.Opts.PinnedPeerCertSha256
}

func (s *Shadowsocks) GetVerifyPeerCertByName() string {
	if !s.usesTLS() {
		return ""
	}
	return s.Plugin.Opts.VerifyPeerCertByName
}

func (s *Shadowsocks) CertPinTarget() (CertPinTarget, bool) {
	if !s.usesTLS() || s.Server == "" || s.Port <= 0 {
		return CertPinTarget{}, false
	}
	host := s.Plugin.Opts.Host
	if host == "" {
		host = "cloudflare.com"
	}
	return CertPinTarget{
		Network:    "tcp",
		Address:    s.Server,
		Port:       s.Port,
		ServerName: host,
	}, true
}

type Sip003 struct {
	Name string     `json:"name"`
	Opts Sip003Opts `json:"opts"`
}
type Sip003Opts struct {
	Tls                  string `json:"tls"`
	Obfs                 string `json:"obfs"`
	Host                 string `json:"host"`
	Path                 string `json:"uri"`
	Impl                 string `json:"impl"`
	PinnedPeerCertSha256 string `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName,omitempty"`
	AllowInsecure        bool   `json:"allowInsecure,omitempty"`
}

func ParseSip003Opts(opts string) Sip003Opts {
	var sip003Opts Sip003Opts
	fields := strings.Split(opts, ";")
	for i := range fields {
		a := strings.SplitN(fields[i], "=", 2)
		bare := len(a) == 1
		if bare {
			a = append(a, "")
		}
		switch a[0] {
		case "tls":
			sip003Opts.Tls = "tls"
		case "obfs", "mode":
			sip003Opts.Obfs = a[1]
		case "obfs-path", "obfs-uri", "path":
			if !strings.HasPrefix(a[1], "/") {
				a[1] = "/" + a[1]
			}
			sip003Opts.Path = a[1]
		case "obfs-host", "host":
			sip003Opts.Host = a[1]
		case "impl":
			sip003Opts.Impl = a[1]
		case "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify", "skipCertVerify", "skip_cert_verify":
			if bare || parseBoolFlag(a[1]) {
				sip003Opts.AllowInsecure = true
			}
		case "pinnedPeerCertSha256", "pinned_peer_cert_sha256":
			if a[1] != "" {
				sip003Opts.PinnedPeerCertSha256 = a[1]
			}
		case "fingerprint":
			if pin, err := coreObj.PinnedPeerCertSha256Hex(a[1]); err == nil && pin != "" {
				sip003Opts.PinnedPeerCertSha256 = pin
			}
		case "verifyPeerCertByName", "verify_peer_cert_by_name":
			if a[1] != "" {
				sip003Opts.VerifyPeerCertByName = a[1]
			}
		}
	}
	return sip003Opts
}
func ParseSip003(plugin string) Sip003 {
	var sip003 Sip003
	fields := strings.SplitN(plugin, ";", 2)
	switch fields[0] {
	case "obfs-local", "simpleobfs":
		sip003.Name = "simple-obfs"
	default:
		sip003.Name = fields[0]
	}
	if len(fields) == 2 {
		sip003.Opts = ParseSip003Opts(fields[1])
	}
	return sip003
}

func (s *Sip003) String() string {
	list := []string{s.Name}
	switch s.Name {
	case "simple-obfs":
		if s.Opts.Obfs != "" {
			list = append(list, "obfs="+s.Opts.Obfs)
		}
		if s.Opts.Host != "" {
			list = append(list, "obfs-host="+s.Opts.Host)
		}
		if s.Opts.Path != "" {
			list = append(list, "obfs-uri="+s.Opts.Path)
		}
		if s.Opts.Impl != "" {
			list = append(list, "impl="+s.Opts.Impl)
		}
		if s.Opts.PinnedPeerCertSha256 != "" {
			list = append(list, "pinnedPeerCertSha256="+s.Opts.PinnedPeerCertSha256)
		}
		if s.Opts.VerifyPeerCertByName != "" {
			list = append(list, "verifyPeerCertByName="+s.Opts.VerifyPeerCertByName)
		}
		if s.Opts.AllowInsecure {
			list = append(list, "allowInsecure=1")
		}
	case "v2ray-plugin":
		if s.Opts.Tls != "" {
			list = append(list, "tls")
		}
		if s.Opts.Obfs != "" {
			list = append(list, "mode="+s.Opts.Obfs)
		}
		if s.Opts.Host != "" {
			list = append(list, "host="+s.Opts.Host)
		}
		if s.Opts.Path != "" {
			list = append(list, "path="+s.Opts.Path)
		}
		if s.Opts.Impl != "" {
			list = append(list, "impl="+s.Opts.Impl)
		}
		if s.Opts.PinnedPeerCertSha256 != "" {
			list = append(list, "pinnedPeerCertSha256="+s.Opts.PinnedPeerCertSha256)
		}
		if s.Opts.VerifyPeerCertByName != "" {
			list = append(list, "verifyPeerCertByName="+s.Opts.VerifyPeerCertByName)
		}
		if s.Opts.AllowInsecure {
			list = append(list, "allowInsecure=1")
		}
	}
	return strings.Join(list, ";")
}
