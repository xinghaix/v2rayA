package serverObj

import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func init() {
	FromLinkRegister("http", NewHTTP)
	FromLinkRegister("https", NewHTTP)
	FromLinkRegister("http-proxy", NewHTTP)
	FromLinkRegister("https-proxy", NewHTTP)
	EmptyRegister("http", func() (ServerObj, error) {
		return new(HTTP), nil
	})
	EmptyRegister("https", func() (ServerObj, error) {
		return new(HTTP), nil
	})
	EmptyRegister("http-proxy", func() (ServerObj, error) {
		return new(HTTP), nil
	})
	EmptyRegister("https-proxy", func() (ServerObj, error) {
		return new(HTTP), nil
	})
}

type HTTP struct {
	Name                 string `json:"name"`
	Server               string `json:"server"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	Sni                  string `json:"sni,omitempty"`
	PinnedPeerCertSha256 string `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName,omitempty"`
	AllowInsecure        bool   `json:"allowInsecure,omitempty"`
	Protocol             string `json:"protocol"`
}

func isAllowedHTTPSProxyQueryKey(key string) bool {
	switch key {
	case "sni", "peer",
		"allowInsecure", "allow_insecure", "insecure",
		"skip-cert-verify", "skipCertVerify", "skip_cert_verify",
		"pinnedPeerCertSha256", "pinned_peer_cert_sha256",
		"verifyPeerCertByName", "verify_peer_cert_by_name":
		return true
	default:
		return false
	}
}

func NewHTTP(link string) (ServerObj, error) {
	return ParseHttpURL(link)
}

func ParseHttpURL(u string) (data *HTTP, err error) {
	t, err := url.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("%w: http proxy link is not a valid URL; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter)
	}
	isHTTPS := t.Scheme == "https-proxy" || t.Scheme == "https"
	// A proxy link is scheme://[user:pass@]host[:port][#name]. Anything with
	// a path or unrecognized query is almost always a subscription URL pasted
	// into the wrong box, so name that instead of returning a bare parameter error.
	if t.Path != "" && t.Path != "/" {
		return nil, fmt.Errorf("%w: http proxy link for %q has a path or query; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter, t.Hostname())
	}
	if t.RawQuery != "" {
		if !isHTTPS {
			return nil, fmt.Errorf("%w: http proxy link for %q has a path or query; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter, t.Hostname())
		}
		for k := range t.Query() {
			if !isAllowedHTTPSProxyQueryKey(k) {
				return nil, fmt.Errorf("%w: http proxy link for %q has a path or query; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter, t.Hostname())
			}
		}
	}
	// A default port only makes sense with a host to connect to; an empty
	// hostname used to be rejected by the port conversion.
	if t.Hostname() == "" {
		return nil, fmt.Errorf("%w: http proxy link has no server address; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter)
	}
	// An absent port falls through to the per-scheme default below.
	port := 0
	if p := t.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return nil, fmt.Errorf("%w: http proxy link for %q has an invalid port; expected http-proxy://[user:pass@]host:port", ErrInvalidParameter, t.Hostname())
		}
	}
	data = &HTTP{
		Name:   t.Fragment,
		Server: t.Hostname(),
		Port:   port,
	}
	if t.User != nil && len(t.User.String()) > 0 {
		data.Username = t.User.Username()
		data.Password, _ = t.User.Password()
	}
	switch t.Scheme {
	case "https-proxy", "https":
		data.Protocol = "https"
		if data.Port == 0 {
			data.Port = 443
		}
		q := t.Query()
		data.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"))
		data.PinnedPeerCertSha256 = firstNonEmpty(q.Get("pinnedPeerCertSha256"), q.Get("pinned_peer_cert_sha256"))
		data.VerifyPeerCertByName = firstNonEmpty(q.Get("verifyPeerCertByName"), q.Get("verify_peer_cert_by_name"))
		data.AllowInsecure = parseAllowInsecure(q)
	case "http-proxy", "http":
		data.Protocol = "http"
		if data.Port == 0 {
			data.Port = 80
		}
	default:
		data.Protocol = t.Scheme
	}
	return data, nil
}

func (h *HTTP) Configuration(info PriorInfo) (c Configuration, err error) {
	server := coreObj.Server{Address: h.Server, Port: h.Port}
	if h.Username != "" {
		server.Users = []coreObj.OutboundUser{{User: h.Username, Pass: h.Password}}
	}
	var streamSettings *coreObj.StreamSettings
	if h.Protocol == "https" {
		effectivePin := effectiveAutoPin(h.PinnedPeerCertSha256, h.VerifyPeerCertByName, h.AllowInsecure, info.AutoPinnedCertSha256)
		pins, err := coreObj.PinnedPeerCertSha256Hex(effectivePin)
		if err != nil {
			return Configuration{}, err
		}
		streamSettings = &coreObj.StreamSettings{
			Security: "tls",
			TLSSettings: &coreObj.TLSSettings{
				ServerName:           firstNonEmpty(h.Sni, h.Server),
				PinnedPeerCertSha256: pins,
				VerifyPeerCertByName: h.VerifyPeerCertByName,
			},
		}
	}
	return Configuration{
		CoreOutbound: coreObj.OutboundObject{
			Tag:            info.Tag,
			Protocol:       "http",
			Settings:       coreObj.Settings{Servers: []coreObj.Server{server}},
			StreamSettings: streamSettings,
		},
		UDPSupport: false,
	}, nil
}

func (h *HTTP) ExportToURL() string {
	var user *url.Userinfo
	if h.Username != "" && h.Password != "" {
		user = url.UserPassword(h.Username, h.Password)
	}
	u := &url.URL{
		Scheme:   h.Protocol,
		User:     user,
		Host:     net.JoinHostPort(h.Server, strconv.Itoa(h.Port)),
		Fragment: h.Name,
	}
	if h.Protocol == "https" {
		q := url.Values{}
		setValue(&q, "sni", h.Sni)
		setValue(&q, "pinnedPeerCertSha256", h.PinnedPeerCertSha256)
		setValue(&q, "verifyPeerCertByName", h.VerifyPeerCertByName)
		if h.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (h *HTTP) NeedPluginPort() bool {
	return false
}

func (h *HTTP) ProtoToShow() string {
	return h.Protocol
}

func (h *HTTP) GetProtocol() string {
	return h.Protocol
}

func (h *HTTP) GetHostname() string {
	return h.Server
}

func (h *HTTP) GetPort() int {
	return h.Port
}

func (h *HTTP) GetName() string {
	return h.Name
}

func (h *HTTP) SetName(name string) {
	h.Name = name
}

func (h *HTTP) IsSkipCertVerify() bool {
	return h.Protocol == "https" && h.AllowInsecure
}

func (h *HTTP) GetPinnedPeerCertSha256() string {
	return h.PinnedPeerCertSha256
}

func (h *HTTP) GetVerifyPeerCertByName() string {
	return h.VerifyPeerCertByName
}

func (h *HTTP) CertPinTarget() (CertPinTarget, bool) {
	if h.Protocol != "https" || h.Server == "" || h.Port <= 0 {
		return CertPinTarget{}, false
	}
	return CertPinTarget{
		Network:    "tcp",
		Address:    h.Server,
		Port:       h.Port,
		ServerName: firstNonEmpty(h.Sni, h.Server),
	}, true
}
