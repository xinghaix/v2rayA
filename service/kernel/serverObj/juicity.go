package serverObj

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/v2rayA/v2rayA/kernel/coreObj"
)

func init() {
	FromLinkRegister("juicity", NewJuicity)
	EmptyRegister("juicity", func() (ServerObj, error) {
		return new(Juicity), nil
	})
}

type Juicity struct {
	Name     string `json:"name"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Link     string `json:"link"`
}

func NewJuicity(link string) (ServerObj, error) {
	return ParseJuicityURL(link)
}

func ParseJuicityURL(link string) (data *Juicity, err error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("%w: juicity link is not a valid URL; expected juicity://uuid:password@host:port", ErrInvalidParameter)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, fmt.Errorf("%w: juicity link for %q has a missing or invalid port; expected juicity://uuid:password@host:port", ErrInvalidParameter, u.Hostname())
	}
	return &Juicity{
		Name:     u.Fragment,
		Server:   u.Hostname(),
		Port:     port,
		Protocol: "juicity",
		Link:     link,
	}, nil
}

// juicitySettings holds the settings serialized into the hybrid-core xray config.
type juicitySettings struct {
	// Address is "host:port".
	Address           string `json:"address"`
	UUID              string `json:"uuid"`
	Password          string `json:"password"`
	SNI               string `json:"sni,omitempty"`
	CongestionControl string `json:"congestion_control,omitempty"`
	PinnedSHA256      string `json:"pinned_certchain_sha256,omitempty"`
}

func (s *Juicity) Configuration(info PriorInfo) (c Configuration, err error) {
	u, err := url.Parse(s.Link)
	if err != nil {
		return c, fmt.Errorf("juicity: parse link: %w", err)
	}

	uuid := ""
	password := ""
	if u.User != nil {
		uuid = u.User.Username()
		password, _ = u.User.Password()
	}
	q := u.Query()
	sni := q.Get("sni")
	congestion := q.Get("congestion_control")
	if congestion == "" {
		congestion = q.Get("congestionControl")
	}
	pinnedSHA := firstNonEmpty(q.Get("pinned_certchain_sha256"), q.Get("pinnedPeerCertSha256"))
	allowInsecure := parseAllowInsecure(q)
	effectivePin := effectiveAutoPin(pinnedSHA, "", allowInsecure, info.AutoPinnedCertSha256)

	settingsJSON, err := json.Marshal(juicitySettings{
		Address:           net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		UUID:              uuid,
		Password:          password,
		SNI:               sni,
		CongestionControl: congestion,
		PinnedSHA256:      effectivePin,
	})
	if err != nil {
		return c, fmt.Errorf("juicity: marshal settings: %w", err)
	}

	return Configuration{
		CoreOutbound: coreObj.OutboundObject{
			Tag:      info.Tag,
			Protocol: "juicity",
			Settings: coreObj.Settings{Inlined: settingsJSON},
		},
		UDPSupport: true,
	}, nil
}

func (s *Juicity) ExportToURL() string {
	return s.Link
}

func (s *Juicity) NeedPluginPort() bool {
	return false
}

func (s *Juicity) ProtoToShow() string {
	return fmt.Sprintf("Juicity")
}

func (s *Juicity) GetProtocol() string {
	return s.Protocol
}

func (s *Juicity) GetHostname() string {
	return s.Server
}

func (s *Juicity) GetPort() int {
	return s.Port
}

func (s *Juicity) GetName() string {
	return s.Name
}

func (s *Juicity) SetName(name string) {
	s.Name = name
}

func (s *Juicity) query() url.Values {
	if s.Link == "" {
		return nil
	}
	u, err := url.Parse(s.Link)
	if err != nil {
		return nil
	}
	return u.Query()
}

func (s *Juicity) IsSkipCertVerify() bool {
	return parseAllowInsecure(s.query())
}

func (s *Juicity) GetPinnedPeerCertSha256() string {
	q := s.query()
	return firstNonEmpty(q.Get("pinned_certchain_sha256"), q.Get("pinnedPeerCertSha256"))
}

func (s *Juicity) GetVerifyPeerCertByName() string {
	return ""
}

func (s *Juicity) CertPinTarget() (CertPinTarget, bool) {
	if s.Server == "" || s.Port <= 0 {
		return CertPinTarget{}, false
	}
	q := s.query()
	return CertPinTarget{
		Network:    "quic",
		Address:    s.Server,
		Port:       s.Port,
		ServerName: firstNonEmpty(q.Get("sni"), s.Server),
		ALPN:       []string{"h3"},
	}, true
}
