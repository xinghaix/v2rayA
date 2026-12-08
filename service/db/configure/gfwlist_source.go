package configure

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/v2rayA/v2rayA/db"
)

func GetGFWListCustomLink() (link string) {
	_ = db.Get("system", "gfwListCustomLink", &link)
	return strings.TrimSpace(link)
}

func SetGFWListCustomLink(link string) error {
	link = strings.TrimSpace(link)
	if link == "" {
		return db.Delete("system", "gfwListCustomLink")
	}
	return db.Set("system", "gfwListCustomLink", link)
}

func ValidateGFWListCustomLink(link string) error {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil
	}
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("custom download link must start with http:// or https://")
	}
	return nil
}
