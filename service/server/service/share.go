package service

import (
	"fmt"
	"strings"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
)

func GetSharingAddress(w *configure.NodeRef) (addr string, err error) {
	if w == nil {
		return "", fmt.Errorf("no server was given to share")
	}
	if w.TYPE == configure.SubscriptionType {
		ind := w.ID - 1
		sub := configure.GetSubscription(ind)
		if ind < 0 || sub == nil {
			return "", common.Coded("SUBSCRIPTION_NOT_FOUND", fmt.Errorf("subscription #%d does not exist; reload the page", w.ID), map[string]interface{}{"id": w.ID})
		}
		if sub.IsLocal() {
			links := make([]string, 0, len(sub.Servers))
			for _, s := range sub.Servers {
				if s.ServerObj != nil {
					if link := s.ServerObj.ExportToURL(); link != "" {
						links = append(links, link)
					}
				}
			}
			addr = strings.Join(links, "\n")
		} else {
			addr = sub.Address
		}
	} else {
		var tsr *configure.ServerRaw
		tsr, err = w.LocateServerRaw()
		if err != nil {
			return
		}
		addr = tsr.ServerObj.ExportToURL()
		if addr == "" {
			return "", fmt.Errorf("server %q has no shareable link; re-import it", tsr.ServerObj.GetName())
		}
	}
	return
}
