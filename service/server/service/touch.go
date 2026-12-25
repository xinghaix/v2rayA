package service

import (
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func DeleteWhich(ws []*configure.Which) (err error) {
	var data *configure.Whiches
	// Deduplicate touches to delete
	data = configure.NewWhiches(ws)
	data = configure.NewWhiches(data.GetNonDuplicated())
	// Sort touches to delete, placing larger indices first to delete from back to front
	data.SortSameTypeReverse()
	touches := data.Get()
	// cssAfter is edited in place below; take a copy so the removals do not
	// shift entries under the list being iterated (both used to alias the
	// same backing array, leaving a stale duplicate at the tail after a
	// non-tail removal and panicking on the next touch)
	cssRaw := configure.GetConnectedServers()
	cssBefore := append([]*configure.NodeRef(nil), cssRaw.Get()...)
	cssAfter := make([]*configure.NodeRef, 0, len(cssBefore))
	for _, ref := range cssBefore {
		if ref == nil {
			continue
		}
		copyRef := *ref
		cssAfter = append(cssAfter, &copyRef)
	}
	subscriptionsIndexes := make([]int, 0, len(ws))
	serversIndexes := make([]int, 0, len(ws))
	bDeletedSubscription := false
	bDeletedServer := false
	removedAnyConnected := false
	for _, v := range touches {
		ind := v.ID - 1
		switch v.TYPE {
		case configure.SubscriptionType: // Here a subscription is being deleted
			for i := len(cssAfter) - 1; i >= 0; i-- {
				cs := cssAfter[i]
				if cs != nil && cs.TYPE == configure.SubscriptionServerType {
					if ind == cs.Sub {
						removedAnyConnected = true
						cssAfter = append(cssAfter[:i], cssAfter[i+1:]...)
					} else if ind < cs.Sub {
						cs.Sub--
					}
				}
			}
			subscriptionsIndexes = append(subscriptionsIndexes, ind)
			bDeletedSubscription = true
		case configure.ServerType:
			for i := len(cssAfter) - 1; i >= 0; i-- {
				cs := cssAfter[i]
				if cs != nil && cs.TYPE == configure.ServerType {
					if v.ID == cs.ID {
						removedAnyConnected = true
						cssAfter = append(cssAfter[:i], cssAfter[i+1:]...)
					} else if v.ID < cs.ID {
						cs.ID--
					}
				}
			}
			serversIndexes = append(serversIndexes, ind)
			bDeletedServer = true
		case configure.SubscriptionServerType:
			continue
		}
	}
	if !bDeletedSubscription {
		subscriptionsIndexes = nil
	}
	if !bDeletedServer {
		serversIndexes = nil
	}
	var deletedSubDBIDs []int64
	for _, idx := range subscriptionsIndexes {
		if sub := configure.GetSubscription(idx); sub != nil && sub.DatabaseID > 0 {
			deletedSubDBIDs = append(deletedSubDBIDs, sub.DatabaseID)
		}
	}
	if removedAnyConnected {
		CancelStartupAutoStart()
	}
	if err = configure.RemoveNodes(subscriptionsIndexes, serversIndexes, configure.NewNodeRefs(cssAfter)); err != nil {
		return err
	}
	for _, dbID := range deletedSubDBIDs {
		configure.ClearSubscriptionRuntimeError(dbID)
	}
	if removedAnyConnected && v2ray.ProcessManager.Running() {
		if err = v2ray.UpdateV2RayConfig(); err != nil {
			return err
		}
	}
	return nil
}
