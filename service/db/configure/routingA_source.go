package configure

import "github.com/v2rayA/v2rayA/db"

type RoutingASource struct {
	URL           string `json:"url"`
	DirectUpdate  bool   `json:"directUpdate"`
	IntervalHours int    `json:"intervalHours"`
}

func GetRoutingASource() (source RoutingASource) {
	_ = db.Get("system", "routingASource", &source)
	if source.IntervalHours <= 0 {
		source.IntervalHours = 24
	}
	return
}

var routingASourceWake = make(chan struct{}, 1)

// RoutingASourceWakeCh returns a notification channel signaled whenever
// SetRoutingASource persists a change.
func RoutingASourceWakeCh() <-chan struct{} {
	return routingASourceWake
}

func notifyRoutingASourceChanged() {
	select {
	case routingASourceWake <- struct{}{}:
	default:
	}
}

func SetRoutingASource(source RoutingASource) error {
	if err := db.Set("system", "routingASource", source); err != nil {
		return err
	}
	notifyRoutingASourceChanged()
	return nil
}
