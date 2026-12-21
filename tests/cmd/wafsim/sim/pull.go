package sim

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed/feedfake"
	"wafcore/internal/waf/providers/customfeed/customfeedfake"
	"wafcore/internal/waf/providers/fortigate/fortigatefake"
	"wafcore/internal/waf/providers/panos"
	"wafcore/internal/waf/providers/panos/panosfake"
)

const (
	fortigateFeed  = "sim_fortigate"
	panosList      = "sim_panos"
	customFeedList = "sim_custom_feed"
)

type puller struct {
	provider string
	feedID   string
	device   *feedfake.Device
	name     string
	settings map[string]string
}

func (s *Sim) pull(in puller) (*unit, error) {
	vault := "sim-" + in.provider
	secret := s.text(in.provider+"-device", 16)
	s.secret(vault, func() []byte { return []byte(in.name + ":" + secret + "\n") })
	in.device.Configure(s.opts.FeedURL+"/feeds/"+in.feedID+".txt", in.name, secret)
	in.device.SetClient(s.opts.DeviceClient)
	device := in.device
	made := &unit{
		entry: Entry{Settings: in.settings, Endpoint: s.opts.FeedURL, Evidence: waf.EvidenceMembership, Async: true},
		members: func() []Member {
			out := []Member{}
			for _, line := range device.Enforced() {
				out = append(out, Member{Address: line, RemoteRef: line})
			}
			return out
		},
		counts: func() (int, int) {
			state := device.State()
			return state.Downloads, state.Requests
		},
		version: func() int64 { return device.State().Version },
		delay: func(delay Delay) error {
			switch {
			case delay.Release:
				device.SetStale(false)
			case delay.Hold:
				device.SetStale(true)
			default:
				return ErrUnsupported
			}
			return nil
		},
		revoke: func() error {
			device.SetCredentials(in.name, token(16))
			return nil
		},
		restore: func() error {
			device.SetCredentials(in.name, secret)
			return nil
		},
		restart: func() error {
			device.Reset()
			return nil
		},
		refresh: func(ctx context.Context) error {
			limited, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := device.Refresh(limited); err != nil {
				return errors.New(device.State().Outcome)
			}
			return nil
		},
		offline: func(offline bool) error {
			device.SetOffline(offline)
			return nil
		},
	}
	if s.opts.Feeds != nil {
		made.seed = func(prefix netip.Prefix) error {
			if !prefix.IsSingleIP() {
				return ErrInput
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := s.opts.Feeds.Put(ctx, in.feedID, prefix.Addr(), customerNote)
			return err
		}
	}
	return made, nil
}

func (s *Sim) fortigate(Binding) (*unit, error) {
	s.secret("sim-fortigate-policy", func() []byte { return []byte("wafsim-policy-42\n") })
	return s.pull(puller{
		provider: "fortigate", feedID: fortigateFeed, device: fortigatefake.New(s.now), name: "sim-fortigate-fw",
		settings: map[string]string{"device_ref": ref("sim-fortigate"), "feed_id": fortigateFeed, "policy_ref": ref("sim-fortigate-policy"), "refresh_seconds": "60"},
	})
}

func (s *Sim) panos(Binding) (*unit, error) {
	feedID, err := panos.FeedID(panosList)
	if err != nil {
		return nil, err
	}
	s.secret("sim-panos-rule", func() []byte { return []byte("wafsim-rule-block\n") })
	return s.pull(puller{
		provider: "panos", feedID: feedID, device: panosfake.New(s.now), name: "sim-panos-fw",
		settings: map[string]string{"device_ref": ref("sim-panos"), "edl_name": panosList, "rule_ref": ref("sim-panos-rule"), "refresh_seconds": "300"},
	})
}

func (s *Sim) customFeed(Binding) (*unit, error) {
	return s.pull(puller{
		provider: "custom_feed", feedID: customFeedList, device: customfeedfake.New(s.now), name: "sim-custom-consumer",
		settings: map[string]string{"consumer_ref": ref("sim-custom_feed"), "feed_id": customFeedList, "refresh_seconds": "10"},
	})
}
