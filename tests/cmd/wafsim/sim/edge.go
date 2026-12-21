package sim

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/akamai/akamaifake"
	"wafcore/internal/waf/providers/awswaf/awswaffake"
	"wafcore/internal/waf/providers/azurefd/azurefdfake"
	"wafcore/internal/waf/providers/cloudflare/cloudflarefake"
	"wafcore/internal/waf/providers/edgeone/edgeonefake"
	"wafcore/internal/waf/providers/fastly/fastlyfake"
	"wafcore/internal/waf/providers/gcarmor/gcarmorfake"
	"wafcore/internal/waf/providers/ociwaf/ociwaffake"
)

const (
	customerNote = "customer record"
	heldPolls    = 1 << 30
	heldTime     = 24 * time.Hour

	akamaiContract = "3-WAFSIM1"
	akamaiGroup    = int64(123456)
	akamaiList     = "123456_WAFSIMBLOCK"
	akamaiPolicy   = "wsim_139571"
	akamaiRule     = int64(60036360)
	akamaiConfig   = int64(43253)
	akamaiHost     = "akab-wafsim.luna.akamaiapis.net"

	ociRegion      = "eu-frankfurt-1"
	ociCompartment = "ocid1.compartment.oc1..aaaaaaaawafsimcompartment00000000000000000000000000001"
	ociList        = "ocid1.webappfirewallnetworkaddresslist.oc1.eu-frankfurt-1.amaaaaaawafsimlist0000000000000000000000000000000001"
	ociPolicy      = "ocid1.webappfirewallpolicy.oc1.eu-frankfurt-1.amaaaaaawafsimpolicy000000000000000000000000000000001"
	ociTenancy     = "ocid1.tenancy.oc1..aaaaaaaawafsimtenancy000000000000000000000000000000001"
	ociUser        = "ocid1.user.oc1..aaaaaaaawafsimuser0000000000000000000000000000000000001"

	edgeZone  = "zone-2c2r77pc3796"
	edgeGroup = int64(38300)
	edgeRule  = "1492837231"
)

func awsKind(status int) string {
	switch {
	case status == http.StatusTooManyRequests:
		return "TooManyRequestsException"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "AccessDeniedException"
	case status == http.StatusConflict || status == http.StatusPreconditionFailed:
		return "WAFOptimisticLockException"
	case status >= 500:
		return "WAFInternalErrorException"
	}
	return "WAFInvalidParameterException"
}

func plainOrCIDR(prefix netip.Prefix) string {
	return canonical(prefix)
}

func (s *Sim) cloudflare(binding Binding) (*unit, error) {
	fake := cloudflarefake.New(s.now, cloudflarefake.WithPrefix("/cloudflare"))
	fake.SetScope(binding.Host, binding.Method, binding.Path)
	s.secret("sim-cloudflare", func() []byte { return []byte(cloudflarefake.Token) })
	made := &unit{
		entry: Entry{
			Settings: map[string]string{
				"account_id": cloudflarefake.AccountID, "zone_id": cloudflarefake.ZoneID, "list_id": cloudflarefake.ListID,
				"rule_id": cloudflarefake.RuleID, "token_ref": ref("sim-cloudflare"),
			},
			Endpoint: s.url("/cloudflare"), RouteScope: true, Evidence: waf.EvidenceMembership, Async: true,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, item := range fake.Items() {
				out = append(out, Member{Address: item.IP, Marker: item.Comment, RemoteRef: item.ID})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Calls()) },
		seed: func(prefix netip.Prefix) error {
			fake.Seed(plainOrCIDR(prefix), customerNote)
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailWrite(status, retry, "sim")
			return nil
		},
		drop: func() error {
			fake.DropResponse()
			return nil
		},
		delay: func(delay Delay) error {
			switch {
			case delay.Release:
				fake.Release()
			case delay.Hold:
				fake.Delay(heldPolls)
			case delay.Seconds > 0:
				return ErrUnsupported
			default:
				fake.Delay(delay.Polls)
			}
			return nil
		},
		revoke: func() error {
			fake.Revoke()
			return nil
		},
		scope: func(next Binding) error {
			fake.SetScope(next.Host, next.Method, next.Path)
			return nil
		},
		restart: func() error {
			fake.Restart()
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				fake.Seed(member.Address, member.Marker)
			}
		},
	}
	return made, nil
}

func (s *Sim) aws(binding Binding) (*unit, error) {
	fake := awswaffake.New(s.now, awswaffake.WithPrefix("/aws_waf"))
	fake.SetScope(binding.Host, binding.Method, binding.Path)
	s.secret("sim-aws_waf", func() []byte {
		raw, _ := json.Marshal(map[string]string{"access_key_id": awswaffake.AccessKeyID, "secret_access_key": awswaffake.SecretKey})
		return raw
	})
	made := &unit{
		entry: Entry{
			Settings: map[string]string{
				"scope": "REGIONAL", "region": awswaffake.Region, "ip_set_name": awswaffake.IPSetName, "ip_set_id": awswaffake.IPSetID,
				"web_acl_id": awswaffake.WebACLName + "/" + awswaffake.WebACLID, "rule_id": awswaffake.RuleName, "role_ref": ref("sim-aws_waf"),
			},
			Endpoint: s.url("/aws_waf"), RouteScope: true, Evidence: waf.EvidenceMembership,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, item := range fake.Addresses() {
				out = append(out, Member{Address: item, RemoteRef: item})
			}
			return out
		},
		counts: func() (int, int) { return fake.Updates(), len(fake.Calls()) },
		seed: func(prefix netip.Prefix) error {
			if !prefix.Addr().Is4() {
				return ErrInput
			}
			fake.Seed(cidr(prefix))
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, awsKind(status), retry)
			return nil
		},
		drop: func() error {
			fake.DropResponse()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Seconds > 0 {
				return ErrUnsupported
			}
			fake.DelayVisibility(delay.Polls)
			return nil
		},
		revoke: func() error {
			fake.Revoke()
			return nil
		},
		scope: func(next Binding) error {
			fake.SetScope(next.Host, next.Method, next.Path)
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				fake.Seed(member.RemoteRef)
			}
		},
	}
	return made, nil
}

func (s *Sim) armor(binding Binding) (*unit, error) {
	der := s.keep("google_cloud_armor-key", func() []byte {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return x509.MarshalPKCS1PrivateKey(key)
	})
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, err
	}
	fake := gcarmorfake.New(s.now, gcarmorfake.WithPrefix("/google_cloud_armor"), gcarmorfake.WithKey(key))
	bind := func(next Binding) {
		fake.SetRule(gcarmorfake.Rule{Priority: gcarmorfake.Priority, Action: "deny(403)", Expression: gcarmorfake.Expression(gcarmorfake.Group, next.Host, next.Method, next.Path)})
	}
	bind(binding)
	s.secret("sim-google_cloud_armor", fake.KeyJSON)
	settings := fake.Settings()
	settings["identity_ref"] = ref("sim-google_cloud_armor")
	made := &unit{
		entry:   Entry{Settings: settings, Endpoint: s.url("/google_cloud_armor"), RouteScope: true, Evidence: waf.EvidenceMembership, Async: true},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, item := range fake.Items() {
				out = append(out, Member{Address: item, RemoteRef: item})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			if !prefix.Addr().Is4() {
				return ErrInput
			}
			fake.Seed(cidr(prefix))
			return nil
		},
		fail: func(status int, retry string) error {
			if retry == "" {
				fake.FailNextWrite(status)
				return nil
			}
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Polls > 0 {
				return ErrUnsupported
			}
			fake.Delay(time.Duration(delay.Seconds) * time.Second)
			return nil
		},
		revoke: func() error {
			fake.Revoke()
			return nil
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
		restart: func() error {
			fake.Restart()
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				fake.Seed(member.RemoteRef)
			}
		},
	}
	return made, nil
}

func (s *Sim) azure(binding Binding) (*unit, error) {
	fake := azurefdfake.New(s.now, azurefdfake.WithPrefix("/azure_front_door"))
	bind := func(next Binding) {
		fake.Edit(func(policy map[string]any) {
			rule := azurefdfake.Rule(policy, azurefdfake.RuleName)
			for variable, value := range map[string]string{"RequestHeader": next.Host, "RequestMethod": next.Method, "RequestUri": next.Path} {
				if condition := azurefdfake.Condition(rule, "Equal", variable); condition != nil {
					condition["matchValue"] = []any{value}
				}
			}
		})
		fake.SetAssociations(azurefdfake.SecurityPolicy, azurefdfake.PolicyID(), azurefdfake.Association{
			Domains: []string{fake.DomainID("customdomains", azurefdfake.Domain, next.Host)}, Patterns: []string{"/*"},
		})
	}
	bind(binding)
	s.secret("sim-azure_front_door", fake.Identity)
	settings := fake.Settings()
	settings["identity_ref"] = ref("sim-azure_front_door")
	made := &unit{
		entry:   Entry{Settings: settings, Endpoint: s.url("/azure_front_door"), RouteScope: true, Evidence: waf.EvidenceMembership, Async: true},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, value := range fake.Values() {
				if value != azurefdfake.Placeholder {
					out = append(out, Member{Address: value, RemoteRef: value})
				}
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			fake.Seed(cidr(prefix))
			return nil
		},
		fail: func(status int, retry string) error {
			if retry == "" {
				fake.FailNextWrite(status)
				return nil
			}
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Polls > 0 {
				return ErrUnsupported
			}
			fake.Provision(time.Duration(delay.Seconds) * time.Second)
			return nil
		},
		revoke: func() error {
			fake.Revoke()
			return nil
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
		restart: func() error {
			fake.Restart()
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				fake.Seed(member.RemoteRef)
			}
		},
	}
	return made, nil
}

func (s *Sim) fastly(binding Binding) (*unit, error) {
	fake := fastlyfake.New(s.now, fastlyfake.WithPrefix("/fastly_edge_acl"))
	bind := func(next Binding) {
		fake.SetCondition(fastlyfake.Condition{Name: fastlyfake.ConditionName, Statement: fastlyfake.Statement(fastlyfake.ACLName, next.Host, next.Method, next.Path), Type: "REQUEST"})
	}
	bind(binding)
	s.secret("sim-fastly_edge_acl", func() []byte { return []byte(fastlyfake.Token) })
	settings := fake.Settings()
	settings["token_ref"] = ref("sim-fastly_edge_acl")
	insert := func(prefix netip.Prefix, note string) {
		fake.Seed(prefix.Addr().String(), prefix.Bits(), false, note)
	}
	made := &unit{
		entry:   Entry{Settings: settings, Endpoint: s.url("/fastly_edge_acl"), RouteScope: true, Evidence: waf.EvidenceMembership},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, entry := range fake.Entries() {
				if entry.Negated {
					continue
				}
				out = append(out, Member{Address: entry.IP + "/" + strconv.Itoa(entry.Subnet), Marker: entry.Comment, RemoteRef: entry.ID})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			insert(prefix, customerNote)
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Polls > 0 {
				return ErrUnsupported
			}
			fake.Delay(time.Duration(delay.Seconds) * time.Second)
			return nil
		},
		revoke: func() error {
			fake.Revoke()
			return nil
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
		restart: func() error {
			fake.Restart()
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				if prefix, ok := parse(member.Address); ok {
					insert(prefix, member.Marker)
				}
			}
		},
	}
	return made, nil
}

func (s *Sim) akamai(binding Binding) (*unit, error) {
	fake := akamaifake.New(s.now, akamaifake.WithPrefix("/akamai_client_lists"))
	clientToken := "akab-" + s.text("akamai-client", 12)
	clientSecret := s.text("akamai-key", 24)
	accessToken := "akab-" + s.text("akamai-access", 12)
	fake.AddClient(clientToken, clientSecret, accessToken)
	fake.SeedList(akamaiList, akamaiContract, akamaiGroup, "IP")
	bind := func(next Binding) {
		fake.SetConfig(akamaifake.Config{
			ID: akamaiConfig, StagingVersion: 7, ProductionVersion: 6, Policies: []string{akamaiPolicy},
			Rules: []akamaifake.CustomRule{{ID: akamaiRule, Name: "wafsim block", Operation: "AND", Conditions: []akamaifake.Condition{
				{Type: "clientListMatch", PositiveMatch: true, Value: []string{akamaiList}},
				{Type: "hostMatch", PositiveMatch: true, Value: []string{next.Host}},
				{Type: "requestMethodMatch", PositiveMatch: true, Value: []string{next.Method}},
				{Type: "pathMatch", PositiveMatch: true, Value: []string{next.Path}},
			}}},
			Actions: map[string]map[int64]string{akamaiPolicy: {akamaiRule: "deny"}},
		})
	}
	bind(binding)
	s.secret("sim-akamai_client_lists", func() []byte {
		raw, _ := json.Marshal(map[string]string{"host": akamaiHost, "client_token": clientToken, "client_secret": clientSecret, "access_token": accessToken})
		return raw
	})
	made := &unit{
		entry: Entry{
			Settings: map[string]string{
				"contract": akamaiContract, "group": strconv.FormatInt(akamaiGroup, 10), "list_id": akamaiList, "network": "STAGING",
				"policy": akamaiPolicy, "edgegrid_ref": ref("sim-akamai_client_lists"),
			},
			Endpoint: s.url("/akamai_client_lists"), RouteScope: true, Evidence: waf.EvidenceMembership, Async: true,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, item := range fake.Items(akamaiList) {
				out = append(out, Member{Address: item.Value, Marker: item.Description, RemoteRef: item.Value})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			fake.SeedItem(akamaiList, akamaifake.Item{Value: plainOrCIDR(prefix), Description: customerNote})
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			switch {
			case delay.Release:
				fake.CompleteActivations()
				fake.DelayActivation(false)
			case delay.Hold:
				fake.DelayActivation(true)
			default:
				return ErrUnsupported
			}
			return nil
		},
		revoke: func() error {
			fake.Revoke(clientToken)
			return nil
		},
		restore: func() error {
			fake.AddClient(clientToken, clientSecret, accessToken)
			return nil
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
	}
	return made, nil
}

func ociKey(fake *ociwaffake.Server, keyID string, fields map[string]string) error {
	block, _ := pem.Decode([]byte(fields["private_key_pem"]))
	if block == nil {
		return errors.New("could not decode the OCI key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return errors.New("OCI key is not RSA")
	}
	fake.AddKey(keyID, &key.PublicKey)
	return nil
}

func (s *Sim) oci(binding Binding) (*unit, error) {
	fake := ociwaffake.New(s.now, ociwaffake.WithPrefix("/oci_waf"))
	fresh := false
	principal := s.secret("sim-oci_waf", func() []byte {
		fresh = true
		return fake.Principal(ociTenancy, ociUser)
	})
	var fields map[string]string
	if err := json.Unmarshal(principal, &fields); err != nil {
		return nil, err
	}
	keyID := ociTenancy + "/" + ociUser + "/" + fields["fingerprint"]
	if !fresh {
		if err := ociKey(fake, keyID, fields); err != nil {
			return nil, err
		}
	}
	fake.SeedList(ociList, ociCompartment)
	bind := func(next Binding) {
		condition := fmt.Sprintf("i_equals(http.request.host, '%s') && http.request.method == '%s' && http.request.url.path == '%s' && address_in_network_address_list(connection.source.address, ['%s'])", next.Host, next.Method, next.Path, ociList)
		fake.SetPolicy(ociwaffake.Policy{
			ID: ociPolicy, Compartment: ociCompartment, State: "ACTIVE",
			Actions: []ociwaffake.Action{{Name: "block403", Type: "RETURN_HTTP_RESPONSE", Code: 403}, {Name: "allow", Type: "ALLOW"}, {Name: "check", Type: "CHECK"}},
			Rules:   []ociwaffake.Rule{{Name: "wafsim-block", ActionName: "block403", Condition: condition}},
		})
	}
	bind(binding)
	fake.AttachFirewall(ociPolicy, ociCompartment, "ACTIVE")
	made := &unit{
		entry: Entry{
			Settings: map[string]string{
				"region": ociRegion, "compartment_id": ociCompartment, "network_address_list_id": ociList, "policy_id": ociPolicy, "principal_ref": ref("sim-oci_waf"),
			},
			Endpoint: s.url("/oci_waf"), RouteScope: true, Evidence: waf.EvidenceMembership, Async: true,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, item := range fake.Addresses(ociList) {
				out = append(out, Member{Address: item, RemoteRef: item})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			fake.SeedAddress(ociList, cidr(prefix))
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			switch {
			case delay.Release:
				fake.DelayWork(0)
				fake.CompleteWork()
			case delay.Hold:
				fake.DelayWork(heldPolls)
			case delay.Seconds > 0:
				return ErrUnsupported
			default:
				fake.DelayWork(delay.Polls)
			}
			return nil
		},
		revoke: func() error {
			fake.Revoke(keyID)
			return nil
		},
		restore: func() error {
			return ociKey(fake, keyID, fields)
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
	}
	return made, nil
}

func (s *Sim) edgeone(binding Binding) (*unit, error) {
	fake := edgeonefake.New(s.now, edgeonefake.WithPrefix("/tencent_edgeone"))
	secretID := "SIMID" + s.text("edgeone-id", 12)
	secretKey := s.text("edgeone-key", 16)
	fake.AddCredential(secretID, secretKey)
	fake.SeedGroup(edgeZone, edgeGroup, "wafsim-block")
	group := strconv.FormatInt(edgeGroup, 10)
	bind := func(next Binding) {
		condition := "${http.request.ip} in ${security.ip_group['" + group + "'@'" + edgeZone + "']} and ${http.request.host} in ['" + next.Host + "'] and ${http.request.method} in ['" + next.Method + "'] and ${http.request.uri.path} in ['" + next.Path + "']"
		fake.SetRule(edgeZone, edgeonefake.Rule{ID: edgeRule, Name: "wafsim block", Condition: condition, Action: "Deny", Enabled: "on", RuleType: "PreciseMatchRule"})
	}
	bind(binding)
	s.secret("sim-tencent_edgeone", func() []byte {
		raw, _ := json.Marshal(map[string]string{"secret_id": secretID, "secret_key": secretKey})
		return raw
	})
	made := &unit{
		entry: Entry{
			Settings: map[string]string{"zone_id": edgeZone, "ip_group_id": group, "rule_id": edgeRule, "credential_ref": ref("sim-tencent_edgeone")},
			Endpoint: s.url("/tencent_edgeone"), RouteScope: true, Evidence: waf.EvidenceMembership,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, value := range fake.Values(edgeZone, edgeGroup) {
				out = append(out, Member{Address: value, RemoteRef: value})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Requests()) },
		seed: func(prefix netip.Prefix) error {
			fake.SeedEntry(edgeZone, edgeGroup, cidr(prefix))
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropNextWrite()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Seconds > 0 {
				return ErrUnsupported
			}
			fake.DelayVisibility(delay.Polls)
			return nil
		},
		revoke: func() error {
			fake.Revoke(secretID)
			return nil
		},
		restore: func() error {
			fake.AddCredential(secretID, secretKey)
			return nil
		},
		scope: func(next Binding) error {
			bind(next)
			return nil
		},
	}
	return made, nil
}
