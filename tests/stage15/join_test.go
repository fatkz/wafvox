package stage15

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/tests/kit"
)

type joinToken struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Status  string `json:"status"`
	Uses    int    `json:"uses"`
	MaxUses *int   `json:"max_uses"`
	Token   string `json:"token"`
}

type listedAgent struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Inactive bool   `json:"inactive"`
	Origin   struct {
		Kind    string  `json:"kind"`
		TokenID *string `json:"join_token_id"`
		Label   *string `json:"label"`
	} `json:"origin"`
}

func field(t *testing.T, reply kit.Reply, want int, name string) string {
	t.Helper()
	if reply.Status != want {
		t.Fatalf("status %d, want %d: %s", reply.Status, want, reply.Body)
	}
	var body map[string]any
	kit.JSON(t, reply, &body)
	value, _ := body[name].(string)
	if value == "" {
		t.Fatalf("response has no %s field: %s", name, reply.Body)
	}
	return value
}

func link(t *testing.T) agentlink.Link {
	t.Helper()
	cfg := kit.TLS(t, "control", false)
	return agentlink.Link{Base: kit.Env(t, "CONTROL_AGENT_URL"), ServerName: "control", Roots: cfg.RootCAs, Timeout: 15 * time.Second}
}

func site(t *testing.T, p *kit.Panel) string {
	t.Helper()
	hostname := "lab.example.com"
	project := field(t, p.Do("POST", p.Org("/projects"), map[string]string{"name": "web"}), 201, "id")
	environment := field(t, p.Do("POST", p.Org("/projects/"+project+"/environments"), map[string]string{"name": "test", "kind": "test"}), 201, "id")
	id := field(t, p.Do("POST", p.Org("/environments/"+environment+"/sites"), map[string]string{"name": "shop", "hostname": hostname, "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}), 201, "id")
	if reply := p.Do("POST", p.Org("/sites/"+id+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		t.Fatalf("site verification: %d %s", reply.Status, reply.Body)
	}
	return id
}

func issue(t *testing.T, p *kit.Panel, siteID string, body map[string]any) joinToken {
	t.Helper()
	reply := p.Do("POST", p.Org("/sites/"+siteID+"/join-tokens"), body)
	if reply.Status != http.StatusCreated {
		t.Fatalf("join token: %d %s", reply.Status, reply.Body)
	}
	var out joinToken
	kit.JSON(t, reply, &out)
	if !strings.HasPrefix(out.Token, "wafj_") || out.ID == "" {
		t.Fatalf("the token must be shown once at creation: %s", reply.Body)
	}
	return out
}

func join(t *testing.T, token, name string) (*agentlink.Identity, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return link(t).Join(ctx, token, name, "1.0.0-test")
}

func refused(err error) bool {
	var rejected *agentlink.Rejected
	return errors.As(err, &rejected) && rejected.Status == http.StatusForbidden
}

func TestOneJoinTokenEnrolsReplicasUpToItsLimitAndNotOneMore(t *testing.T) {
	p := kit.SignUp(t, "Scale Out")
	siteID := site(t, p)
	token := issue(t, p, siteID, map[string]any{"label": "autoscale group", "expires_in_hours": 1, "max_uses": 2})
	var wait sync.WaitGroup
	var mutex sync.Mutex
	joined, turned, other := []*agentlink.Identity{}, 0, []error{}
	for _, name := range []string{"replica-a", "replica-b", "replica-c", "replica-d"} {
		wait.Add(1)
		go func(name string) {
			defer wait.Done()
			id, err := join(t, token.Token, name)
			mutex.Lock()
			defer mutex.Unlock()
			switch {
			case err == nil:
				joined = append(joined, id)
			case refused(err):
				turned++
			default:
				other = append(other, err)
			}
		}(name)
	}
	wait.Wait()
	if len(joined) != 2 || turned != 2 || len(other) != 0 {
		t.Fatalf("four replicas raced for two uses: %d joined, %d refused, other errors %v", len(joined), turned, other)
	}
	for _, id := range joined {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		beat, err := link(t).Heartbeat(ctx, id, "1.0.0-test", "", "ok")
		cancel()
		if err != nil {
			t.Fatalf("a joined replica could not report: %v (%+v)", err, beat)
		}
	}
	list := p.Do("GET", p.Org("/agents"), nil)
	var agents []listedAgent
	kit.JSON(t, list, &agents)
	fromToken := 0
	for _, agent := range agents {
		if agent.Origin.Kind == "join_token" && agent.Origin.TokenID != nil && *agent.Origin.TokenID == token.ID && agent.Origin.Label != nil && *agent.Origin.Label == "autoscale group" && agent.Status == "active" && !agent.Inactive {
			fromToken++
		}
	}
	if list.Status != http.StatusOK || fromToken != 2 {
		t.Fatalf("the agent list must show two replicas with their origin: %d %s", list.Status, list.Body)
	}
	tokens := p.Do("GET", p.Org("/sites/"+siteID+"/join-tokens"), nil)
	if tokens.Status != http.StatusOK || strings.Contains(string(tokens.Body), token.Token) || strings.Contains(string(tokens.Body), "wafj_") {
		t.Fatalf("the token list reveals a token: %d %s", tokens.Status, tokens.Body)
	}
	var listed []joinToken
	kit.JSON(t, tokens, &listed)
	if len(listed) != 1 || listed[0].Uses != 2 {
		t.Fatalf("token use count: %s", tokens.Body)
	}
}

func TestRevokedAndForgedJoinTokensAreRefusedTheSameWay(t *testing.T) {
	p := kit.SignUp(t, "Scale Guard")
	siteID := site(t, p)
	token := issue(t, p, siteID, map[string]any{"label": "short lived", "expires_in_hours": 1})
	analyst := p.Invite("security_analyst")
	if denied := analyst.Do("POST", p.Org("/sites/"+siteID+"/join-tokens"), map[string]any{"label": "mine", "expires_in_hours": 1}); denied.Status != http.StatusForbidden {
		t.Fatalf("an analyst created a join token: %d %s", denied.Status, denied.Body)
	}
	if revoked := p.Do("POST", p.Org("/sites/"+siteID+"/join-tokens/"+token.ID+"/revoke"), map[string]string{"reason": "group removed"}); revoked.Status != http.StatusOK {
		t.Fatalf("revocation: %d %s", revoked.Status, revoked.Body)
	}
	_, revokedErr := join(t, token.Token, "replica-late")
	forged := token.Token[:len(token.Token)-4] + "0000"
	if forged == token.Token {
		forged = token.Token[:len(token.Token)-4] + "1111"
	}
	_, forgedErr := join(t, forged, "replica-forged")
	if !refused(revokedErr) || !refused(forgedErr) {
		t.Fatalf("a revoked and a forged token must both be refused with 403: %v / %v", revokedErr, forgedErr)
	}
	var first, second *agentlink.Rejected
	errors.As(revokedErr, &first)
	errors.As(forgedErr, &second)
	if first.Code != second.Code || first.Code != "ENROLLMENT_REJECTED" {
		t.Fatalf("the refusal must not tell a revoked token from a forged one: %q / %q", first.Code, second.Code)
	}
	list := p.Do("GET", p.Org("/agents"), nil)
	if list.Status != http.StatusOK || strings.Contains(string(list.Body), "replica-late") || strings.Contains(string(list.Body), "replica-forged") {
		t.Fatalf("a refused replica appears in the agent list: %s", list.Body)
	}
}
