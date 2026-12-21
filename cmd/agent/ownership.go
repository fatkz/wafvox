package main

import (
	"sync"
	"time"

	"wafcore/internal/agentlink"
)

const ownerRefresh = 10 * time.Second

type taskOwner struct {
	dir  func() string
	now  func() time.Time
	mu   sync.Mutex
	id   string
	read time.Time
}

func newTaskOwner() *taskOwner {
	return &taskOwner{dir: stateDir, now: time.Now}
}

func (o *taskOwner) current() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	at := o.now()
	if !o.read.IsZero() && at.Sub(o.read) < ownerRefresh {
		return o.id
	}
	o.id, o.read = "", at
	if identity, err := agentlink.Load(o.dir()); err == nil {
		o.id = identity.AgentID
	}
	return o.id
}
