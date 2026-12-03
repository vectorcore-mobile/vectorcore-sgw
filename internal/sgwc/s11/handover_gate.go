package s11

import (
	"sync"
	"time"

	"vectorcore-sgw/internal/sgwc/session"
)

// handoverGates makes a PGW Create Bearer Request wait while the same PDN
// session has a Modify Bearer Request with Handover Indication in progress.
// Without it the request overlaps the Modify Bearer procedure and is rejected,
// or reaches the MME ahead of the Modify Bearer Response.
// The zero value is ready to use.
type handoverGates struct {
	mu    sync.Mutex
	gates map[*session.SGWSession]*handoverGate
}

type handoverGate struct {
	holders int
	open    chan struct{} // closed when the last holder is done
}

// hold closes the gate for sessions. The returned function reopens it and must
// be called exactly once.
func (g *handoverGates) hold(sessions []*session.SGWSession) (release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.gates == nil {
		g.gates = make(map[*session.SGWSession]*handoverGate)
	}
	for _, sess := range sessions {
		gate := g.gates[sess]
		if gate == nil {
			gate = &handoverGate{open: make(chan struct{})}
			g.gates[sess] = gate
		}
		gate.holders++
	}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, sess := range sessions {
			gate := g.gates[sess]
			gate.holders--
			if gate.holders == 0 {
				delete(g.gates, sess)
				close(gate.open)
			}
		}
	}
}

// wait blocks until the gate for sess is open, done is closed, or timeout
// passes. waited is false if the gate was already open; opened is false if it
// is still closed on return.
func (g *handoverGates) wait(sess *session.SGWSession, timeout time.Duration, done <-chan struct{}) (waited, opened bool) {
	g.mu.Lock()
	gate := g.gates[sess]
	g.mu.Unlock()
	if gate == nil {
		return false, true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-gate.open:
		return true, true
	case <-timer.C:
	case <-done:
	}
	return true, false
}

// sessionsOwningEBIs returns the PDN sessions under an SGW S11 TEID that own
// ebis, each once, or defaultSess if none is found.
func (h *Handler) sessionsOwningEBIs(sgwS11TEID uint32, ebis []uint8, defaultSess *session.SGWSession) []*session.SGWSession {
	seen := make(map[*session.SGWSession]bool)
	var owners []*session.SGWSession
	for _, ebi := range ebis {
		if sess := h.sessions.FindByS11TEIDAndBearer(sgwS11TEID, ebi); sess != nil && !seen[sess] {
			seen[sess] = true
			owners = append(owners, sess)
		}
	}
	if len(owners) == 0 && defaultSess != nil {
		owners = append(owners, defaultSess)
	}
	return owners
}

// waitForHandover holds back a PGW Create Bearer Request until the Modify
// Bearer Response of a handover in progress has been sent to the MME.
func (h *Handler) waitForHandover(sess *session.SGWSession, seq uint32, lbi uint8) (waited bool) {
	var done <-chan struct{}
	if h.baseCtx != nil {
		done = h.baseCtx.Done()
	}
	start := time.Now()
	waited, opened := h.handovers.wait(sess, h.operationTimeout(), done)
	if !waited {
		return false
	}
	args := []any{
		"session_id", sess.SessionID,
		"imsi", sess.IMSI,
		"apn", sess.APN,
		"seq", seq,
		"linked_ebi", lbi,
		"waited_ms", time.Since(start).Milliseconds(),
	}
	if opened {
		h.log.Info("S5C: Create Bearer Request deferred until handover Modify Bearer completed", args...)
	} else {
		h.log.Warn("S5C: Create Bearer Request wait for handover Modify Bearer ended early", args...)
	}
	return true
}
