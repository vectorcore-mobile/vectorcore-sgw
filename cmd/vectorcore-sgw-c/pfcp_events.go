package main

import (
	"log/slog"

	"vectorcore-sgw/internal/sgwc/pfcpclient"
	"vectorcore-sgw/internal/sgwc/session"
)

// onPFCPPeerState logs SGW-U reachability changes. A Down peer keeps its session
// bindings: lost heartbeats do not mean the SGW-U lost its sessions. Only a changed
// Recovery Time Stamp (TS 29.244 Rel-15 §7.4.2) does; the client compares it on every
// heartbeat and on re-association, and reports it through onPFCPPeerRestart.
func onPFCPPeerState(log *slog.Logger, peerName, peerAddr string, state pfcpclient.PeerState) {
	if state != pfcpclient.PeerStateDown {
		return
	}
	log.Warn("PFCP peer down; keeping SGW-U session bindings until a restart is confirmed",
		"peer", peerName, "addr", peerAddr)
}

// onPFCPPeerRestart drops the bindings of a restarted SGW-U, whose sessions are gone.
func onPFCPPeerRestart(log *slog.Logger, sessions *session.Manager, peerName, peerAddr string, oldTS, newTS uint32) {
	invalidated := sessions.InvalidatePFCPBindingsForPeer(peerName, peerAddr)
	log.Warn("PFCP peer restart detected; invalidated stale SGW-U session bindings",
		"peer", peerName,
		"addr", peerAddr,
		"old_recovery_ts", oldTS,
		"new_recovery_ts", newTS,
		"sessions", invalidated)
}
