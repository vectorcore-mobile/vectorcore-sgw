package main

import (
	"log/slog"
	"net/netip"
	"testing"

	"vectorcore-sgw/internal/sgwc/pfcpclient"
	"vectorcore-sgw/internal/sgwc/session"
)

func TestPFCPBindingSurvivesPeerDownButNotRestart(t *testing.T) {
	const name, addr = "sgwu-a", "192.0.2.10:8805"
	mgr := session.NewManager()
	sess, _, err := mgr.Create(session.CreateParams{IMSI: "001010123456789", APN: "ims", DefaultEBI: 6})
	if err != nil {
		t.Fatal(err)
	}
	sess.SetPFCPBinding(session.PFCPSessionBinding{
		LocalFSEID:  session.FSEID{SEID: 101, IPv4: netip.MustParseAddr("192.0.2.1")},
		SGWUFSEID:   session.FSEID{SEID: 202, IPv4: netip.MustParseAddr("192.0.2.10")},
		SGWUName:    name,
		SGWUAddr:    addr,
		Established: true,
	})

	onPFCPPeerState(slog.Default(), name, addr, pfcpclient.PeerStateDown)
	onPFCPPeerState(slog.Default(), name, addr, pfcpclient.PeerStateEstablished)
	if b := sess.PFCPBinding(); !b.Established || b.SGWUFSEID.SEID != 202 {
		t.Fatalf("binding after Down/Established = %+v; want kept", b)
	}

	onPFCPPeerRestart(slog.Default(), mgr, name, addr, 100, 200)
	if b := sess.PFCPBinding(); b.Established || b.SGWUFSEID.SEID != 0 {
		t.Fatalf("binding after restart = %+v; want cleared", b)
	}
}
