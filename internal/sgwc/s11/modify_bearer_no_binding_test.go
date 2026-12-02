package s11

import (
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-sgw/internal/gtpv2/ie"
	"vectorcore-sgw/internal/gtpv2/message"
	"vectorcore-sgw/internal/gtpv2/transport"
	"vectorcore-sgw/internal/sgwc/recovery"
	"vectorcore-sgw/internal/sgwc/session"
)

func TestModifyBearerWithoutPFCPBindingThenReattach(t *testing.T) {
	mgr := session.NewManager()
	params := session.CreateParams{
		IMSI: "001010123456789", APN: "ims", DefaultEBI: 6, QCI: 5,
		MMEControlFTEID: session.FTEID{TEID: 0x11223344, IPv4: netip.MustParseAddr("127.0.0.1")},
	}
	sess, _, err := mgr.Create(params)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Listen("127.0.0.1:0", 1, 1, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	mme, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer mme.Close() //nolint:errcheck
	pfcp := &fakePFCPClient{}
	h := &Handler{log: slog.Default(), sessions: mgr, pfcp: pfcp, recovery: recovery.New(0)}

	raw, err := message.Marshal(message.Header{
		Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest,
		TEID: sess.SGWS11FTEID.TEID, SequenceNumber: 0x20204,
	}, []*ie.IE{ie.NewBearerContext(0, ie.NewEBI(6),
		ie.NewFTEID(0, ie.IFTypeS1UENB, 0xA0B0C0D0, netip.MustParseAddr("10.90.250.88")))})
	if err != nil {
		t.Fatal(err)
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	h.handleModifyBearerRequest(conn, mme.LocalAddr().(*net.UDPAddr), hdr, ies)

	buf := make([]byte, 2048)
	mme.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	n, _, err := mme.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, respIEs, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := ie.FindFirst(respIEs, ie.TypeCause).CauseValue(); c != ie.CauseContextNotFound {
		t.Fatalf("message cause = %d; want 64", c)
	}
	children, err := ie.FindFirst(respIEs, ie.TypeBearerContext).ChildIEs()
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := ie.FindFirst(children, ie.TypeCause).CauseValue(); c != ie.CauseContextNotFound {
		t.Fatalf("bearer cause = %d; want 64", c)
	}
	if pfcp.modifies != 0 {
		t.Fatalf("PFCP modifies = %d; want 0", pfcp.modifies)
	}

	// Re-attach replaces the kept session.
	fresh, evicted, err := mgr.Create(params)
	if err != nil {
		t.Fatal(err)
	}
	if evicted != sess || mgr.Count() != 1 || fresh == sess {
		t.Fatalf("re-attach did not replace kept session: evicted=%v count=%d", evicted, mgr.Count())
	}
}
