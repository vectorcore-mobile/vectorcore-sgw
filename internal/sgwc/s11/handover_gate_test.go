package s11

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"vectorcore-sgw/internal/gtpv2/ie"
	"vectorcore-sgw/internal/gtpv2/message"
	"vectorcore-sgw/internal/gtpv2/transport"
	"vectorcore-sgw/internal/sgwc/pfcpclient"
	"vectorcore-sgw/internal/sgwc/recovery"
	"vectorcore-sgw/internal/sgwc/session"
)

// blockingPFCPClient holds a Modify Bearer Request inside its PFCP update.
type blockingPFCPClient struct {
	fakePFCPClient
	entered chan struct{}
	resume  chan struct{}
}

func (f *blockingPFCPClient) ModifySessionOnPeer(context.Context, string, uint64, uint64, []pfcpclient.FARUpdate) error {
	close(f.entered)
	<-f.resume
	return nil
}

// notifyingGTPCConn reports each S11 request sent to the MME.
type notifyingGTPCConn struct {
	fakeGTPCConn
	sent chan struct{}
}

func (f *notifyingGTPCConn) Send(ctx context.Context, addr *net.UDPAddr, raw []byte) ([]byte, error) {
	resp, err := f.fakeGTPCConn.Send(ctx, addr, raw)
	close(f.sent)
	return resp, err
}

type handoverRun struct {
	h       *Handler
	mgr     *session.Manager
	sess    *session.SGWSession
	s5      *fakeS5CClient
	s11     *notifyingGTPCConn
	pfcp    *blockingPFCPClient
	mme     *net.UDPConn
	mbrDone chan struct{}
	cbDone  chan struct{}
	once    sync.Once
}

// startHandoverRun starts a Modify Bearer Request that blocks in PFCP, then a
// Create Bearer Request for the same default bearer.
func startHandoverRun(t *testing.T, indication *ie.IE) *handoverRun {
	t.Helper()
	mgr, sess := testCollisionSession(t)
	mme, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = mme.Close() })
	conn, err := transport.Listen("127.0.0.1:0", 1, 1, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s11Resp, err := message.MarshalCreateBearerResponse(sess.SGWS11FTEID.TEID, 1,
		ie.NewCause(ie.CauseMandatoryIEIncorrect, 0, 0, 0, nil),
		ie.NewBearerContext(0, ie.NewEBI(0), ie.NewCause(ie.CauseMandatoryIEIncorrect, 0, 0, 0, nil)))
	if err != nil {
		t.Fatalf("Marshal Create Bearer Response: %v", err)
	}
	r := &handoverRun{
		mgr: mgr, sess: sess, mme: mme,
		s5:      &fakeS5CClient{},
		s11:     &notifyingGTPCConn{fakeGTPCConn: fakeGTPCConn{resp: s11Resp}, sent: make(chan struct{})},
		pfcp:    &blockingPFCPClient{entered: make(chan struct{}), resume: make(chan struct{})},
		mbrDone: make(chan struct{}),
		cbDone:  make(chan struct{}),
	}
	r.h = &Handler{
		conn: r.s11, log: slog.New(slog.DiscardHandler), sessions: mgr,
		s5c: r.s5, pfcp: r.pfcp, recovery: recovery.New(0),
		cbTxns: make(map[createBearerTxnKey]*createBearerTxnState),
		cbFPs:  make(map[createBearerFingerprintKey]*createBearerTxnState),
	}
	t.Cleanup(r.finishModifyBearer)

	ies := []*ie.IE{ie.NewBearerContext(0, ie.NewEBI(5),
		ie.NewFTEID(0, ie.IFTypeS1UENB, 0xA0B0C0D0, netip.MustParseAddr("10.90.250.88")))}
	if indication != nil {
		ies = append(ies, indication)
	}
	mbHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest,
		TEID: sess.SGWS11FTEID.TEID, SequenceNumber: 0x20202}
	go func() {
		defer close(r.mbrDone)
		r.h.handleModifyBearerRequest(conn, mme.LocalAddr().(*net.UDPAddr), mbHdr, ies)
	}()
	<-r.pfcp.entered

	cbHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerRequest,
		TEID: sess.SGWS5CFTEID.TEID, SequenceNumber: 0x052206}
	raw, err := message.MarshalCreateBearerRequest(cbHdr.TEID, cbHdr.SequenceNumber, ie.NewEBI(5),
		ie.NewBearerContext(0, ie.NewEBI(0),
			ie.NewBearerTFT([]byte{0x21, 0x01, 0x02}),
			ie.NewFTEID(1, ie.IFTypeS5S8UPGW, 0x11223344, netip.MustParseAddr("10.90.252.92")),
			ie.NewBearerQoS(1, 5, 0, 5, 128000, 128000, 64000, 64000)))
	if err != nil {
		t.Fatalf("Marshal Create Bearer Request: %v", err)
	}
	go func() {
		defer close(r.cbDone)
		r.h.handleCreateBearer(&net.UDPAddr{IP: net.ParseIP("10.90.250.92"), Port: 2123}, cbHdr, raw)
	}()
	return r
}

// finishModifyBearer lets the Modify Bearer Request complete.
func (r *handoverRun) finishModifyBearer() {
	r.once.Do(func() { close(r.pfcp.resume) })
	<-r.mbrDone
	<-r.cbDone
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestCreateBearerDeferredDuringHandoverModifyBearer(t *testing.T) {
	r := startHandoverRun(t, ie.NewIndication(ie.IndicationHI))

	select {
	case <-r.cbDone:
		t.Fatal("Create Bearer Request finished while the handover Modify Bearer was in progress")
	case <-r.s11.sent:
		t.Fatal("Create Bearer Request reached the MME before the Modify Bearer Response")
	case <-time.After(100 * time.Millisecond):
	}

	r.once.Do(func() { close(r.pfcp.resume) })
	waitClosed(t, r.s11.sent, "Create Bearer Request to reach the MME")

	// The Modify Bearer Response must already be at the MME.
	buf := make([]byte, 2048)
	_ = r.mme.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := r.mme.Read(buf)
	if err != nil {
		t.Fatalf("no Modify Bearer Response before the Create Bearer Request: %v", err)
	}
	hdr, _, err := message.Parse(buf[:n])
	if err != nil || hdr.MessageType != message.MsgTypeModifyBearerResponse {
		t.Fatalf("first S11 message = %+v, err %v; want Modify Bearer Response", hdr, err)
	}
	waitClosed(t, r.cbDone, "Create Bearer handler")
	if r.s11.sends == nil {
		t.Fatal("Create Bearer Request was not sent to the MME")
	}
}

// Without HI the collision rules are unchanged.
func TestCreateBearerStillRejectedDuringOrdinaryModifyBearer(t *testing.T) {
	for name, ind := range map[string]*ie.IE{"no Indication": nil, "CRSI only": ie.NewIndication(0, ie.IndicationCRSI)} {
		t.Run(name, func(t *testing.T) {
			r := startHandoverRun(t, ind)
			waitClosed(t, r.cbDone, "Create Bearer rejection")
			assertBearerCauseResponse(t, r.s5.replies, message.MsgTypeCreateBearerResponse,
				r.sess.PGWControlFTEID.TEID, 0x052206, ie.CauseRequestRejected)
		})
	}
}

func TestCreateBearerSessionRemovedDuringHandoverWait(t *testing.T) {
	r := startHandoverRun(t, ie.NewIndication(ie.IndicationHI))
	time.Sleep(50 * time.Millisecond) // let the Create Bearer Request reach the wait
	r.mgr.Delete(r.sess.SessionID)
	r.finishModifyBearer()
	assertBearerCauseResponse(t, r.s5.replies, message.MsgTypeCreateBearerResponse,
		r.sess.PGWControlFTEID.TEID, 0x052206, ie.CauseContextNotFound)
	if len(r.s11.sends) != 0 {
		t.Fatalf("S11 sends = %d; want 0", len(r.s11.sends))
	}
}

func TestHandoverGates(t *testing.T) {
	a, b := &session.SGWSession{}, &session.SGWSession{}
	var g handoverGates
	if waited, opened := g.wait(a, time.Second, nil); waited || !opened {
		t.Fatalf("no holder: waited=%v opened=%v; want false, true", waited, opened)
	}
	first := g.hold([]*session.SGWSession{a})
	second := g.hold([]*session.SGWSession{a})
	if waited, _ := g.wait(b, time.Second, nil); waited {
		t.Fatal("another session was held back")
	}
	first()
	if waited, opened := g.wait(a, 10*time.Millisecond, nil); !waited || opened {
		t.Fatalf("second holder still active: waited=%v opened=%v; want true, false (timeout)", waited, opened)
	}
	done := make(chan struct{})
	close(done)
	if waited, opened := g.wait(a, time.Minute, done); !waited || opened {
		t.Fatalf("shutdown: waited=%v opened=%v; want true, false", waited, opened)
	}
	time.AfterFunc(10*time.Millisecond, second)
	if waited, opened := g.wait(a, 5*time.Second, nil); !waited || !opened {
		t.Fatalf("released: waited=%v opened=%v; want true, true", waited, opened)
	}
	if len(g.gates) != 0 {
		t.Fatalf("gates left behind: %d", len(g.gates))
	}
}
