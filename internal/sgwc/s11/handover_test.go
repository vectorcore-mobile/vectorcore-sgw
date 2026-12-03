package s11

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	sgwcconfig "vectorcore-sgw/internal/config/sgwc"
	"vectorcore-sgw/internal/gtpv2/ie"
	"vectorcore-sgw/internal/gtpv2/message"
	"vectorcore-sgw/internal/gtpv2/transport"
	"vectorcore-sgw/internal/sgwc/bearer"
	"vectorcore-sgw/internal/sgwc/peerhealth"
	"vectorcore-sgw/internal/sgwc/pfcpclient"
	"vectorcore-sgw/internal/sgwc/recovery"
	"vectorcore-sgw/internal/sgwc/session"
)

// failingPFCPClient fails every downlink update.
type failingPFCPClient struct{ fakePFCPClient }

func (f *failingPFCPClient) ModifySessionOnPeer(context.Context, string, uint64, uint64, []pfcpclient.FARUpdate) error {
	f.modifies++
	return errors.New("PFCP down")
}

type handoverEnv struct {
	h       *Handler
	mgr     *session.Manager
	sess    *session.SGWSession
	s5      *fakeS5CClient
	pfcp    *fakePFCPClient
	metrics *fakeNSAMetrics
	conn    *transport.Conn
	mme     *net.UDPConn
}

func newHandoverEnv(t *testing.T) *handoverEnv {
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
	cfg := sgwcconfig.Default()
	cfg.GTPC.NSADCNR.Enabled = true
	cfg.GTPC.NSADCNR.ForwardSecondaryRATUsageReports = true
	e := &handoverEnv{mgr: mgr, sess: sess, s5: &fakeS5CClient{}, pfcp: &fakePFCPClient{},
		metrics: &fakeNSAMetrics{}, conn: conn, mme: mme}
	e.h = &Handler{cfg: cfg, log: slog.New(slog.DiscardHandler), sessions: mgr,
		s5c: e.s5, pfcp: e.pfcp, recovery: recovery.New(0), nsaMetrics: e.metrics}
	return e
}

// modifyBearer runs one S11 Modify Bearer Request and returns the response's
// message-level cause and Bearer Context count.
func (e *handoverEnv) modifyBearer(t *testing.T, ebis []uint8, extra ...*ie.IE) (cause uint8, bearers int) {
	t.Helper()
	var ies []*ie.IE
	for _, ebi := range ebis {
		ies = append(ies, ie.NewBearerContext(0, ie.NewEBI(ebi),
			ie.NewFTEID(0, ie.IFTypeS1UENB, 0xA0B0C0D0, netip.MustParseAddr("10.90.250.88"))))
	}
	hdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest,
		TEID: e.sess.SGWS11FTEID.TEID, SequenceNumber: 0x20202}
	e.h.handleModifyBearerRequest(e.conn, e.mme.LocalAddr().(*net.UDPAddr), hdr, append(ies, extra...))
	buf := make([]byte, 2048)
	_ = e.mme.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := e.mme.Read(buf)
	if err != nil {
		t.Fatalf("no Modify Bearer Response: %v", err)
	}
	rh, rIEs, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	resp, err := message.ParseModifyBearerResponse(rh, rIEs)
	if err != nil {
		t.Fatalf("ParseModifyBearerResponse: %v", err)
	}
	cause, err = resp.Cause.CauseValue()
	if err != nil {
		t.Fatalf("CauseValue: %v", err)
	}
	return cause, len(resp.BearerContexts)
}

var hiIE = func() *ie.IE { return ie.NewIndication(ie.IndicationHI) }

func TestHandoverModifyBearerForwardedBeforeAnsweringMME(t *testing.T) {
	e := newHandoverEnv(t)
	e.s5.handoverFn = func(context.Context) (uint8, error) {
		if e.pfcp.modifies != 1 {
			t.Errorf("PFCP updates before S5 = %d; want 1", e.pfcp.modifies)
		}
		_ = e.mme.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := e.mme.Read(make([]byte, 2048)); err == nil {
			t.Error("MME was answered before the PGW")
		}
		return ie.CauseRequestAccepted, nil
	}
	cause, bearers := e.modifyBearer(t, []uint8{5}, hiIE())
	if cause != ie.CauseRequestAccepted || bearers != 1 {
		t.Fatalf("cause = %d, bearers = %d; want accepted with 1", cause, bearers)
	}
	if len(e.s5.handovers) != 1 || e.s5.modifyBearerCalls != 0 {
		t.Fatalf("S5 handover = %d, report = %d; want 1 and 0", len(e.s5.handovers), e.s5.modifyBearerCalls)
	}
	if got := e.s5.handovers[0]; got.sess != e.sess || fmt.Sprint(got.ebis) != "[5]" || len(got.reports) != 0 {
		t.Fatalf("handover call = %+v", got)
	}
	if len(e.metrics.forwardedCauses) != 0 {
		t.Fatal("report metric counted without reports")
	}
}

func TestModifyBearerWithoutHIIsNotForwarded(t *testing.T) {
	for name, extra := range map[string][]*ie.IE{"no Indication": nil, "CRSI only": {ie.NewIndication(0, ie.IndicationCRSI)}} {
		t.Run(name, func(t *testing.T) {
			e := newHandoverEnv(t)
			cause, bearers := e.modifyBearer(t, []uint8{5}, extra...)
			if cause != ie.CauseRequestAccepted || bearers != 1 || len(e.s5.handovers) != 0 || e.s5.modifyBearerCalls != 0 {
				t.Fatalf("cause=%d bearers=%d handovers=%d reports=%d", cause, bearers, len(e.s5.handovers), e.s5.modifyBearerCalls)
			}
		})
	}
}

func TestHandoverModifyBearerPGWFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause uint8
		err   error
		want  uint8
		ok    bool
	}{
		{"partially accepted", ie.CauseRequestAcceptedPartially, nil, ie.CauseRequestAccepted, true},
		{"rejected", ie.CauseNoResourcesAvailable, nil, ie.CauseNoResourcesAvailable, false},
		{"N3 exhausted", 0, fmt.Errorf("s5c send MBReq: %w", transport.ErrNoResponse), ie.CauseRemotePeerNotResponding, false},
		{"deadline", 0, fmt.Errorf("s5c send MBReq: %w", context.DeadlineExceeded), ie.CauseRemotePeerNotResponding, false},
		{"shutdown", 0, context.Canceled, ie.CauseSystemFailure, false},
		{"local error", 0, errors.New("build failed"), ie.CauseSystemFailure, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHandoverEnv(t)
			e.s5.handoverFn = func(context.Context) (uint8, error) { return tc.cause, tc.err }
			cause, bearers := e.modifyBearer(t, []uint8{5}, hiIE())
			wantBearers := 0
			if tc.ok {
				wantBearers = 1
			}
			if cause != tc.want || bearers != wantBearers {
				t.Fatalf("cause = %d, bearers = %d; want %d, %d", cause, bearers, tc.want, wantBearers)
			}
			// No rollback of the downlink update toward the eNB.
			if e.pfcp.modifies != 1 || e.sess.GetBearer(5).ENBS1UFTEID.TEID != 0xA0B0C0D0 {
				t.Fatalf("PFCP updates = %d, eNB TEID = 0x%X; want 1 update kept", e.pfcp.modifies, e.sess.GetBearer(5).ENBS1UFTEID.TEID)
			}
		})
	}
}

func TestHandoverModifyBearerSkippedWhenAllBearersFail(t *testing.T) {
	e := newHandoverEnv(t)
	e.h.pfcp = &failingPFCPClient{}
	report := ie.NewSecondaryRATUsageDataReport([]byte{0x01, 0x05})
	cause, bearers := e.modifyBearer(t, []uint8{5}, ie.NewIndication(ie.IndicationHI, ie.IndicationCRSI), report)
	if cause != ie.CauseSystemFailure || bearers != 1 {
		t.Fatalf("cause = %d, bearers = %d; want per-bearer failure", cause, bearers)
	}
	if len(e.s5.handovers) != 0 || e.s5.modifyBearerCalls != 1 {
		t.Fatalf("handover = %d, report = %d; want 0 and 1", len(e.s5.handovers), e.s5.modifyBearerCalls)
	}
	if ind := e.s5.lastModifyBearer.Indication; ind.HasHI() || !ind.HasCRSI() {
		t.Fatalf("report Indication = %+v; want HI cleared, CRSI kept", ind)
	}
}

func TestHandoverModifyBearerCarriesReportsInOneMessage(t *testing.T) {
	e := newHandoverEnv(t)
	report := ie.NewSecondaryRATUsageDataReport([]byte{0x01, 0x05})
	cause, _ := e.modifyBearer(t, []uint8{5}, hiIE(), report)
	if cause != ie.CauseRequestAccepted || len(e.s5.handovers) != 1 || e.s5.modifyBearerCalls != 0 {
		t.Fatalf("cause=%d handover=%d report=%d", cause, len(e.s5.handovers), e.s5.modifyBearerCalls)
	}
	if len(e.s5.handovers[0].reports) != 1 || e.metrics.forwardedCount != 1 {
		t.Fatalf("reports sent = %d, counted = %d; want 1 and 1", len(e.s5.handovers[0].reports), e.metrics.forwardedCount)
	}

	e = newHandoverEnv(t)
	e.h.cfg.GTPC.NSADCNR.ForwardSecondaryRATUsageReports = false
	e.modifyBearer(t, []uint8{5}, hiIE(), report)
	if len(e.s5.handovers) != 1 || len(e.s5.handovers[0].reports) != 0 || e.metrics.forwardedCount != 0 {
		t.Fatal("reports sent or counted although forwarding is disabled")
	}
}

func TestHandoverModifyBearerBlockedWhenPGWDown(t *testing.T) {
	e := newHandoverEnv(t)
	e.h.cfg.GTPC.PGWFailure.BlockNewProceduresToDownPGW = true
	peers := peerhealth.NewTable(slog.New(slog.DiscardHandler))
	pgw := &net.UDPAddr{IP: net.ParseIP("10.90.250.92"), Port: 2123}
	peers.Observe(peerhealth.RolePGW, pgw, message.MsgTypeModifyBearerResponse, 1, nil)
	for seq := uint32(2); seq <= 4; seq++ {
		peers.MarkEchoTimeout(peerhealth.RolePGW, pgw.String(), seq, peerhealth.ProbeConfig{
			SuspectAfterMissed: 2, DownAfterMissed: 3, DegradedRTT: 500 * time.Millisecond})
	}
	e.h.peerHealth = peers
	cause, bearers := e.modifyBearer(t, []uint8{5}, hiIE(), ie.NewSecondaryRATUsageDataReport([]byte{0x01, 0x05}))
	if cause != ie.CauseSystemFailure || bearers != 0 {
		t.Fatalf("cause = %d, bearers = %d; want System failure, none", cause, bearers)
	}
	if len(e.s5.handovers) != 0 || e.s5.modifyBearerCalls != 0 || len(e.metrics.forwardedCauses) != 0 {
		t.Fatal("message sent or counted although the PGW is down")
	}
}

func TestHandoverModifyBearerOnlyForOwningPDN(t *testing.T) {
	e := newHandoverEnv(t)
	ims, _, err := e.mgr.Create(session.CreateParams{
		IMSI: e.sess.IMSI, APN: "ims", RATType: 6, ServingNetwork: "311-435",
		MMEControlFTEID: e.sess.MMEControlFTEID, ReuseSGWS11FTEID: e.sess.SGWS11FTEID, DefaultEBI: 6, QCI: 5,
		ARP: bearer.ARP{PriorityLevel: 1},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if ims.SGWS11FTEID.TEID != e.sess.SGWS11FTEID.TEID {
		t.Fatalf("test setup: PDN sessions do not share the S11 TEID")
	}
	ims.PGWControlFTEID = session.FTEID{TEID: 0x80190009, IPv4: netip.MustParseAddr("10.90.250.93")}
	ims.PFCP = e.sess.PFCP
	if cause, _ := e.modifyBearer(t, []uint8{6}, hiIE()); cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d; want accepted", cause)
	}
	if len(e.s5.handovers) != 1 || e.s5.handovers[0].sess != ims {
		t.Fatalf("handover calls = %+v; want only the ims session", e.s5.handovers)
	}
}

func TestCreateBearerDeferredDuringHandoverS5Exchange(t *testing.T) {
	e := newHandoverEnv(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	e.s5.handoverFn = func(context.Context) (uint8, error) {
		close(entered)
		<-resume
		return ie.CauseNoResourcesAvailable, nil
	}
	mbDone := make(chan struct{})
	go func() {
		defer close(mbDone)
		e.modifyBearer(t, []uint8{5}, hiIE())
	}()
	waitClosed(t, entered, "the S5 exchange to start")
	waited := make(chan bool, 1)
	go func() { waited <- e.h.waitForHandover(e.sess, 1, 5) }()
	select {
	case <-waited:
		t.Fatal("Create Bearer not held during the S5 exchange")
	case <-time.After(50 * time.Millisecond):
	}
	close(resume) // the PGW rejects; the wait must still end
	waitClosed(t, mbDone, "Modify Bearer to finish")
	select {
	case got := <-waited:
		if !got {
			t.Fatal("wait was not recorded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Create Bearer still held after the handover failed")
	}
}
