package s5c

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"vectorcore-sgw/internal/gtpv2/ie"
	"vectorcore-sgw/internal/gtpv2/message"
	"vectorcore-sgw/internal/gtpv2/transport"
	"vectorcore-sgw/internal/sgwc/bearer"
	"vectorcore-sgw/internal/sgwc/peerhealth"
	"vectorcore-sgw/internal/sgwc/session"
)

// TestBuildCSReqMandatoryIEs verifies that buildCSReq produces a wire message
// containing all M (mandatory) IEs per TS 29.274 Rel-15 Table 7.2.1-1, S5/S8-C column.
// Specifically: RAT Type (M), Sender F-TEID inst 0 (M), APN (M), PDN Type (M),
// PAA (M), AMBR (M), Bearer Context inst 0 (M with EBI + BearerQoS).
func TestBuildCSReqMandatoryIEs(t *testing.T) {
	s11req := makeS11CSReq(t)
	sgwIP, _ := netip.ParseAddr("10.1.0.1")
	const sgwS5CTEID = 0xABCD1234

	raw, err := buildCSReq(s11req, sgwS5CTEID, sgwIP, 42, nil, bearer.FTEID{})
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}

	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h.MessageType != message.MsgTypeCreateSessionRequest {
		t.Errorf("MessageType = %d; want %d", h.MessageType, message.MsgTypeCreateSessionRequest)
	}
	// Header TEID must be 0 on initial CSReq (PGW TEID unknown) per §5.5.1.
	if h.TEID != 0 {
		t.Errorf("header TEID = 0x%08X; want 0x00000000", h.TEID)
	}
	if h.SequenceNumber != 42 {
		t.Errorf("SequenceNumber = %d; want 42", h.SequenceNumber)
	}

	// Verify mandatory IEs per Table 7.2.1-1.
	for _, tc := range []struct {
		name     string
		ieType   uint8
		instance uint8
	}{
		{"RAT Type (M)", ie.TypeRATType, 0},
		{"Sender F-TEID inst 0 (M)", ie.TypeFTEID, 0},
		{"APN (M)", ie.TypeAPN, 0},
		{"PDN Type (M)", ie.TypePDNType, 0},
		{"PAA (M)", ie.TypePAA, 0},
		{"AMBR (M)", ie.TypeAMBR, 0},
		{"Bearer Context inst 0 (M)", ie.TypeBearerContext, 0},
	} {
		if ie.FindInstance(ies, tc.ieType, tc.instance) == nil {
			t.Errorf("mandatory IE missing: %s (type %d inst %d)", tc.name, tc.ieType, tc.instance)
		}
	}
}

// TestBuildCSReqSenderFTEIDWire verifies the Sender F-TEID wire encoding in the
// S5/S8-C CSReq per TS 29.274 §8.22 Figure 8.22-1.
//
// Expected wire layout for instance=0, IFType=IFTypeS5S8CSGW(6), TEID=0xABCD1234, IP=10.1.0.1:
//
//	Value[0] = 0x80 | 0x06 = 0x86  (V4=1, InterfaceType=6)
//	Value[1-4] = 0xAB, 0xCD, 0x12, 0x34
//	Value[5-8] = 10, 1, 0, 1
func TestBuildCSReqSenderFTEIDWire(t *testing.T) {
	s11req := makeS11CSReq(t)
	sgwIP, _ := netip.ParseAddr("10.1.0.1")
	const sgwS5CTEID = 0xABCD1234

	raw, err := buildCSReq(s11req, sgwS5CTEID, sgwIP, 1, nil, bearer.FTEID{})
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}

	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	fteidIE := ie.FindInstance(ies, ie.TypeFTEID, 0)
	if fteidIE == nil {
		t.Fatal("Sender F-TEID (instance 0) not found")
	}

	// Per §8.22 Figure 8.22-1: Value[0] = V4(bit7) | IfType(bits5-0).
	want := []byte{
		0x80 | ie.IFTypeS5S8CSGW, // 0x86: V4=1, InterfaceType=6
		0xAB, 0xCD, 0x12, 0x34,   // TEID big-endian
		10, 1, 0, 1, // IPv4
	}
	if len(fteidIE.Value) != len(want) {
		t.Fatalf("F-TEID value length = %d; want %d", len(fteidIE.Value), len(want))
	}
	for i, b := range want {
		if fteidIE.Value[i] != b {
			t.Errorf("F-TEID Value[%d] = 0x%02X; want 0x%02X", i, fteidIE.Value[i], b)
		}
	}
}

// TestBuildCSReqHeaderTEIDZero verifies the header TEID is 0 on the initial
// Create Session Request to PGW, per TS 29.274 §5.5.1 (PGW TEID not yet known).
func TestBuildCSReqHeaderTEIDZero(t *testing.T) {
	s11req := makeS11CSReq(t)
	sgwIP, _ := netip.ParseAddr("10.1.0.1")

	raw, err := buildCSReq(s11req, 0xDEADBEEF, sgwIP, 1, nil, bearer.FTEID{})
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}
	h, _, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h.TEID != 0 {
		t.Errorf("header TEID = 0x%08X; want 0x00000000 (§5.5.1)", h.TEID)
	}
}

// TestBuildCSReqConditionalIEsForwarded verifies that Conditional IEs (IMSI, MSISDN, MEI,
// Serving Network, ULI, PCO) are forwarded when present in the S11 CSReq, and
// absent from the S5/S8-C CSReq when not present.
func TestBuildCSReqConditionalIEsForwarded(t *testing.T) {
	s11req := makeS11CSReq(t)
	s11req.ULI = &ie.IE{Type: ie.TypeULI, Value: []byte{0x01, 0x02}} // stub ULI
	s11req.PCO = &ie.IE{Type: ie.TypePCO, Value: []byte{0x80, 0x00}} // stub PCO

	sgwIP, _ := netip.ParseAddr("10.1.0.1")
	raw, err := buildCSReq(s11req, 0x1111, sgwIP, 1, nil, bearer.FTEID{})
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	for _, tc := range []struct {
		name   string
		ieType uint8
		want   bool
	}{
		{"IMSI (C, present)", ie.TypeIMSI, true},
		{"MSISDN (C, absent)", ie.TypeMSISDN, false},
		{"MEI (C, absent)", ie.TypeMEI, false},
		{"Serving Network (C, present)", ie.TypeServingNetwork, true},
		{"ULI (C, present)", ie.TypeULI, true},
		{"PCO (C, present)", ie.TypePCO, true},
	} {
		found := ie.FindFirst(ies, tc.ieType) != nil
		if found != tc.want {
			if tc.want {
				t.Errorf("%s: IE not forwarded but should be", tc.name)
			} else {
				t.Errorf("%s: IE unexpectedly present", tc.name)
			}
		}
	}
}

func TestBuildCSReqPolicyContextIEsForwarded(t *testing.T) {
	s11req := makeS11CSReq(t)
	s11req.APNRestriction = &ie.IE{Type: ie.TypeAPNRestriction, Value: []byte{0x00}}
	s11req.UETimeZone = &ie.IE{Type: ie.TypeUETimeZone, Value: []byte{0x0A, 0x01}}
	s11req.ChargingChars = &ie.IE{Type: ie.TypeChargingChars, Value: []byte{0x08, 0x00}}

	sgwIP, _ := netip.ParseAddr("10.1.0.1")
	raw, err := buildCSReq(s11req, 0x1111, sgwIP, 1, nil, bearer.FTEID{})
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	for _, tc := range []struct {
		name  string
		typ   uint8
		value []byte
	}{
		{"APN Restriction", ie.TypeAPNRestriction, []byte{0x00}},
		{"UE Time Zone", ie.TypeUETimeZone, []byte{0x0A, 0x01}},
		{"Charging Characteristics", ie.TypeChargingChars, []byte{0x08, 0x00}},
	} {
		got := ie.FindFirst(ies, tc.typ)
		if got == nil {
			t.Fatalf("%s IE type %d not forwarded", tc.name, tc.typ)
		}
		if got.Instance != 0 {
			t.Errorf("%s instance = %d; want 0", tc.name, got.Instance)
		}
		if string(got.Value) != string(tc.value) {
			t.Errorf("%s value = % X; want % X", tc.name, got.Value, tc.value)
		}
	}
}

func TestParseCreateSessionRequestPreservesPolicyContextIEs(t *testing.T) {
	hdr := message.Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    message.MsgTypeCreateSessionRequest,
		SequenceNumber: 1,
	}
	ies := makeS11CSReqIEs()
	ies = append(ies,
		&ie.IE{Type: ie.TypeAPNRestriction, Value: []byte{0x00}},
		&ie.IE{Type: ie.TypeUETimeZone, Value: []byte{0x0A, 0x01}},
		&ie.IE{Type: ie.TypeChargingChars, Value: []byte{0x08, 0x00}},
	)

	req, err := message.ParseCreateSessionRequest(hdr, ies)
	if err != nil {
		t.Fatalf("ParseCreateSessionRequest: %v", err)
	}
	if req.APNRestriction == nil || string(req.APNRestriction.Value) != string([]byte{0x00}) {
		t.Fatalf("APNRestriction not preserved: %#v", req.APNRestriction)
	}
	if req.UETimeZone == nil || string(req.UETimeZone.Value) != string([]byte{0x0A, 0x01}) {
		t.Fatalf("UETimeZone not preserved: %#v", req.UETimeZone)
	}
	if req.ChargingChars == nil || string(req.ChargingChars.Value) != string([]byte{0x08, 0x00}) {
		t.Fatalf("ChargingChars not preserved: %#v", req.ChargingChars)
	}
}

func TestDescribeCauseDecodesConditionalIEMissingOffendingIE(t *testing.T) {
	causeIE := ie.NewCause(103, 0, 0, 0, &ie.IE{Type: ie.TypeAPNRestriction})

	got := describeCause(causeIE)
	if got.CauseText != "Conditional IE missing" {
		t.Errorf("CauseText = %q; want %q", got.CauseText, "Conditional IE missing")
	}
	if got.OffendingIEType != ie.TypeAPNRestriction {
		t.Errorf("OffendingIEType = %d; want %d", got.OffendingIEType, ie.TypeAPNRestriction)
	}
	if got.OffendingIEName != "APN Restriction" {
		t.Errorf("OffendingIEName = %q; want APN Restriction", got.OffendingIEName)
	}
	if got.OffendingIEInstance != 0 {
		t.Errorf("OffendingIEInstance = %d; want 0", got.OffendingIEInstance)
	}
}

// TestBuildCSReqNoUserPlaneFTEID verifies that S5/S8-U SGW F-TEID is NOT included
// in the bearer context when the PFCP-allocated TEID is zero.
func TestBuildCSReqNoUserPlaneFTEID(t *testing.T) {
	s11req := makeS11CSReq(t)
	sgwIP, _ := netip.ParseAddr("10.1.0.1")

	raw, err := buildCSReq(s11req, 0x1234, sgwIP, 1, nil, bearer.FTEID{}) // zero FTEID → omit
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	bcIE := ie.FindInstance(ies, ie.TypeBearerContext, 0)
	if bcIE == nil {
		t.Fatal("Bearer Context not found")
	}
	children, err := bcIE.ChildIEs()
	if err != nil {
		t.Fatalf("ChildIEs: %v", err)
	}

	// TEID=0: no FTEID in bearer context.
	if ie.FindFirst(children, ie.TypeFTEID) != nil {
		t.Error("Bearer Context contains F-TEID — must be omitted when SGW-U TEID is zero")
	}
	if ie.FindFirst(children, ie.TypeEBI) == nil {
		t.Error("Bearer Context missing EBI (M per Table 7.2.1-2)")
	}
	if ie.FindFirst(children, ie.TypeBearerQoS) == nil {
		t.Error("Bearer Context missing Bearer Level QoS (M per Table 7.2.1-2)")
	}
}

// TestBuildCSReqWithUserPlaneFTEID verifies that the S5/S8-U SGW F-TEID (instance 2)
// IS included in the bearer context when the PFCP provisional session has allocated a TEID.
// R15-REAUDIT-001: SGW-U S5/S8-U TEID required per Table 7.2.1-2 on S5/S8-C interface.
func TestBuildCSReqWithUserPlaneFTEID(t *testing.T) {
	s11req := makeS11CSReq(t)
	sgwIP, _ := netip.ParseAddr("10.1.0.1")
	sgwUS5UFTEID := bearer.FTEID{TEID: 0xDEADBEEF, IPv4: mustParseAddr("10.2.0.1")}

	raw, err := buildCSReq(s11req, 0x1234, sgwIP, 1, nil, sgwUS5UFTEID)
	if err != nil {
		t.Fatalf("buildCSReq: %v", err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	bcIE := ie.FindInstance(ies, ie.TypeBearerContext, 0)
	if bcIE == nil {
		t.Fatal("Bearer Context not found")
	}
	children, err := bcIE.ChildIEs()
	if err != nil {
		t.Fatalf("ChildIEs: %v", err)
	}

	// R15-REAUDIT-001: S5/S8-U SGW F-TEID must be present as instance 2 per Table 7.2.1-2.
	fteidIE := ie.FindInstance(children, ie.TypeFTEID, 2)
	if fteidIE == nil {
		t.Fatal("Bearer Context missing S5/S8-U SGW F-TEID (instance 2) per Table 7.2.1-2")
	}
	f, err := fteidIE.FTEIDValue()
	if err != nil {
		t.Fatalf("FTEIDValue: %v", err)
	}
	if f.TEID != sgwUS5UFTEID.TEID {
		t.Errorf("S5/S8-U SGW F-TEID TEID = 0x%08X; want 0x%08X", f.TEID, sgwUS5UFTEID.TEID)
	}
	if f.IPv4 != sgwUS5UFTEID.IPv4 {
		t.Errorf("S5/S8-U SGW F-TEID IPv4 = %v; want %v", f.IPv4, sgwUS5UFTEID.IPv4)
	}
	// Verify interface type = S5S8USGW per Table 7.2.1-2.
	if len(fteidIE.Value) < 1 || (fteidIE.Value[0]&0x3F) != ie.IFTypeS5S8USGW {
		t.Errorf("S5/S8-U SGW F-TEID interface type wrong: got 0x%02X, want 0x%02X",
			fteidIE.Value[0]&0x3F, ie.IFTypeS5S8USGW)
	}
}

// TestBuildDSReqWire verifies buildDSReq sets header TEID = PGW S5/S8-C TEID
// per TS 29.274 §5.5.1 and includes EBI per Table 7.2.9.1-1.
func TestBuildDSReqWire(t *testing.T) {
	const pgwTEID = 0xCAFEBABE
	const ebi = 5

	sess := makeSession(pgwTEID, ebi)
	raw, err := buildDSReq(sess, nil, 77, nil)
	if err != nil {
		t.Fatalf("buildDSReq: %v", err)
	}

	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h.MessageType != message.MsgTypeDeleteSessionRequest {
		t.Errorf("MessageType = %d; want %d", h.MessageType, message.MsgTypeDeleteSessionRequest)
	}
	// Header TEID = PGW's S5/S8-C TEID per §5.5.1.
	if h.TEID != pgwTEID {
		t.Errorf("header TEID = 0x%08X; want 0x%08X", h.TEID, pgwTEID)
	}
	ebiIE := ie.FindFirst(ies, ie.TypeEBI)
	if ebiIE == nil {
		t.Fatal("EBI IE missing from DSReq (C per Table 7.2.9.1-1)")
	}
	got, _ := ebiIE.EBIValue()
	if got != ebi {
		t.Errorf("EBI = %d; want %d", got, ebi)
	}
}

func TestBuildDSReqPreservesS11CauseAndIndication(t *testing.T) {
	const pgwTEID = 0xCAFEBABE
	sess := makeSession(pgwTEID, 5)
	req := &message.DeleteSessionRequest{
		Cause:      ie.NewCause(ie.CauseRequestRejected, 0, 0, 0, nil),
		EBI:        ie.NewEBI(6),
		Indication: &ie.IE{Type: ie.TypeIndication, Value: []byte{0x01, 0x02}},
	}

	raw, err := buildDSReq(sess, req, 77, nil)
	if err != nil {
		t.Fatalf("buildDSReq: %v", err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	causeIE := ie.FindFirst(ies, ie.TypeCause)
	if causeIE == nil {
		t.Fatal("Cause IE from S11 DSReq not forwarded")
	}
	cause, err := causeIE.CauseValue()
	if err != nil {
		t.Fatalf("CauseValue: %v", err)
	}
	if cause != ie.CauseRequestRejected {
		t.Errorf("Cause = %d; want %d", cause, ie.CauseRequestRejected)
	}
	ebiIE := ie.FindFirst(ies, ie.TypeEBI)
	if ebiIE == nil {
		t.Fatal("EBI IE missing")
	}
	ebi, err := ebiIE.EBIValue()
	if err != nil {
		t.Fatalf("EBIValue: %v", err)
	}
	if ebi != 6 {
		t.Errorf("EBI = %d; want 6 from S11 DSReq", ebi)
	}
	indIE := ie.FindFirst(ies, ie.TypeIndication)
	if indIE == nil {
		t.Fatal("Indication IE from S11 DSReq not forwarded")
	}
	if string(indIE.Value) != string([]byte{0x01, 0x02}) {
		t.Errorf("Indication value = % X; want 01 02", indIE.Value)
	}
}

func TestBuildMBReqForwardsSecondaryRATUsageDataReports(t *testing.T) {
	const pgwTEID = 0xCAFEBABE
	sess := makeSession(pgwTEID, 6)
	report := ie.NewSecondaryRATUsageDataReport([]byte{0x01, 0x06, 0x00, 0xaa, 0xbb})
	req := &message.ModifyBearerRequest{
		BearerContexts: []*ie.IE{
			ie.NewBearerContext(0, ie.NewEBI(6),
				ie.NewFTEID(0, ie.IFTypeS1UENB, 0xA0B0C0D0, netip.MustParseAddr("192.0.2.88"))),
		},
		SecondaryRATUsageDataReports: []*ie.IE{report},
		Indication:                   &ie.IE{Type: ie.TypeIndication, Value: []byte{0x80}},
	}
	recIE := ie.NewRecovery(7)

	raw, err := buildMBReq(sess, req, 0x123456, recIE)
	if err != nil {
		t.Fatalf("buildMBReq: %v", err)
	}
	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h.MessageType != message.MsgTypeModifyBearerRequest {
		t.Fatalf("MessageType = %d; want %d", h.MessageType, message.MsgTypeModifyBearerRequest)
	}
	if h.TEID != pgwTEID {
		t.Fatalf("header TEID = 0x%08X; want PGW S5/S8-C TEID 0x%08X", h.TEID, pgwTEID)
	}
	if h.SequenceNumber != 0x123456 {
		t.Fatalf("SequenceNumber = 0x%06X; want 0x123456", h.SequenceNumber)
	}
	if ie.FindFirst(ies, ie.TypeBearerContext) != nil {
		t.Fatal("report-only S5/S8 MBReq must not carry Bearer Contexts (Table 7.2.7-1)")
	}
	gotReport := ie.FindFirst(ies, ie.TypeSecondaryRATUsageDataReport)
	if gotReport == nil {
		t.Fatal("Secondary RAT Usage Data Report not forwarded")
	}
	gotPayload, err := gotReport.SecondaryRATUsageDataReportValue()
	if err != nil {
		t.Fatalf("SecondaryRATUsageDataReportValue: %v", err)
	}
	wantPayload := []byte{0x01, 0x06, 0x00, 0xaa, 0xbb}
	if string(gotPayload) != string(wantPayload) {
		t.Fatalf("report payload = % X; want % X", gotPayload, wantPayload)
	}
	if ie.FindFirst(ies, ie.TypeIndication) == nil {
		t.Fatal("Indication IE from S11 MBReq not forwarded")
	}
	if ie.FindFirst(ies, ie.TypeRecovery) == nil {
		t.Fatal("Recovery IE not included")
	}
}

func TestBuildHandoverMBReq(t *testing.T) {
	const pgwTEID = 0xCAFEBABE
	newSession := func() *session.SGWSession {
		sess := makeSession(pgwTEID, 6)
		sess.Bearers = map[uint8]*bearer.Bearer{
			6: {EBI: 6, SGWS5UFTEID: bearer.FTEID{TEID: 0x1001, IPv4: mustParseAddr("192.0.2.6")},
				ENBS1UFTEID: bearer.FTEID{TEID: 0xA0B0C0D0, IPv4: mustParseAddr("192.0.2.88")}},
			7: {EBI: 7, SGWS5UFTEID: bearer.FTEID{TEID: 0x1002, IPv4: mustParseAddr("192.0.2.7")}},
			8: {EBI: 8},
		}
		return sess
	}
	build := func(t *testing.T, ind *ie.IE, ebis []uint8, reports []*ie.IE, rec *ie.IE) (message.Header, []*ie.IE) {
		t.Helper()
		raw, err := buildHandoverMBReq(newSession(), ind, ebis, reports, 0x123456, rec)
		if err != nil {
			t.Fatalf("buildHandoverMBReq: %v", err)
		}
		h, ies, err := message.Parse(raw)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return h, ies
	}

	for _, tc := range []struct {
		name string
		in   *ie.IE
		want []byte
	}{
		{"HI only", ie.NewIndication(0x20), []byte{0x20}},
		{"HI and CRSI", ie.NewIndication(0x20, 0x10), []byte{0x20, 0x10}},
		{"all S11 flags set", ie.NewIndication(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF), []byte{0x20, 0x10}},
		{"all S11 flags except CRSI", ie.NewIndication(0xFF, 0xEF, 0xFF), []byte{0x20}},
	} {
		t.Run("Indication "+tc.name, func(t *testing.T) {
			_, ies := build(t, tc.in, []uint8{6}, nil, nil)
			ind := ie.FindFirst(ies, ie.TypeIndication)
			if ind == nil || string(ind.Value) != string(tc.want) {
				t.Fatalf("Indication = %+v; want value % X", ind, tc.want)
			}
		})
	}

	t.Run("header and only successful EBIs", func(t *testing.T) {
		h, ies := build(t, ie.NewIndication(0x20), []uint8{6, 8, 15}, nil, nil)
		if h.MessageType != message.MsgTypeModifyBearerRequest || h.TEID != pgwTEID || h.SequenceNumber != 0x123456 {
			t.Fatalf("header = %+v; want MBReq to PGW TEID 0x%08X", h, uint32(pgwTEID))
		}
		var got []uint8
		for _, i := range ies {
			if i.Type != ie.TypeBearerContext {
				continue
			}
			children, err := i.ChildIEs()
			if err != nil {
				t.Fatalf("ChildIEs: %v", err)
			}
			ebi, err := ie.FindFirst(children, ie.TypeEBI).EBIValue()
			if err != nil {
				t.Fatalf("EBIValue: %v", err)
			}
			got = append(got, ebi)
			if ie.FindInstance(children, ie.TypeFTEID, 0) != nil {
				t.Errorf("EBI %d carries the S1 eNodeB F-TEID (instance 0)", ebi)
			}
			fteid := ie.FindInstance(children, ie.TypeFTEID, 1)
			if ebi == 8 {
				if fteid != nil {
					t.Error("EBI 8 has no S5/S8-U F-TEID but one was sent")
				}
				continue
			}
			if fteid == nil {
				t.Fatalf("EBI %d: S5/S8-U SGW F-TEID (instance 1) missing", ebi)
			}
			f, err := fteid.FTEIDValue()
			if err != nil || f.IntfType != ie.IFTypeS5S8USGW || f.TEID != 0x1001 || f.IPv4 != mustParseAddr("192.0.2.6") {
				t.Fatalf("EBI %d F-TEID = %+v, err %v", ebi, f, err)
			}
		}
		if string(got) != string([]uint8{6, 8}) {
			t.Fatalf("bearer context EBIs = %v; want [6 8]", got)
		}
		for _, typ := range []uint8{ie.TypeFTEID, ie.TypeSecondaryRATUsageDataReport, ie.TypeRecovery} {
			if ie.FindFirst(ies, typ) != nil {
				t.Errorf("unexpected IE type %d", typ)
			}
		}
	})

	t.Run("reports and Recovery", func(t *testing.T) {
		report := ie.NewSecondaryRATUsageDataReport([]byte{0x01, 0x06})
		_, ies := build(t, ie.NewIndication(0x20), []uint8{6}, []*ie.IE{report}, ie.NewRecovery(7))
		got := ie.FindFirst(ies, ie.TypeSecondaryRATUsageDataReport)
		if got == nil || string(got.Value) != string(report.Value) {
			t.Fatalf("report = %+v; want forwarded unchanged", got)
		}
		if ie.FindFirst(ies, ie.TypeRecovery) == nil {
			t.Fatal("Recovery IE missing")
		}
	})
}

func TestModifyBearerForHandoverOnTheWire(t *testing.T) {
	// GTP-C is fixed to port 2123, so use a loopback address of our own.
	pgw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 23, 101), Port: 2123})
	if err != nil {
		t.Skipf("cannot bind test PGW: %v", err)
	}
	defer pgw.Close() //nolint:errcheck
	conn, err := transport.Listen("127.0.0.1:0", 2, 1, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go conn.Serve(ctx) //nolint:errcheck
	c := &Client{conn: conn, log: slog.New(slog.DiscardHandler)}
	sess := makeSession(0xCAFEBABE, 6)
	sess.PGWControlFTEID.IPv4 = mustParseAddr("127.0.23.101")

	got := make(chan *ie.IE, 1)
	go func() {
		buf := make([]byte, 2048)
		n, from, err := pgw.ReadFromUDP(buf)
		if err != nil {
			return
		}
		h, ies, err := message.Parse(buf[:n])
		if err != nil {
			return
		}
		got <- ie.FindFirst(ies, ie.TypeIndication)
		resp, _ := message.Marshal(message.Header{Version: 2, HasTEID: true,
			MessageType: message.MsgTypeModifyBearerResponse, SequenceNumber: h.SequenceNumber},
			[]*ie.IE{ie.NewCause(ie.CauseNoResourcesAvailable, 0, 0, 0, nil)})
		_, _ = pgw.WriteToUDP(resp, from)
	}()
	cause, err := c.ModifyBearerForHandover(ctx, sess, ie.NewIndication(0x20, 0x10), []uint8{6}, nil)
	if err != nil || cause != ie.CauseNoResourcesAvailable {
		t.Fatalf("cause = %d, err = %v; want the PGW cause", cause, err)
	}
	if ind := <-got; !ind.HasHI() || !ind.HasCRSI() {
		t.Fatalf("Indication on the wire = %+v; want HI and CRSI", ind)
	}

	// The PGW now stays silent.
	if _, err := c.ModifyBearerForHandover(ctx, sess, ie.NewIndication(0x20), []uint8{6}, nil); !errors.Is(err, transport.ErrNoResponse) {
		t.Fatalf("silent PGW: err = %v; want ErrNoResponse", err)
	}
	sess.PGWControlFTEID.TEID = 0
	if _, err := c.ModifyBearerForHandover(ctx, sess, ie.NewIndication(0x20), []uint8{6}, nil); err == nil {
		t.Fatal("no PGW binding: want an error")
	}
}

func TestObservePeerRecordsPGWRecovery(t *testing.T) {
	table := peerhealth.NewTable(nil)
	c := &Client{peers: table}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 30064}
	hdr := message.Header{
		Version:        2,
		HasTEID:        false,
		MessageType:    message.MsgTypeEchoResponse,
		SequenceNumber: 0x010203,
	}
	c.observePeer(addr, hdr, []*ie.IE{ie.NewRecovery(4)})

	snaps := table.Snapshot()
	if len(snaps) != 1 {
		t.Fatalf("peer snapshots = %d; want 1", len(snaps))
	}
	got := snaps[0]
	if got.Role != peerhealth.RolePGW || got.Addr != "192.0.2.10:2123" || got.State != peerhealth.StateUp {
		t.Fatalf("peer snapshot = %+v; want PGW up at 192.0.2.10:2123", got)
	}
	if !got.RecoverySeen || got.RecoveryCounter != 4 {
		t.Fatalf("recovery = seen:%v counter:%d; want seen:true counter:4", got.RecoverySeen, got.RecoveryCounter)
	}
}

// ── helpers ──────────────────────────────────────────────────────────────────

func makeS11CSReq(t *testing.T) *message.CreateSessionRequest {
	t.Helper()
	hdr := message.Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    message.MsgTypeCreateSessionRequest,
		TEID:           0,
		SequenceNumber: 1,
	}
	req, err := message.ParseCreateSessionRequest(hdr, makeS11CSReqIEs())
	if err != nil {
		t.Fatalf("makeS11CSReq: %v", err)
	}
	return req
}

func makeS11CSReqIEs() []*ie.IE {
	return []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewRATType(ie.RATTypeEUTRAN),
		ie.NewServingNetwork("001", "01"),
		ie.NewSelectionMode(0), // R15-REAUDIT-007: required for E-UTRAN initial attach
		ie.NewFTEID(0, ie.IFTypeS11MMEC, 0x11223344, mustParseAddr("192.168.1.1")),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewPAA(ie.PDNTypeIPv4, netip.Addr{}),
		ie.NewAMBR(100000, 100000),
		ie.NewBearerContext(0,
			ie.NewEBI(5),
			ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0),
		),
	}
}

func makeSession(pgwTEID uint32, ebi uint8) *session.SGWSession {
	return &session.SGWSession{
		PGWControlFTEID: session.FTEID{
			TEID: pgwTEID,
			IPv4: mustParseAddr("172.16.0.1"),
		},
		DefaultBearerID: ebi,
	}
}

func mustParseAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}
