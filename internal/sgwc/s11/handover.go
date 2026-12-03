package s11

import (
	"context"
	"errors"
	"fmt"

	"vectorcore-sgw/internal/gtpv2/ie"
	"vectorcore-sgw/internal/gtpv2/message"
	"vectorcore-sgw/internal/gtpv2/transport"
	"vectorcore-sgw/internal/sgwc/collision"
	"vectorcore-sgw/internal/sgwc/session"
)

// forwardHandoverModifyBearer sends the S5/S8 Modify Bearer Request with
// Handover Indication for each PDN session that has a modified bearer, carrying
// the session's Secondary RAT reports if it is in reportTargets.
//
// It returns the cause for the S11 response (the first failure, otherwise
// accepted) and the sessions dealt with, which need no separate report message.
func (h *Handler) forwardHandoverModifyBearer(ctx context.Context, hdr message.Header, req *message.ModifyBearerRequest, defaultSess *session.SGWSession, modifiedEBIs map[*session.SGWSession][]uint8, reportTargets []*session.SGWSession) (uint8, map[*session.SGWSession]bool) {
	result := ie.CauseRequestAccepted
	handled := make(map[*session.SGWSession]bool)
	wantsReports := make(map[*session.SGWSession]bool, len(reportTargets))
	for _, sess := range reportTargets {
		wantsReports[sess] = true
	}

	for _, sess := range h.sessionsOwningEBIs(hdr.TEID, bearerContextEBIs(req.BearerContexts), defaultSess) {
		ebis := modifiedEBIs[sess]
		if len(ebis) == 0 && len(req.BearerContexts) > 0 {
			continue // every bearer failed: nothing to route to
		}
		pgw := pgwAddrFromSession(sess)
		args := []any{
			"session_id", sess.SessionID,
			"imsi", sess.IMSI,
			"apn", sess.APN,
			"pgw", pgw,
			"sgw_s11_teid", fmt.Sprintf("0x%08X", hdr.TEID),
			"sgw_s5c_teid", fmt.Sprintf("0x%08X", sess.SGWS5CFTEID.TEID),
			"pgw_s5c_teid", fmt.Sprintf("0x%08X", sess.PGWControlFTEID.TEID),
			"ebis", fmt.Sprint(ebis),
		}
		if sess.PGWControlFTEID.TEID == 0 {
			h.log.Warn("S11: Modify Bearer with Handover Indication — no PGW binding, not forwarded", args...)
			continue
		}
		handled[sess] = true

		var reports []*ie.IE
		if wantsReports[sess] {
			reports = req.SecondaryRATUsageDataReports
		}
		cause := ie.CauseSystemFailure
		if !h.allowPeerProcedure(sess, collision.Request{
			Procedure: collision.ProcedureModifyBearer,
			Owner:     collision.OwnerPGW,
			Peer:      pgw,
			TEID:      sess.PGWControlFTEID.TEID,
			Seq:       hdr.SequenceNumber,
			EBIs:      ebis,
		}) {
			h.log.Warn("S11: Modify Bearer with Handover Indication — PGW down, not forwarded", args...)
		} else {
			h.log.Info("S11: Modify Bearer with Handover Indication — forwarding to PGW", args...)
			pgwCause, err := h.s5c.ModifyBearerForHandover(ctx, sess, req.Indication, ebis, reports)
			switch {
			case err != nil:
				if isNoResponse(err) {
					cause = ie.CauseRemotePeerNotResponding
				}
				h.log.Warn("S11: handover Modify Bearer to PGW failed", append(args, "cause", cause, "error", err)...)
			case pgwCause == ie.CauseRequestAccepted || pgwCause == ie.CauseRequestAcceptedPartially:
				cause = ie.CauseRequestAccepted
				h.log.Info("S11: handover Modify Bearer accepted by PGW", append(args, "cause", pgwCause)...)
			default:
				cause = pgwCause
				h.log.Warn("S11: handover Modify Bearer rejected by PGW", append(args, "cause", pgwCause)...)
			}
			if len(reports) > 0 && h.nsaMetrics != nil {
				h.nsaMetrics.OnSecondaryRATUsageReportsForwarded(sess.APN, pgwCause, len(reports))
			}
		}
		if result == ie.CauseRequestAccepted {
			result = cause
		}
	}
	return result, handled
}

// isNoResponse reports whether a request was sent but the peer did not answer:
// N3-REQUESTS was exhausted, or the operation deadline passed first.
func isNoResponse(err error) bool {
	return errors.Is(err, transport.ErrNoResponse) || errors.Is(err, context.DeadlineExceeded)
}

// withoutHandoverIndication returns a copy of req with HI cleared. The
// Indication IE is dropped if no other flag is set.
func withoutHandoverIndication(req *message.ModifyBearerRequest) *message.ModifyBearerRequest {
	flags := append([]byte(nil), req.Indication.Value...)
	flags[0] &^= ie.IndicationHI
	out := *req
	out.Indication = nil
	for _, f := range flags {
		if f != 0 {
			out.Indication = ie.NewIndication(flags...)
			break
		}
	}
	return &out
}
