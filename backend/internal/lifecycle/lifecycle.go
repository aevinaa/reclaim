// Package lifecycle is the recovery state machine (ARCHITECTURE_V2 §7.1).
// Every status change in the coordinator goes through Transition; a unit test
// scans the source for any other assignment of a status field.
package lifecycle

import "fmt"

type Status string

const (
	Declared   Status = "DECLARED"
	Approved   Status = "APPROVED"
	Rejected   Status = "REJECTED"
	Voting     Status = "VOTING"
	Authorized Status = "AUTHORIZED"
	Active     Status = "ACTIVE"
	Degraded   Status = "DEGRADED"
	Revoked    Status = "REVOKED"
	Expired    Status = "EXPIRED"
	Failed     Status = "FAILED"
	IssuerLost Status = "ISSUER_LOST"
	Recorded   Status = "RECORDED" // a declared incident that does not request recovery
)

var edges = map[Status][]Status{
	Declared:   {Approved, Rejected, Expired},
	Approved:   {Voting, Revoked, Expired, Failed},
	Voting:     {Authorized, Failed, Revoked, Expired},
	Authorized: {Active, Revoked, Expired, IssuerLost},
	Active:     {Degraded, Revoked, Expired, IssuerLost},
	Degraded:   {Active, Revoked, Expired, IssuerLost},
}

// Terminal reports whether s has no outgoing edges.
func Terminal(s Status) bool { _, ok := edges[s]; return !ok }

// Allowed reports whether from → to is a legal edge.
func Allowed(from, to Status) bool {
	for _, t := range edges[from] {
		if t == to {
			return true
		}
	}
	return false
}

// Transition validates from → to and returns the new status, or an error.
func Transition(from, to Status) (Status, error) {
	if !Allowed(from, to) {
		return from, fmt.Errorf("illegal transition %s → %s", from, to)
	}
	return to, nil
}

// Usable reports whether credentials may be issued in status s.
func Usable(s Status) bool { return s == Active }

// All lists every status (for exhaustive tests).
func All() []Status {
	return []Status{Declared, Approved, Rejected, Voting, Authorized, Active, Degraded, Revoked, Expired, Failed, IssuerLost, Recorded}
}
