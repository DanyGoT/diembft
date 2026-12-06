package diem

import (
	"slices"
	"testing"
)

func TestGetLeaderRoundRobinTwoRoundsEachRegardlessOfOrder(t *testing.T) {
	leA := NewLeaderElection([]uint32{1, 2, 3, 4}, nil, 0)
	leB := NewLeaderElection([]uint32{4, 3, 2, 1}, nil, 0)

	want := []uint32{1, 1, 2, 2, 3, 3, 4, 4, 1, 1}
	for r, id := range want {
		if got := leA.GetLeader(uint64(r)); got != id {
			t.Errorf("orderA: GetLeader(%d) = %d, want %d", r, got, id)
		}
		if got := leB.GetLeader(uint64(r)); got != id {
			t.Errorf("orderB: GetLeader(%d) = %d, want %d", r, got, id)
		}
	}
}

// chain is n committed rounds from round 1, authored round-robin by pairs
// over 1..4, each certificate signed by signers(round).
func chain(n uint64, signers func(uint64) []uint32) []link {
	out := make([]link, n)
	for r := uint64(1); r <= n; r++ {
		out[r-1] = link{round: r, author: uint32((r/2)%4 + 1), signers: signers(r)}
	}
	return out
}

func roundRobin(round uint64) uint32 { return uint32((round/2)%4 + 1) }

// TestReputationElectsOnlyRecentSignersButNotRecentAuthors pins the two sets:
// replica 4 stopped signing just before the window, so it is out, and the
// newest block's author is held out too. Round-robin elects 4 every fourth
// pair, so an election that always falls back fails here, and so does one
// that reads a block more than the window.
func TestReputationElectsOnlyRecentSignersButNotRecentAuthors(t *testing.T) {
	l := NewMemLedger()
	commitChain(l, chain(29, func(r uint64) []uint32 {
		if r <= 29-reputationWindow {
			return []uint32{1, 2, 3, 4}
		}
		return []uint32{1, 2, 3}
	})...)
	e := NewLeaderElection([]uint32{1, 2, 3, 4}, l, 1)

	newest := roundRobin(29) // the author of round 29, the newest block every pair below reads
	seen := map[uint32]bool{}
	for pair := uint64(17); pair < 80; pair++ { // anchor 2·17−4 = 30 and up, past round 29
		got := e.GetLeader(2 * pair)
		if got == 4 || got == newest {
			t.Fatalf("GetLeader(%d) = %d, want neither the silent replica 4 nor the newest author %d", 2*pair, got, newest)
		}
		if second := e.GetLeader(2*pair + 1); second != got {
			t.Fatalf("GetLeader(%d) = %d but GetLeader(%d) = %d, want one leader per pair", 2*pair, got, 2*pair+1, second)
		}
		seen[got] = true
	}
	if len(seen) != 2 {
		t.Errorf("elected %v over 63 pairs, want both remaining candidates", seen)
	}
}

// TestReputationExcludesDistinctAuthors checks that exclude counts distinct
// authors: rounds 29 and 28 share an author, so the second one held out is
// that of round 27.
func TestReputationExcludesDistinctAuthors(t *testing.T) {
	l := NewMemLedger()
	commitChain(l, chain(29, func(uint64) []uint32 { return []uint32{1, 2, 3, 4} })...)
	e := NewLeaderElection([]uint32{1, 2, 3, 4}, l, 2)

	out := []uint32{roundRobin(29), roundRobin(27)}
	for pair := uint64(17); pair < 80; pair++ {
		if got := e.GetLeader(2 * pair); slices.Contains(out, got) {
			t.Fatalf("GetLeader(%d) = %d, one of the two newest authors %v", 2*pair, got, out)
		}
	}
}

// TestReputationAgreesOnceCommittedPastTheAnchor is the property #80 is about:
// the leader depends on the committed chain up to the anchor and not on what
// this replica committed after it, or when.
func TestReputationAgreesOnceCommittedPastTheAnchor(t *testing.T) {
	links := chain(40, func(r uint64) []uint32 {
		return [][]uint32{{1, 2, 3}, {2, 3, 4}, {1, 3, 4}}[r%3]
	})
	ahead, behind := NewMemLedger(), NewMemLedger()
	commitChain(ahead, links...)
	commitChain(behind, links[:20]...)
	eAhead := NewLeaderElection([]uint32{1, 2, 3, 4}, ahead, 1)
	eBehind := NewLeaderElection([]uint32{1, 2, 3, 4}, behind, 1)

	for round := uint64(0); 2*(round/2) <= 20+reputationLag; round++ {
		if a, b := eAhead.GetLeader(round), eBehind.GetLeader(round); a != b {
			t.Errorf("GetLeader(%d): %d on the ledger ahead, %d on the one at round 20", round, a, b)
		}
	}
}

func TestReputationBeforeAnyHistoryIsRoundRobin(t *testing.T) {
	l := NewMemLedger()
	commitChain(l, chain(10, func(uint64) []uint32 { return []uint32{1, 2, 3} })...)
	e := NewLeaderElection([]uint32{1, 2, 3, 4}, l, 1)

	for round := range uint64(2 * (1 + reputationLag/2)) { // anchors at round 0
		if got, want := e.GetLeader(round), roundRobin(round); got != want {
			t.Errorf("GetLeader(%d) = %d, want round-robin %d", round, got, want)
		}
	}
}
