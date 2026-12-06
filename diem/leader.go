package diem

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// LeaderElection is the paper's LeaderElection module (3.7). Each validator
// leads two consecutive rounds, a pair. With a ledger the pair's leader is
// elected by reputation from committed history, and round-robin otherwise.
//
// DiemBFT v4 3.7 update_leaders elects a reputation leader for round r+2 only
// when the QC for round r arrives while this replica is in round r+1, and
// get_leader falls back to round-robin otherwise. Whether a replica sees that
// QC in time depends on message order, so replicas disagree on the leader and
// the round ends in a timeout. Here the leader is a function of the round and
// of the committed chain up to reputationLag rounds before it, as Aptos's
// LeaderReputation does. Replicas that have committed that far agree. One whose
// ledger lags uses what it has and can still disagree until it catches up.
type LeaderElection struct {
	validators []uint32
	ledger     *MemLedger
	exclude    int
}

const (
	// reputationWindow is how many committed blocks the election reads back.
	reputationWindow = 10

	// reputationLag is how far before a pair's first round its history ends.
	// The voters of round 2p−1 send their votes to the leader of round 2p
	// having committed only up to 2p−3 on the happy path, so 3 is the least
	// lag at which they agree with the leader. The fourth round is margin.
	reputationLag = 4
)

// NewLeaderElection returns the leader election for a replica set. validators
// is sorted, so every replica indexes the same rotation. A nil ledger elects
// round-robin only. exclude is how many recent block authors are held out of
// the reputation candidates; see reputationLeader for why it is at most f.
func NewLeaderElection(validators []uint32, ledger *MemLedger, exclude int) *LeaderElection {
	v := slices.Clone(validators)
	slices.Sort(v)
	return &LeaderElection{validators: v, ledger: ledger, exclude: exclude}
}

// GetLeader names the leader of round. Two rounds per leader is what makes the
// pipeline's happy path work without a handover: the leader of round r+1
// collects the votes for round r, and half the time it is the same replica.
func (e *LeaderElection) GetLeader(round uint64) uint32 {
	pair := round / 2
	if id, ok := e.reputationLeader(pair); ok {
		return id
	}
	return e.validators[pair%uint64(len(e.validators))]
}

// reputationLeader is DiemBFT v4 3.7 elect_reputation_leader, anchored at the
// committed chain up to reputationLag rounds before the pair instead of at the
// QC that just arrived. Over the last reputationWindow blocks of it, the
// active set is the signers of their certificates and the excluded set the
// authors of the newest blocks, until exclude distinct ones are found. The
// paper walks on past the window until it has them; this stops at the window
// so the walk stays inside the ledger's History.
//
// The paper puts exclude between f and 2f, with round-robin as the fallback
// whenever a replica elects no one. Here nothing falls back while commits
// stall, so the candidates stay fixed for as long. A window of full quorums
// has at least 2f+1 signers, and excluding at most f leaves f+1 candidates,
// so one is honest and the hashed pick reaches it. Excluding more can leave
// only crashed ones, and every round times out.
func (e *LeaderElection) reputationLeader(pair uint64) (uint32, bool) {
	if e.ledger == nil {
		return 0, false
	}
	anchor := max(2*pair, reputationLag) - reputationLag
	active := map[uint32]struct{}{}
	excluded := map[uint32]struct{}{}
	n := 0
	for b := range e.ledger.committedBack(anchor) {
		for _, s := range b.GetQc().GetSignatures() {
			active[s.GetSigner()] = struct{}{}
		}
		if len(excluded) < e.exclude {
			excluded[b.GetAuthor()] = struct{}{}
		}
		if n++; n == reputationWindow {
			break
		}
	}
	var candidates []uint32
	for _, id := range e.validators {
		_, in := active[id]
		_, out := excluded[id]
		if in && !out {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		return 0, false
	}
	return candidates[pick(pair, len(candidates))], true
}

// pick is the paper's pick_one(seed): a deterministic index into n
// candidates. Hashing the seed spreads consecutive pairs across the set,
// which taking it modulo n would not.
func pick(seed uint64, n int) int {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seed)
	sum := sha256.Sum256(buf[:])
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(n))
}
