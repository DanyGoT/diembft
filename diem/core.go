package diem

import (
	"fmt"
	"sync"

	"github.com/DanyGoT/diembft/proto/diempb"
)

// Core is the paper's Main module (3.1): one method per input, each
// dispatching to the other modules. It owns all protocol state and is not
// safe for concurrent use, so the caller serializes every call with
// Config.Lock. Every self-addressed message goes out through the transport's
// local node.
type Core struct {
	id     uint32
	crypto Crypto
	net    Transport

	mempool MemPool

	ledger    *MemLedger
	tree      *BlockTree
	safety    *Safety
	pacemaker *Pacemaker
	leaders   *LeaderElection

	wrongLeader uint64
	tcRounds    uint64

	running bool
}

// Config is everything a Core needs. Every field is required except
// MemPool, SafetyState, SafetyStore and Reputation.
type Config struct {
	ID         uint32
	Validators []uint32
	Ledger     *MemLedger
	Crypto     Crypto
	Transport  Transport
	Clock      Clock
	RoundTimer RoundTimer

	// Lock is the lock the caller serializes Core calls with. The round
	// timer's callback runs on its own goroutine and takes it. The transport,
	// the ledger's OnCommit and the mempool run under it, so they must not
	// call back into the core or take it again.
	Lock sync.Locker

	// MemPool supplies the payload for a leader's proposal (paper 3.6).
	// Nil proposes empty blocks, which still commits the pipeline below them.
	MemPool MemPool

	// SafetyState is where Safety's counters start: zero for a new replica,
	// the last saved state for a restarted one.
	SafetyState SafetyState
	// SafetyStore saves the counters before every vote or timeout that raises
	// them. Nil keeps them in memory only, so only crash-stop is safe.
	SafetyStore SafetyStore

	// Reputation elects leaders by reputation (paper 3.7) instead of
	// round-robin.
	Reputation bool
}

// State is a scalar snapshot of this replica's progress.
type State struct {
	Round       uint64
	HighQCRound uint64

	// DeclinedMissingAncestor is monotonic. A rate taken over it is the rate at
	// which this replica lost a vote to a gap in its own chain before block
	// sync filled it.
	DeclinedMissingAncestor uint64

	// WrongLeader counts proposals for the current round from a replica this
	// one does not take for its leader. Under round-robin only a faulty sender
	// raises it; under reputation, also a disagreement on the leader.
	WrongLeader uint64
	// TCRounds counts the rounds this replica entered on a TC, not a QC.
	TCRounds uint64
}

// New wires the modules together. The dependency order is the paper's: the
// block tree stands on the ledger, Safety on the block tree, and the
// Pacemaker on both.
func New(cfg Config) *Core {
	n := len(cfg.Validators)
	quorum := QuorumSize(n)
	faulty := Faulty(n)

	tree := NewBlockTree(cfg.ID, quorum, cfg.Ledger, cfg.Crypto)
	safety := NewSafety(cfg.ID, cfg.Crypto, cfg.Ledger, tree)
	safety.set(cfg.SafetyState)
	safety.store = cfg.SafetyStore
	pacemaker := NewPacemaker(quorum, faulty, cfg.Clock, cfg.RoundTimer, cfg.Lock, cfg.Transport, safety, tree)
	var history *MemLedger
	if cfg.Reputation {
		if cfg.Ledger.History < reputationLag+reputationWindow {
			panic(fmt.Sprintf("diem: ledger history %d is shorter than the reputation walk", cfg.Ledger.History))
		}
		history = cfg.Ledger
	}
	leaders := NewLeaderElection(cfg.Validators, history, faulty)

	return &Core{
		id:     cfg.ID,
		crypto: cfg.Crypto,
		net:    cfg.Transport,

		mempool: cfg.MemPool,

		ledger:    cfg.Ledger,
		tree:      tree,
		safety:    safety,
		pacemaker: pacemaker,
		leaders:   leaders,
	}
}

// maxRoundLead is how far ahead of the current round an inbound vote may claim
// before this replica stops accumulating it. A vote is bucketed by the digest
// of a LedgerCommitInfo its sender picks freely, and nothing a receiver can
// check binds the round it claims to anything, so one sender opens one bucket
// per message and only a commit — needing a quorum those votes can never
// reach — would prune them. A round no certificate has been seen for is a round
// nothing can be aggregated in anyway, and catching up does not depend on these
// votes: a certificate rides on every proposal and every timeout.
//
// The same holds below the current round: a vote for a round before the
// previous one can no longer help certify anything the leader of the current
// round waits on, so votes more than one round behind are dropped as well.
const maxRoundLead = 4

// Start enters round 1 on the genesis certificate and arms the round timer.
// The paper leaves bootstrap unspecified; this is the smallest thing that
// gives round 1 a leader and a parent to extend.
func (c *Core) Start() {
	c.running = true
	c.pacemaker.AdvanceRoundQC(genesisQC)
	c.processNewRoundEvent(nil)
}

// Stop disarms the round timer. A stopped core ignores its inputs, as one not
// yet started does: the network can still deliver after the replica stops.
func (c *Core) Stop() {
	c.running = false
	c.pacemaker.Stop()
}

// State is the scalar snapshot of this replica's progress.
func (c *Core) State() State {
	return State{
		Round:       c.pacemaker.CurrentRound(),
		HighQCRound: c.tree.HighQC().Round(),

		DeclinedMissingAncestor: c.safety.DeclinedMissingAncestor(),
		WrongLeader:             c.wrongLeader,
		TCRounds:                c.tcRounds,
	}
}

// Block is the block with id from the pending tree, or else from the
// committed blocks a lagging peer may still be missing, or nil if neither
// has it.
func (c *Core) Block(id []byte) *diempb.Block {
	if b, ok := c.tree.Block(id); ok {
		return b
	}
	b, _ := c.ledger.CommittedBlock(id)
	return b
}

// OnBlock inserts a block fetched from a peer. The edge has checked that its
// recomputed id is the one this replica asked for, and that id came from a
// verified certificate, so it is the block a quorum voted on. The edge has
// verified its QC too, which the id does not wholly cover.
//
// A block the ledger already knows is dropped. It answers a request that was
// sent again, and inserting it twice would start a second walk down the same
// gap. The ledger is asked, not the tree: the tree prunes on each newer commit
// certificate even while the gap keeps the ledger from committing.
func (c *Core) OnBlock(b *diempb.Block) {
	if c.running && !c.ledger.Known(b.GetId()) {
		c.insert(b)
	}
}

// processCertificateQC is the paper's process_certificate_qc. It reports
// whether the round moved. DiemBFT v4 3.1 process_certificate_qc calls
// LeaderElection.update_leaders between the two steps. Here leader election
// keeps no state of its own and reads the ledger when asked (leader.go).
func (c *Core) processCertificateQC(qc *diempb.QuorumCert) bool {
	if qc == nil {
		return false
	}
	c.tree.ProcessQC(qc)
	return c.pacemaker.AdvanceRoundQC(qc)
}

// OnProposal is the paper's process_proposal_msg. Authentication has
// already happened at the edge, on the goroutine the message arrived on, so
// what is left here is authorization by protocol state.
func (c *Core) OnProposal(p *diempb.ProposalMsg) {
	if !c.running {
		return
	}
	block := p.GetBlock()
	c.processCertificateQC(block.GetQc())
	c.processCertificateQC(p.GetHighCommitQc())
	c.advanceRoundTC(p.GetLastRoundTc())

	round := c.pacemaker.CurrentRound()
	if block.GetRound() != round {
		return
	}
	leader := c.leaders.GetLeader(round)
	if p.GetSender() != leader || block.GetAuthor() != leader {
		c.wrongLeader++
		c.fetchCertified(block.GetQc())
		return
	}

	c.insert(block)
	vote := c.safety.MakeVote(block, p.GetLastRoundTc())
	if vote == nil {
		return
	}
	// A vote is unicast to the next round's leader, which is the only replica
	// that can use it: it is the one that will propose over the certificate.
	c.net.Vote(vote, c.leaders.GetLeader(round+1))
}

// insert executes b and adds it to the tree. A block held for a parent this
// replica never saw asks every peer for the oldest block missing below it:
// DiemBFT section 3 has no block sync, and without one a single lost or
// reordered proposal keeps the replica from voting again. The fetched block
// comes back through insert, so a longer gap is walked back one block at a
// time, and every new proposal above the gap retries the walk where it stands.
func (c *Core) insert(b *diempb.Block) {
	c.tree.ExecuteAndInsert(b)
	if id := c.ledger.Missing(b.GetId()); id != nil {
		c.net.RequestBlock(id)
	}
}

// fetchCertified asks for the block qc certifies if this ledger lacks it, or
// else for the oldest block missing below it, unless the commit frontier has
// passed it. DiemBFT section 3 has no block sync, and insert only fetches for
// a block it is given. A replica whose ledger lags may drop the proposals that
// would give it one: under reputation it elects from stale history and can
// take the real leader for a wrong one, and if both picks are crashed
// replicas no proposal comes at all. Certificates still reach it on proposals
// and timeouts, and fetching below them lets it catch up and agree on the
// leader again.
func (c *Core) fetchCertified(qc *diempb.QuorumCert) {
	if qc.Round() <= c.ledger.commitRound() {
		return
	}
	id := qc.BlockID()
	if c.ledger.Known(id) {
		id = c.ledger.Missing(id)
	}
	if id != nil {
		c.net.RequestBlock(id)
	}
}

// OnTimeout is the paper's process_timeout_msg.
func (c *Core) OnTimeout(m *diempb.TimeoutMsg) {
	if !c.running {
		return
	}
	c.processCertificateQC(m.GetTmoInfo().GetHighQc())
	c.processCertificateQC(m.GetHighCommitQc())
	c.advanceRoundTC(m.GetLastRoundTc())

	tc := c.pacemaker.ProcessRemoteTimeout(m)
	if tc == nil {
		return
	}
	c.advanceRoundTC(tc)
	c.processNewRoundEvent(tc)
}

// advanceRoundTC is the Pacemaker's advance_round_tc, counted in TCRounds. A
// round entered on a TC also fetches below the high QC, which by then holds
// every timeout's: a replica whose ledger lags may see nothing but timeouts.
// Once per such round is enough to retry a walk that stalled.
func (c *Core) advanceRoundTC(tc *diempb.TimeoutCert) {
	if c.pacemaker.AdvanceRoundTC(tc) {
		c.tcRounds++
		c.fetchCertified(c.tree.HighQC())
	}
}

// OnVote is the paper's process_vote_msg.
func (c *Core) OnVote(m *diempb.VoteMsg) {
	if !c.running {
		return
	}
	round, current := m.GetVoteInfo().GetRound(), c.pacemaker.CurrentRound()
	if round > current+maxRoundLead || round+1 < current {
		return
	}
	qc := c.tree.ProcessVote(m)
	if qc == nil {
		return
	}
	// DiemBFT v4 3.1 process_vote_msg fires a new-round event on every QC. A
	// late QC for a round already left on a TC would make the leader propose a
	// second block in its round, so the event fires only when the round moved.
	if !c.processCertificateQC(qc) {
		return
	}
	c.processNewRoundEvent(nil)
}

// processNewRoundEvent proposes, if this replica leads the round it just
// entered. Note that entering a round on a proposal's certificate does not
// come through here: the leader of round r+1 proposes once it has assembled
// the certificate for round r itself, which is what pipelines the two.
func (c *Core) processNewRoundEvent(lastTC *diempb.TimeoutCert) {
	round := c.pacemaker.CurrentRound()
	if c.leaders.GetLeader(round) != c.id {
		return
	}
	// A leader that has not speculated every block it extends cannot tell
	// what is already on them, so it proposes an empty payload rather than
	// repeat a command there.
	var txns [][]byte
	if branch, ok := c.ledger.Branch(c.tree.HighQC().GetVoteInfo().GetId()); ok && c.mempool != nil {
		txns = c.mempool.GetTransactions(branch)
	}
	b := c.tree.GenerateBlock(txns, round)
	sig, err := sign(c.crypto, c.id, b.GetId())
	if err != nil {
		return
	}
	c.net.Proposal(diempb.ProposalMsg_builder{
		Block:        b,
		LastRoundTc:  justifyingTC(b.GetQc().Round(), round, lastTC),
		HighCommitQc: c.tree.HighCommitQC(),
		Sender:       c.id,
		Sig:          sig,
	}.Build())
}

// justifyingTC drops a TC the block's own certificate already justifies. A
// proposal carrying a redundant TC is ill-formed by the paper's rule and every
// honest replica would discard it.
func justifyingTC(qcRound, round uint64, tc *diempb.TimeoutCert) *diempb.TimeoutCert {
	if qcRound+1 == round {
		return nil
	}
	return tc
}
