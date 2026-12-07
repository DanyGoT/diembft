package diem

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DanyGoT/diembft/proto/diempb"
	"google.golang.org/protobuf/proto"
)

// sim is a deterministic N-replica harness: one shared fake clock, one FIFO
// delivery queue, every replica stepping on the test goroutine. Message order
// is fixed, so a failure reproduces exactly.
type sim struct {
	t     *testing.T
	clock *fakeClock
	ids   []uint32

	cores   map[uint32]*Core
	vers    map[uint32]*Verifier
	pools   map[uint32]*fifoPool
	commits map[uint32][]*diempb.Block
	// commitQCs is, per replica, the certificate behind each ledger commit.
	commitQCs map[uint32][]*diempb.QuorumCert
	down      map[uint32]bool

	queue    []func()
	rejected int
	fetches  map[string]int // block requests per block id

	// tamper, if set, stands between a sender and the network: it turns one
	// message for one replica into whatever that replica receives instead.
	tamper func(to uint32, m any) []any
	// serve, if set, stands between a replica and a block request it answers:
	// it turns the block the replica holds into the one it serves.
	serve func(peer uint32, b *diempb.Block) *diempb.Block
	// invalid is how many tampered messages and served blocks the test built
	// to fail edge verification; exactly that many must be rejected.
	invalid int
}

var simTimer = RoundTimer{Alpha: 100 * time.Millisecond, Beta: 50 * time.Millisecond}

// simHorizon is how far idle looks ahead for a timer. The round timer has no
// cap, but no test reaches the commit gap of 198 it would take to pass this.
const simHorizon = 10 * time.Second

func newSim(t *testing.T, n int, down ...uint32) *sim {
	t.Helper()
	return newSimElecting(t, n, false, down...)
}

// newSimElecting is newSim with leaders elected by reputation or round-robin.
func newSimElecting(t *testing.T, n int, reputation bool, down ...uint32) *sim {
	t.Helper()
	s := &sim{
		t:         t,
		clock:     newFakeClock(),
		cores:     map[uint32]*Core{},
		vers:      map[uint32]*Verifier{},
		pools:     map[uint32]*fifoPool{},
		commits:   map[uint32][]*diempb.Block{},
		commitQCs: map[uint32][]*diempb.QuorumCert{},
		down:      map[uint32]bool{},
		fetches:   map[string]int{},
	}
	for _, id := range down {
		s.down[id] = true
	}
	for i := 1; i <= n; i++ {
		s.ids = append(s.ids, uint32(i))
	}
	for _, id := range s.ids {
		ledger := NewMemLedger()
		ledger.OnCommit = func(chain []*diempb.Block, qc *diempb.QuorumCert) {
			s.commits[id] = append(s.commits[id], chain...)
			s.commitQCs[id] = append(s.commitQCs[id], qc)
		}
		pool := &fifoPool{batch: 2}
		s.pools[id] = pool
		s.vers[id] = NewVerifier(newTestSigner(n), QuorumSize(n))
		s.cores[id] = New(Config{
			ID:         id,
			Validators: s.ids,
			Ledger:     ledger,
			MemPool:    pool,
			Crypto:     newTestSigner(n),
			Transport:  &simNet{s: s, id: id},
			Clock:      s.clock,
			RoundTimer: simTimer,
			Lock:       new(sync.Mutex),
			Reputation: reputation,
		})
	}
	return s
}

// deliver queues a message for one replica, but only one that passes that
// replica's edge verification: the harness stands in for the network handler
// goroutine, which is where authentication happens. A replica that is down
// receives nothing, which is how a crash fault is modelled.
func (s *sim) deliver(to uint32, m any) {
	if s.down[to] {
		return
	}
	if !s.verify(to, m) {
		s.rejected++
		return
	}
	s.queue = append(s.queue, func() { step(s.cores[to], m) })
}

func (s *sim) verify(to uint32, m any) bool {
	v := s.vers[to]
	switch m := m.(type) {
	case *diempb.ProposalMsg:
		return v.VerifyProposal(m)
	case *diempb.VoteMsg:
		return v.VerifyVote(m)
	case *diempb.TimeoutMsg:
		return v.VerifyTimeout(m)
	}
	return true // a fetched block, verified by RequestBlock
}

// step hands m to the Core method for its type.
func step(c *Core, m any) {
	switch m := m.(type) {
	case *diempb.ProposalMsg:
		c.OnProposal(m)
	case *diempb.VoteMsg:
		c.OnVote(m)
	case *diempb.TimeoutMsg:
		c.OnTimeout(m)
	case *diempb.Block:
		c.OnBlock(m)
	}
}

// checkRejections is the point of counting. Apart from what the test forged on
// purpose, every message is one an honest replica built, so anything else the
// edge rejects is something its peers would discard.
func (s *sim) checkRejections() {
	s.t.Helper()
	if s.rejected != s.invalid {
		s.t.Fatalf("edge verification rejected %d messages, want the %d forged ones", s.rejected, s.invalid)
	}
}

// send is the network: what a replica sends passes through tamper on its way.
func (s *sim) send(to uint32, m any) {
	if s.tamper == nil {
		s.deliver(to, m)
		return
	}
	for _, m := range s.tamper(to, m) {
		s.deliver(to, m)
	}
}

func (s *sim) broadcast(m any) {
	for _, id := range s.ids {
		s.send(id, m)
	}
}

// run starts every live replica and processes at most steps deliveries,
// advancing the clock whenever the queue runs dry.
func (s *sim) run(steps int) {
	s.t.Helper()
	defer s.checkRejections()
	for _, id := range s.ids {
		if !s.down[id] {
			s.cores[id].Start()
		}
	}
	for range steps {
		if len(s.queue) == 0 && !s.idle() {
			return
		}
		f := s.queue[0]
		s.queue = s.queue[1:]
		f()
	}
}

// idle fires timers one deadline at a time until one queues a message, and
// reports whether one did. Stopping at simHorizon ends a timer that keeps
// re-arming without sending.
func (s *sim) idle() bool {
	until := s.clock.Now().Add(simHorizon)
	for len(s.queue) == 0 {
		next := s.clock.earliest(until)
		if next == nil {
			return false
		}
		s.clock.Advance(next.deadline.Sub(s.clock.Now()))
	}
	return true
}

type simNet struct {
	s  *sim
	id uint32
}

func (n *simNet) Proposal(p *diempb.ProposalMsg)    { n.s.broadcast(p) }
func (n *simNet) Vote(v *diempb.VoteMsg, to uint32) { n.s.send(to, v) }
func (n *simNet) Timeout(m *diempb.TimeoutMsg)      { n.s.broadcast(m) }

// RequestBlock asks the live replicas in turn, as one queued step, and delivers
// the first block that passes the requester's check: the quorum call of
// diemnet, in a fixed order. A block that fails the check counts as rejected.
func (n *simNet) RequestBlock(id []byte) {
	n.s.fetches[string(id)]++
	n.s.queue = append(n.s.queue, func() {
		for _, peer := range n.s.live() {
			b := n.s.cores[peer].Block(id)
			if b == nil {
				continue
			}
			if n.s.serve != nil {
				b = n.s.serve(peer, b)
			}
			if !n.s.vers[n.id].VerifyBlock(b, id) {
				n.s.rejected++
				continue
			}
			n.s.deliver(n.id, b)
			return
		}
	})
}

// live is the replicas that were not crashed.
func (s *sim) live() []uint32 {
	var out []uint32
	for _, id := range s.ids {
		if !s.down[id] {
			out = append(out, id)
		}
	}
	return out
}

// crash stops replica id in the middle of a run: it receives nothing more, its
// timer is disarmed, and nothing already queued for it takes effect.
func (s *sim) crash(id uint32) {
	s.down[id] = true
	s.cores[id].Stop()
}

// checkAgreement is the safety property: no two replicas commit different
// blocks at the same height, so the shorter commit log is always a prefix of
// the longer.
func (s *sim) checkAgreement() {
	s.t.Helper()
	for _, a := range s.live() {
		for _, b := range s.live() {
			if a >= b {
				continue
			}
			x, y := s.commits[a], s.commits[b]
			for i := range min(len(x), len(y)) {
				if !bytes.Equal(x[i].GetId(), y[i].GetId()) {
					s.t.Fatalf("replicas %d and %d disagree at commit %d: round %d vs round %d",
						a, b, i, x[i].GetRound(), y[i].GetRound())
				}
			}
		}
	}
}

// checkChained is the structural property: committed blocks form one chain,
// each the parent of the next, with strictly increasing rounds.
func (s *sim) checkChained() {
	s.t.Helper()
	for _, id := range s.live() {
		c := s.commits[id]
		for i := 1; i < len(c); i++ {
			if !bytes.Equal(c[i].ParentID(), c[i-1].GetId()) {
				s.t.Fatalf("replica %d: commit %d (round %d) does not extend commit %d (round %d)",
					id, i, c[i].GetRound(), i-1, c[i-1].GetRound())
			}
			if c[i].GetRound() <= c[i-1].GetRound() {
				s.t.Fatalf("replica %d: commit rounds not increasing: %d then %d", id, c[i-1].GetRound(), c[i].GetRound())
			}
		}
	}
}

// checkProgress holds ids, or every live replica if none are given, to at
// least want commits.
func (s *sim) checkProgress(want int, ids ...uint32) {
	s.t.Helper()
	if len(ids) == 0 {
		ids = s.live()
	}
	for _, id := range ids {
		if n := len(s.commits[id]); n < want {
			s.t.Fatalf("replica %d committed %d blocks, want at least %d", id, n, want)
		}
	}
}

func TestHappyPathCommits(t *testing.T) {
	s := newSim(t, 4)
	for i := range 40 {
		s.pools[1].Add([]byte{byte(i)})
	}
	s.run(4000)

	s.checkProgress(8)
	s.checkAgreement()
	s.checkChained()
}

// TestCrashedLeaderRecovers exercises the timeout path: replica 1 leads round
// 1 and never proposes, so the round can only advance on a TC.
func TestCrashedLeaderRecovers(t *testing.T) {
	s := newSim(t, 4, 1)
	s.run(4000)

	s.checkProgress(5)
	s.checkAgreement()
	s.checkChained()
	for _, id := range s.live() {
		if r := s.commits[id][0].GetRound(); r == 1 {
			t.Fatalf("replica %d committed round 1, but its leader was crashed", id)
		}
	}
}

// TestIdleFiresOneDeadline leaves replica 1 alone, so it can only time out.
// Its timer re-arms at the same duration every round it stays in, and an idle
// step that fires it more than once floods the queue with timeouts.
func TestIdleFiresOneDeadline(t *testing.T) {
	s := newSim(t, 4, 2, 3, 4)
	sent := 0
	s.tamper = func(to uint32, m any) []any {
		if _, ok := m.(*diempb.TimeoutMsg); ok && to == 1 {
			sent++
		}
		return []any{m}
	}
	const steps = 10
	s.run(steps)

	if sent == 0 || sent > steps {
		t.Fatalf("replica 1 sent %d timeouts in %d steps, want one per idle step", sent, steps)
	}
}

// TestCommitsAreTwoChains is the commit rule itself: DiemBFT commits only
// through a certificate over a block in the round right after its parent's, a
// contiguous 2-chain. A crashed leader leaves round gaps, so the run holds
// chains that must not commit.
func TestCommitsAreTwoChains(t *testing.T) {
	s := newSim(t, 4, 1)
	s.run(4000)
	s.checkProgress(8)

	gaps := 0
	for _, id := range s.live() {
		for _, qc := range s.commitQCs[id] {
			if vi := qc.GetVoteInfo(); vi.GetParentRound()+1 != vi.GetRound() {
				t.Fatalf("replica %d committed through a QC for round %d over a parent in round %d: not a 2-chain",
					id, vi.GetRound(), vi.GetParentRound())
			}
		}
		for _, b := range s.commits[id] {
			if b.GetRound() > 0 && b.GetQc().Round()+1 != b.GetRound() {
				gaps++
			}
		}
	}
	if gaps == 0 {
		t.Fatal("no committed block follows a round gap, so no 2-chain was ever broken")
	}
}

// TestPayloadIsCommitted checks the ledger actually carries transactions
// through, not just empty blocks.
func TestPayloadIsCommitted(t *testing.T) {
	s := newSim(t, 4)
	for i := range 40 {
		for _, id := range s.ids {
			s.pools[id].Add([]byte{byte(i)})
		}
	}
	s.run(4000)
	s.checkProgress(8)

	var payloads int
	for _, b := range s.commits[1] {
		payloads += len(b.GetPayload())
	}
	if payloads == 0 {
		t.Fatal("no transactions committed")
	}
}

// dupNet counts what a replica sent.
type dupNet struct{ proposals, votes, timeouts int }

func (n *dupNet) Proposal(*diempb.ProposalMsg) { n.proposals++ }
func (n *dupNet) Vote(*diempb.VoteMsg, uint32) { n.votes++ }
func (n *dupNet) Timeout(*diempb.TimeoutMsg)   { n.timeouts++ }
func (n *dupNet) RequestBlock([]byte)          {}

// TestDuplicateTimeoutDoesNotRetrigger pins the one place this implementation
// departs from process_remote_timeout: the paper's f+1 and 2f+1 tests sit
// outside the duplicate-sender guard, so a resent timeout runs them again on an
// unchanged sender set. Timeouts are retransmitted while a round is stuck, so
// the duplicate is certain, and re-firing means a second Bracha broadcast and a
// second TC for a round already abandoned.
func TestDuplicateTimeoutDoesNotRetrigger(t *testing.T) {
	const n = 4
	quorum, faulty := QuorumSize(n), Faulty(n)

	ledger := NewMemLedger()
	signer := newTestSigner(n)
	tree := NewBlockTree(1, quorum, ledger, signer)
	safety := NewSafety(1, signer, ledger, tree)
	net := &dupNet{}
	pm := NewPacemaker(quorum, faulty, newFakeClock(),
		simTimer, new(sync.Mutex), net, safety, tree)
	pm.AdvanceRoundQC(genesisQC) // round 1

	timeout := func(from uint32) *diempb.TimeoutMsg {
		t.Helper()
		s := NewSafety(from, newTestSigner(n), NewMemLedger(), tree)
		info := s.MakeTimeout(1, genesisQC, nil)
		if info == nil {
			t.Fatalf("replica %d refused to time out round 1", from)
		}
		return diempb.TimeoutMsg_builder{TmoInfo: info, HighCommitQc: genesisQC}.Build()
	}

	pm.ProcessRemoteTimeout(timeout(2))
	pm.ProcessRemoteTimeout(timeout(2)) // duplicate, still one sender
	if net.timeouts != 0 {
		t.Fatalf("broadcast after %d distinct senders, want none below f+1 = %d", 1, faulty+1)
	}

	pm.ProcessRemoteTimeout(timeout(3)) // f+1 distinct senders: Bracha timeout
	if net.timeouts != 1 {
		t.Fatalf("f+1 senders produced %d broadcasts, want 1", net.timeouts)
	}
	pm.ProcessRemoteTimeout(timeout(3)) // duplicate, must not fire again
	if net.timeouts != 1 {
		t.Fatalf("a duplicate timeout produced %d broadcasts, want 1", net.timeouts)
	}

	if tc := pm.ProcessRemoteTimeout(timeout(4)); tc == nil {
		t.Fatalf("quorum of %d senders produced no TC", quorum)
	}
	if tc := pm.ProcessRemoteTimeout(timeout(4)); tc != nil {
		t.Fatal("a duplicate timeout produced a second TC for the same round")
	}
}

// equivocate is p's sender signing a second block for the same round, over the
// same certificate. Only a Byzantine leader does this; the signature is its own,
// so the edge cannot tell the two apart.
func equivocate(t *testing.T, n int, p *diempb.ProposalMsg) *diempb.ProposalMsg {
	t.Helper()
	b := p.GetBlock()
	fork := NewBlock(b.GetAuthor(), b.GetRound(), [][]byte{[]byte("fork")}, b.GetQc())
	sig, err := sign(newTestSigner(n), p.GetSender(), fork.GetId())
	if err != nil {
		t.Fatal(err)
	}
	return diempb.ProposalMsg_builder{
		Block:        fork,
		LastRoundTc:  p.GetLastRoundTc(),
		HighCommitQc: p.GetHighCommitQc(),
		Sender:       p.GetSender(),
		Sig:          sig,
	}.Build()
}

// TestEquivocatingLeaderIsSafe makes replica 1 a Byzantine leader: every block
// it proposes has a twin, and the replicas split two and two on which arrives
// first. Both reach everyone, so only voting once per round keeps either twin
// from a quorum, and no round replica 1 led may ever commit.
func TestEquivocatingLeaderIsSafe(t *testing.T) {
	const n = 4
	s := newSim(t, n)
	forked := map[uint64]bool{}
	s.tamper = func(to uint32, m any) []any {
		p, ok := m.(*diempb.ProposalMsg)
		if !ok || p.GetSender() != 1 {
			return []any{m}
		}
		forked[p.GetBlock().GetRound()] = true
		twin := equivocate(t, n, p)
		if to <= 2 {
			return []any{m, twin}
		}
		return []any{twin, m}
	}
	s.run(4000)

	s.checkProgress(5)
	s.checkAgreement()
	s.checkChained()
	if len(forked) == 0 {
		t.Fatal("replica 1 never led a round")
	}
	for _, b := range s.commits[2] {
		if forked[b.GetRound()] {
			t.Fatalf("committed round %d, where replica 1 equivocated", b.GetRound())
		}
	}
}

// proposalTo is a tamper that hands every message through, except the proposal
// for round to replica to, which goes to f.
func proposalTo(to uint32, round uint64, f func(any) []any) func(uint32, any) []any {
	return func(id uint32, m any) []any {
		if p, ok := m.(*diempb.ProposalMsg); ok && id == to && p.GetBlock().GetRound() == round {
			return f(m)
		}
		return []any{m}
	}
}

// TestDroppedProposalsRecover loses a run of consecutive proposals for replica
// 4, from round 3 on. It must fetch the whole gap, one block at a time, and
// commit past it with the others.
//
// A block is requested by the walk and again by any proposal that arrives
// while it is the oldest one missing. A walk per proposal instead requests the
// bottom of a long gap once for every proposal above it.
func TestDroppedProposalsRecover(t *testing.T) {
	const maxFetches = 3
	for _, gap := range []uint64{1, 2, defaultHistory / 4} {
		t.Run(fmt.Sprint(gap), func(t *testing.T) {
			s := newSim(t, 4)
			dropped := 0
			s.tamper = func(to uint32, m any) []any {
				if p, ok := m.(*diempb.ProposalMsg); ok && to == 4 {
					if r := p.GetBlock().GetRound(); r >= 3 && r < 3+gap {
						dropped++
						return nil
					}
				}
				return []any{m}
			}
			s.run(4000 + 40*int(gap))

			if dropped == 0 {
				t.Fatal("no proposal in the gap reached replica 4")
			}
			s.checkProgress(int(gap) + 8)
			s.checkAgreement()
			s.checkChained()
			most := 0
			for _, n := range s.fetches {
				most = max(most, n)
			}
			if most > maxFetches {
				t.Fatalf("a block was requested %d times, want at most %d", most, maxFetches)
			}
		})
	}
}

// TestReorderedProposalsRecover hands replica 4 the proposal for round 3 only
// after the one for round 4, whose certificate has already moved it past round
// 3. As with a lost proposal, it must fetch the block and keep committing.
func TestReorderedProposalsRecover(t *testing.T) {
	s := newSim(t, 4)
	var held any
	hold := proposalTo(4, 3, func(m any) []any { held = m; return nil })
	s.tamper = func(to uint32, m any) []any {
		if p, ok := m.(*diempb.ProposalMsg); ok && to == 4 && p.GetBlock().GetRound() == 4 && held != nil {
			return []any{m, held}
		}
		return hold(to, m)
	}
	s.run(4000)

	if held == nil {
		t.Fatal("no proposal for round 3 reached replica 4")
	}
	s.checkProgress(8)
	s.checkAgreement()
	s.checkChained()
}

// TestAlteredFetchedQCIsRejected drops the round-3 proposal for replica 4, and
// replica 1, asked first, serves that block with its QC's round lowered. The
// block id does not cover the round, so only the QC check turns the copy away,
// and replica 4 must take the block from the next peer.
func TestAlteredFetchedQCIsRejected(t *testing.T) {
	s := newSim(t, 4)
	s.tamper = proposalTo(4, 3, func(any) []any { return nil })
	s.serve = func(peer uint32, b *diempb.Block) *diempb.Block {
		if peer != 1 || b.GetRound() != 3 {
			return b
		}
		altered := proto.Clone(b).(*diempb.Block)
		vi := altered.GetQc().GetVoteInfo()
		vi.SetRound(vi.GetRound() - 1)
		if !altered.ValidID() {
			t.Fatal("lowering the QC round changed the block id")
		}
		s.invalid++
		return altered
	}
	s.run(4000)

	if s.invalid == 0 {
		t.Fatal("replica 1 never served the round-3 block")
	}
	s.checkProgress(8)
	s.checkAgreement()
	s.checkChained()
}

// TestLostProposalThenCrash loses the round-3 proposal for replica 4, then
// crashes replica 3 in round 10. That leaves 1, 2 and 4, a bare quorum, so no
// round after the crash certifies without replica 4's vote: it must have
// fetched the block it missed and vote again.
func TestLostProposalThenCrash(t *testing.T) {
	const crashRound = 10
	s := newSim(t, 4)
	dropped := false
	drop := proposalTo(4, 3, func(any) []any { dropped = true; return nil })
	s.tamper = func(to uint32, m any) []any {
		if p, ok := m.(*diempb.ProposalMsg); ok && p.GetBlock().GetRound() == crashRound && !s.down[3] {
			s.crash(3)
		}
		return drop(to, m)
	}
	s.run(4000)

	if !dropped {
		t.Fatal("no proposal for round 3 reached replica 4")
	}
	if !s.down[3] {
		t.Fatalf("no proposal for round %d, so replica 3 never crashed", crashRound)
	}
	for _, id := range s.live() {
		after := 0
		for _, b := range s.commits[id] {
			if b.GetRound() > crashRound {
				after++
			}
		}
		if after < 3 {
			t.Fatalf("replica %d committed %d blocks from after round %d, want at least 3", id, after, crashRound)
		}
	}
	s.checkAgreement()
	s.checkChained()
}

// TestReputationStopsElectingACrashedReplica crashes replica 1 in round 40.
// Round-robin keeps electing it for two rounds in every eight, and those end on
// a TC. Reputation drops it once its votes have left the window, so from round
// 80 on no round should need one.
func TestReputationStopsElectingACrashedReplica(t *testing.T) {
	const crashRound, steadyRound = 40, 80
	for _, reputation := range []bool{false, true} {
		t.Run(fmt.Sprintf("reputation=%v", reputation), func(t *testing.T) {
			s := newSimElecting(t, 4, reputation)
			var before *State
			s.tamper = func(to uint32, m any) []any {
				if p, ok := m.(*diempb.ProposalMsg); ok {
					r := p.GetBlock().GetRound()
					if r >= crashRound && !s.down[1] {
						s.crash(1)
					}
					if r >= steadyRound && before == nil {
						st := s.cores[2].State()
						before = &st
					}
				}
				return []any{m}
			}
			s.run(4000)

			if before == nil {
				t.Fatalf("never reached round %d", steadyRound)
			}
			after := s.cores[2].State()
			tcs, rounds := after.TCRounds-before.TCRounds, after.Round-before.Round
			t.Logf("from round %d: %d rounds, %d of them entered on a TC", before.Round, rounds, tcs)
			if rounds < 40 {
				t.Fatalf("advanced %d rounds after round %d, want at least 40", rounds, before.Round)
			}
			if reputation && tcs != 0 {
				t.Errorf("%d rounds entered on a TC, want none: the crashed replica is still elected", tcs)
			}
			if !reputation && tcs == 0 {
				t.Error("no round entered on a TC, but round-robin elects the crashed replica")
			}
			s.checkAgreement()
			s.checkChained()
		})
	}
}
