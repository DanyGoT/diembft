package diem

import (
	"bytes"
	"slices"
	"testing"

	"github.com/DanyGoT/diembft/proto/diempb"
)

func TestNewMemLedgerGenesisCommitted(t *testing.T) {
	l := NewMemLedger()

	if _, ok := l.CommittedBlock(genesisBlock.GetId()); !ok {
		t.Fatal("genesis is not committed")
	}
	state, ok := l.PendingState(genesisBlock.GetId())
	if !ok {
		t.Fatal("no commit state for genesis")
	}
	// A zero state id is the paper's bottom; genesis must not be mistaken for
	// "nothing committed yet".
	if bytes.Equal(state, zeroHash[:]) {
		t.Fatal("genesis commit state is zero, indistinguishable from the paper's bottom")
	}
}

func TestSpeculateOverKnownParentStoresState(t *testing.T) {
	l := NewMemLedger()
	b := NewBlock(1, 1, [][]byte{{0x01}}, bareQC(genesisBlock.GetId(), 0))

	state := l.Speculate(b)
	if bytes.Equal(state, zeroHash[:]) {
		t.Fatal("Speculate returned the zero state over a known parent")
	}
	got, ok := l.PendingState(b.GetId())
	if !ok || !bytes.Equal(got, state) {
		t.Fatalf("PendingState(b) = (%x, %v), want (%x, true)", got, ok, state)
	}
}

func TestSpeculateOverUnknownParentStoresNothing(t *testing.T) {
	l := NewMemLedger()
	b := NewBlock(1, 1, nil, bareQC(hashOf(0xFF), 0))

	if state := l.Speculate(b); !bytes.Equal(state, zeroHash[:]) {
		t.Fatalf("Speculate over an unknown parent = %x, want zero", state)
	}
	if _, ok := l.PendingState(b.GetId()); ok {
		t.Fatal("Speculate over an unknown parent stored a state anyway")
	}
}

func TestPendingStateAnswersForCommittedAndPendingBlocks(t *testing.T) {
	l := NewMemLedger()

	if _, ok := l.PendingState(genesisBlock.GetId()); !ok {
		t.Fatal("PendingState does not answer for the last committed block")
	}

	b := NewBlock(1, 1, nil, bareQC(genesisBlock.GetId(), 0))
	state := l.Speculate(b)
	if got, ok := l.PendingState(b.GetId()); !ok || !bytes.Equal(got, state) {
		t.Fatalf("PendingState(pending block) = (%x, %v), want (%x, true)", got, ok, state)
	}
}

// TestBranchWalksToTheFrontier: Branch is the speculated blocks back to the
// commit frontier, newest first; empty at the frontier, and not known past a
// gap or for a block never seen.
func TestBranchWalksToTheFrontier(t *testing.T) {
	l := NewMemLedger()
	b1 := NewBlock(1, 1, nil, bareQC(genesisBlock.GetId(), 0))
	b2 := NewBlock(1, 2, nil, bareQC(b1.GetId(), 1))
	held := NewBlock(1, 4, nil, bareQC(hashOf(0xEE), 3))
	for _, b := range []*diempb.Block{b1, b2, held} {
		l.Speculate(b)
	}

	if got, ok := l.Branch(b2.GetId()); !ok || !slices.Equal(got, []*diempb.Block{b2, b1}) {
		t.Errorf("Branch(b2) = %v, %v; want [b2 b1], true", got, ok)
	}
	if got, ok := l.Branch(genesisBlock.GetId()); !ok || len(got) != 0 {
		t.Errorf("Branch(frontier) = %v, %v; want empty, true", got, ok)
	}
	for _, id := range [][]byte{held.GetId(), hashOf(0xFF)} {
		if _, ok := l.Branch(id); ok {
			t.Errorf("Branch(%x) is known, want not", id[:2])
		}
	}
	l.Commit(committing(b1.GetId()))
	if got, ok := l.Branch(b2.GetId()); !ok || !slices.Equal(got, []*diempb.Block{b2}) {
		t.Errorf("after committing b1, Branch(b2) = %v, %v; want [b2], true", got, ok)
	}
}

// committing is a certificate whose vote commits the block with id.
func committing(id []byte) *diempb.QuorumCert {
	return qcWith(voteInfo(hashOf(0xC0), 0, id, 0), hashOf(1))
}

func TestCommitFrontierIsNoop(t *testing.T) {
	l := NewMemLedger()
	before := l.commitID

	l.Commit(committing([]byte(before)))

	if l.commitID != before {
		t.Fatalf("Commit(frontier) moved the frontier from %x to %x", before, l.commitID)
	}
}

func TestCommitNonDescendantDoesNothing(t *testing.T) {
	l := NewMemLedger()
	before := l.commitID

	// Never speculated, so it cannot be a descendant of the frontier.
	stray := NewBlock(1, 1, nil, bareQC(hashOf(0xAB), 0))
	l.Commit(committing(stray.GetId()))

	if l.commitID != before {
		t.Fatalf("Commit(non-descendant) moved the frontier from %x to %x", before, l.commitID)
	}
	if _, ok := l.CommittedBlock(stray.GetId()); ok {
		t.Fatal("a non-descendant block was committed")
	}
}

func TestCommitAdvancesOverPrefixAndFiresOnCommitInOrder(t *testing.T) {
	l := NewMemLedger()
	var committed [][]byte
	var by *diempb.QuorumCert
	l.OnCommit = func(chain []*diempb.Block, qc *diempb.QuorumCert) {
		for _, b := range chain {
			committed = append(committed, b.GetId())
		}
		by = qc
	}

	b1 := NewBlock(1, 1, nil, bareQC(genesisBlock.GetId(), 0))
	l.Speculate(b1)
	b2 := NewBlock(1, 2, nil, bareQC(b1.GetId(), 1))
	l.Speculate(b2)
	b3 := NewBlock(1, 3, nil, bareQC(b2.GetId(), 2))
	l.Speculate(b3)

	qc := committing(b3.GetId())
	l.Commit(qc)

	want := [][]byte{b1.GetId(), b2.GetId(), b3.GetId()}
	if !slices.EqualFunc(committed, want, bytes.Equal) {
		t.Fatalf("OnCommit got %x, want %x (oldest first)", committed, want)
	}
	if by != qc {
		t.Fatal("OnCommit did not get the certificate that committed the chain")
	}
	for _, id := range want {
		if _, ok := l.CommittedBlock(id); !ok {
			t.Fatalf("block %x not committed", id)
		}
	}
}

func TestCommitPrunesConflictingForks(t *testing.T) {
	l := NewMemLedger()
	qc0 := bareQC(genesisBlock.GetId(), 0)
	forkA := NewBlock(1, 1, [][]byte{{0xA}}, qc0)
	forkB := NewBlock(1, 1, [][]byte{{0xB}}, qc0)
	l.Speculate(forkA)
	l.Speculate(forkB)

	l.Commit(committing(forkA.GetId()))

	if _, ok := l.CommittedBlock(forkA.GetId()); !ok {
		t.Fatal("the committed branch did not survive")
	}
	if _, ok := l.PendingState(forkB.GetId()); ok {
		t.Fatal("the conflicting branch survived Commit")
	}
}

func TestHistoryBoundsRetentionButKeepsFrontier(t *testing.T) {
	l := NewMemLedger()
	l.History = 1

	parent, parentRound := genesisBlock.GetId(), uint64(0)
	var blocks []*diempb.Block
	for i := uint64(1); i <= 3; i++ {
		b := NewBlock(1, i, nil, bareQC(parent, parentRound))
		l.Speculate(b)
		l.Commit(committing(b.GetId()))
		blocks = append(blocks, b)
		parent, parentRound = b.GetId(), i
	}

	if _, ok := l.CommittedBlock(genesisBlock.GetId()); ok {
		t.Fatal("genesis survived past the history bound")
	}
	if _, ok := l.CommittedBlock(blocks[0].GetId()); ok {
		t.Fatal("the oldest commit survived past the history bound")
	}
	last := blocks[len(blocks)-1]
	if _, ok := l.CommittedBlock(last.GetId()); !ok {
		t.Fatal("the current frontier was forgotten")
	}
}

func TestCommittedBackYieldsNewestFirstAtOrBelowRound(t *testing.T) {
	l := NewMemLedger()
	b := commitChain(l, link{round: 1}, link{round: 2}, link{round: 4}, link{round: 5})

	for _, c := range []struct {
		round uint64
		want  []*diempb.Block
	}{
		{0, nil},
		{2, []*diempb.Block{b[1], b[0]}},
		{3, []*diempb.Block{b[1], b[0]}},
		{9, []*diempb.Block{b[3], b[2], b[1], b[0]}},
	} {
		if got := slices.Collect(l.committedBack(c.round)); !slices.Equal(got, c.want) {
			t.Errorf("committedBack(%d) = %v, want %v", c.round, rounds(got), rounds(c.want))
		}
	}

	pruned := NewMemLedger()
	pruned.History = 2
	commitChain(pruned, link{round: 1}, link{round: 2}, link{round: 4}, link{round: 5}, link{round: 6})
	if got := rounds(slices.Collect(pruned.committedBack(9))); !slices.Equal(got, []uint64{6, 5}) {
		t.Errorf("past the history bound committedBack(9) = %v, want [6 5]", got)
	}
}

func rounds(bs []*diempb.Block) []uint64 {
	out := make([]uint64, len(bs))
	for i, b := range bs {
		out[i] = b.GetRound()
	}
	return out
}
