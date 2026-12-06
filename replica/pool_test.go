package replica

import (
	"slices"
	"testing"
	"time"

	"github.com/DanyGoT/diembft/proto/diempb"
)

const self = 1

func poolOf(batch int, cmds ...*diempb.Command) *pool {
	p := newPool(batch, len(cmds))
	for _, c := range cmds {
		p.add(keyOf(c), c.Encode())
	}
	return p
}

// by is a block of round, proposed by author, carrying cmds.
func by(author uint32, round uint64, cmds ...*diempb.Command) *diempb.Block {
	b := carrying(round, cmds...)
	b.SetAuthor(author)
	return b
}

func wantCmds(t *testing.T, what string, got [][]byte, want ...*diempb.Command) {
	t.Helper()
	enc := make([][]byte, len(want))
	for i, c := range want {
		enc[i] = c.Encode()
	}
	if !slices.EqualFunc(got, enc, slices.Equal) {
		t.Errorf("%s: got %d commands %q, want %v", what, len(got), got, want)
	}
}

// TestPoolLeavesOutTheBranch pins the shared pool's exclusion: a leader leaves
// out what the branch it extends already carries, without using up the batch
// on it, and the same command is eligible again on another branch, so a branch
// that is abandoned needs nothing put back. It commits once and is gone.
func TestPoolLeavesOutTheBranch(t *testing.T) {
	a, b, c := command(1, 1), command(2, 1), command(3, 1)
	p := poolOf(2, a, b, c)

	branch := []*diempb.Block{by(2, 4, a)}
	wantCmds(t, "over a branch carrying a", p.GetTransactions(branch), b, c)
	wantCmds(t, "over another branch", p.GetTransactions(nil), a, b)

	p.committed(by(3, 5, a), self)
	wantCmds(t, "after a committed", p.GetTransactions(nil), b, c)
}

// TestPoolLeavesOutOvertakenSeqs: a client's commands commit in seq order, so
// with seq 2 on the branch, seq 1 cannot commit above it.
func TestPoolLeavesOutOvertakenSeqs(t *testing.T) {
	p := poolOf(4, command(1, 1), command(2, 1))
	wantCmds(t, "over a branch carrying client 1's seq 2", p.GetTransactions([]*diempb.Block{by(2, 4, command(1, 2))}), command(2, 1))
}

// TestPoolDropsWhatAnyBlockSettles pins that every replica frees its pool on
// every commit, whoever proposed the block: the committed command, and an
// older one of the same client that a client left behind and that can no
// longer commit. A pool that frees only its own blocks fills up.
func TestPoolDropsWhatAnyBlockSettles(t *testing.T) {
	left, next, other := command(1, 1), command(1, 2), command(2, 1)
	p := poolOf(4, left, next, other)
	if p.add(keyOf(command(3, 1)), command(3, 1).Encode()) {
		t.Fatal("a full pool accepted a command")
	}
	if _, carried, own := p.committed(by(2, 5, next), self); own || carried != nil {
		t.Errorf("another replica's block: own %v, carried %d; want false, none", own, len(carried))
	}
	wantCmds(t, "after client 1's seq 2 committed", p.GetTransactions(nil), other)
	if !p.add(keyOf(command(3, 1)), command(3, 1).Encode()) {
		t.Error("the committed commands still count against the pool's size")
	}
}

// TestPoolHoldsACommandOnce: a command submitted again, as a replayed call or
// by a second client connection, is held once, even when the pool is full.
func TestPoolHoldsACommandOnce(t *testing.T) {
	a := command(1, 1)
	p := poolOf(4, a)
	if !p.add(keyOf(a), a.Encode()) {
		t.Fatal("a full pool refused a command it already holds")
	}
	if len(p.queue) != 1 {
		t.Errorf("the pool holds %d copies, want 1", len(p.queue))
	}
}

// TestPoolTimesOwnBlocks pins what an own commit reports: when it was sent,
// and only the commands it committed, not an older one it settled with them.
// A proposal of its own at or below the committed round is forgotten.
func TestPoolTimesOwnBlocks(t *testing.T) {
	left, next := command(1, 1), command(1, 2)
	p := poolOf(4, left, next)
	sent := time.Now()
	p.proposed(5, sent)
	p.proposed(7, time.Now())
	p.proposed(9, time.Now())

	gotSent, carried, own := p.committed(by(self, 5, next), self)
	if !own || !gotSent.Equal(sent) {
		t.Errorf("own round 5: own %v, sent %v; want true, %v", own, gotSent, sent)
	}
	if len(carried) != 1 || carried[0].key != keyOf(next) {
		t.Errorf("own round 5 carried %v, want client 1's seq 2 only", carried)
	}
	p.committed(by(2, 8), self)
	if len(p.flights) != 1 || p.flights[0].round != 9 {
		t.Errorf("flights = %v, want round 9 only", p.flights)
	}
}
