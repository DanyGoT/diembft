package replica

import (
	"slices"
	"time"

	"github.com/DanyGoT/diembft/proto/diempb"
)

// pool is the MemPool (DiemBFT 3.6) over every command this replica has
// received and not yet seen commit: those submitted to it in process, and
// every network client's. It runs under the replica's lock.
//
// The paper's MemPool hands a command out once. Here every replica proposes
// from its own pool, so a command stays until it commits, in any leader's
// block, and a leader leaves out what is already on the branch it extends. A
// command on an abandoned branch is then eligible again as it is.
type pool struct {
	batch, size int
	queue       []entry // oldest first
	held        map[cmdKey]struct{}
	flights     []flight // this replica's sent proposals, oldest first
}

// entry is a submitted command, encoded as a block payload entry.
type entry struct {
	key       cmdKey
	cmd       []byte
	submitted time.Time
}

// flight is one of this replica's sent proposals.
type flight struct {
	round uint64
	sent  time.Time
}

func newPool(batch, size int) *pool {
	return &pool{batch: batch, size: size, held: map[cmdKey]struct{}{}}
}

// add queues cmd, named key. A command already held counts as added; a new one
// is refused when the pool already holds size commands.
func (p *pool) add(key cmdKey, cmd []byte) bool {
	if _, ok := p.held[key]; ok {
		return true
	}
	if len(p.queue) >= p.size {
		return false
	}
	p.held[key] = struct{}{}
	p.queue = append(p.queue, entry{key: key, cmd: cmd, submitted: time.Now()})
	return true
}

// GetTransactions is the paper's MemPool.get_transactions (3.6): the oldest
// batch commands not already on branch. A client's commands commit in seq
// order, so a command at or below its client's highest seq on the branch is
// left out too. It removes nothing.
func (p *pool) GetTransactions(branch []*diempb.Block) [][]byte {
	_, onBranch := commands(branch...)
	var cmds [][]byte
	for _, e := range p.queue {
		if len(cmds) == p.batch {
			break
		}
		if seq, ok := onBranch[e.key.client]; ok && e.key.seq <= seq {
			continue
		}
		cmds = append(cmds, e.cmd)
	}
	return cmds
}

// proposed records that this replica sent its proposal for round.
func (p *pool) proposed(round uint64, sent time.Time) {
	p.flights = append(p.flights, flight{round: round, sent: sent})
}

// committed drops what b settles: its commands, and every other command of
// their clients at or below the committed seq, which can no longer commit. A
// client that gives up on a command and moves on leaves such a command behind.
// If this replica proposed b, own is true, sent is when, and carried is the
// pooled commands b committed, for their latencies. Commit order is ancestors
// first, so a proposal of this replica's at or below b's round that is not b
// never will commit, and is forgotten.
func (p *pool) committed(b *diempb.Block, self uint32) (sent time.Time, carried []entry, own bool) {
	i := 0
	for ; i < len(p.flights) && p.flights[i].round <= b.GetRound(); i++ {
		if p.flights[i].round == b.GetRound() && b.GetAuthor() == self {
			sent, own = p.flights[i].sent, true
		}
	}
	p.flights = p.flights[i:]

	keys, top := commands(b)
	p.queue = slices.DeleteFunc(p.queue, func(e entry) bool {
		if seq, ok := top[e.key.client]; !ok || e.key.seq > seq {
			return false
		}
		delete(p.held, e.key)
		if _, in := keys[e.key]; own && in {
			carried = append(carried, e)
		}
		return true
	})
	return sent, carried, own
}

// commands is the commands blocks carry, and each client's highest seq among
// them.
func commands(blocks ...*diempb.Block) (keys map[cmdKey]struct{}, top map[uint64]uint64) {
	keys, top = map[cmdKey]struct{}{}, map[uint64]uint64{}
	for _, b := range blocks {
		for _, entry := range b.GetPayload() {
			if client, seq, ok := diempb.CommandID(entry); ok {
				keys[cmdKey{client, seq}] = struct{}{}
				top[client] = max(top[client], seq)
			}
		}
	}
	return keys, top
}
