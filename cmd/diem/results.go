package main

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/DanyGoT/diembft/diem"
	"github.com/DanyGoT/diembft/diemnet"
	"github.com/DanyGoT/diembft/proto/diempb"
	"github.com/DanyGoT/diembft/replica"
	"github.com/relab/gorums/benchkit"
)

// summary is what report needs from one replica after its run.
type summary struct {
	id       uint32
	log      []*diempb.Block
	commands uint64
	propose  time.Duration
	state    diem.State
	counters diemnet.Counters
}

func summarize(r *replica.Replica) summary {
	return summary{
		id:       r.ID(),
		log:      r.Log(),
		commands: r.Commands(),
		propose:  r.ProposeToCommit(),
		state:    r.State(),
		counters: r.Counters(),
	}
}

// report prints each replica's committed depth and the peers it dropped
// messages to, and checks the logs agree over their common prefix, which is
// the whole point of running the thing.
func report(w io.Writer, sums []summary) error {
	for _, s := range sums {
		_, _ = fmt.Fprintf(w, "replica %d: committed %d (%d commands), propose to commit %v, dropped %d, declined for a missing ancestor %d, rejected %d, wrong leader %d, rounds on a TC %d\n",
			s.id, len(s.log), s.commands, s.propose.Round(time.Microsecond), s.counters.OutboundDropped, s.state.DeclinedMissingAncestor, s.counters.Rejected, s.state.WrongLeader, s.state.TCRounds)
		for _, id := range slices.Sorted(maps.Keys(s.counters.DroppedTo)) {
			if n := s.counters.DroppedTo[id]; n > 0 {
				_, _ = fmt.Fprintf(w, "  to peer %d: dropped %d\n", id, n)
			}
		}
		_, _ = fmt.Fprintln(w, chainLine(s))
	}
	for i, a := range sums {
		for _, b := range sums[i+1:] {
			for k := range min(len(a.log), len(b.log)) {
				if !bytes.Equal(a.log[k].GetId(), b.log[k].GetId()) {
					return fmt.Errorf("replicas %d and %d disagree at commit %d", a.id, b.id, k)
				}
			}
		}
	}
	if len(sums) > 1 {
		_, _ = fmt.Fprintln(w, "logs agree over their common prefix")
	}
	for _, s := range sums {
		if len(s.log) == 0 {
			return fmt.Errorf("replica %d committed no block", s.id)
		}
	}
	return nil
}

// chainStride and chainTail pick the heights chainLine prints.
const chainStride, chainTail = 100, 16

// chainLine is s's committed chain as height=id pairs, the id cut to 8 bytes:
// every chainStride-th height and the last chainTail. A block id hashes its
// parent's (diempb.Block.ComputeID), so replicas in different processes that
// print the same id at a height committed the same chain up to it.
func chainLine(s summary) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "replica %d chain:", s.id)
	h := len(s.log)
	for k := 1; k <= h; k++ {
		if k%chainStride == 0 || k > h-chainTail {
			id := s.log[k-1].GetId()
			_, _ = fmt.Fprintf(&b, " %d=%x", k, id[:min(8, len(id))])
		}
	}
	return b.String()
}

// writeResults writes results to -output, labelled with the run's dimensions
// for a cluster of n replicas, so benchkit/cmd/sweep can collect them.
func (o *options) writeResults(n int, results []*benchkit.Result) error {
	for _, res := range results {
		cfg := res.GetConfig()
		cfg.ApplyDimensions(benchkit.Dimensions{
			Benchmark: o.benchmark(), Nodes: n,
			Workers: o.std.Workers, Payload: o.std.Payload, Rate: o.std.Rate,
			SendBuffer: int(o.sendBuffer), RecvBuffer: int(o.recvBuffer),
		})
		cfg.SetDuration(int64(o.std.Duration))
		cfg.SetInterval(int64(o.std.Interval))
		cfg.SetStatsMode(o.std.StatsMode)
	}
	label := cmp.Or(o.std.Self, "local")
	if o.client {
		label = "client"
	}
	return benchkit.WriteLabeledReport(results, label, o.std.Output)
}

// benchmark names what an op is: a command timed at a replica, at a network
// client, or an empty call.
func (o *options) benchmark() string {
	switch {
	case o.client && o.ping:
		return "diem-ping"
	case o.client && o.ack:
		return "diem-ack"
	case o.client:
		return "diem-client"
	}
	return "diem"
}
