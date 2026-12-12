package replica

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DanyGoT/diembft/diem"
	"github.com/DanyGoT/diembft/diemcrypto"
	"github.com/DanyGoT/diembft/diemnet"
	"github.com/DanyGoT/diembft/proto/diempb"
	"github.com/relab/gorums"
	"github.com/relab/gorums/benchkit"
	"google.golang.org/grpc"
)

const testRound = 20 * time.Millisecond

// waitFor polls pred until it holds or timeout passes, so no test needs a
// sleep to synchronise on a condition.
func waitFor(timeout time.Duration, pred func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if pred() {
			return true
		}
		if time.Now().After(deadline) {
			return pred()
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// cluster builds n replicas on one process's Gorums local servers, adding dial
// to their dial options and letting edit, if set, change each Config. It
// returns them with a func that runs them under ctx and blocks until every Run
// has returned.
func cluster(t *testing.T, n int, round time.Duration, edit func(*Config), dial ...gorums.DialOption) ([]*Replica, func(context.Context)) {
	t.Helper()

	privs, pubs, err := diemcrypto.GenerateKeys(n)
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	rejected := new(atomic.Uint64)
	srvs, stopSrvs, err := diemnet.LocalServers(n, diemcrypto.New(nil, pubs), rejected, nil, nil, dial...)
	if err != nil {
		t.Fatalf("LocalServers: %v", err)
	}
	t.Cleanup(stopSrvs)

	reps := make([]*Replica, n)
	for i := range n {
		id := uint32(i + 1)
		cfg := Config{
			ID:           id,
			Key:          privs[id],
			Keys:         pubs,
			RoundTimeout: round,
			Measure:      benchkit.Options{Interval: round},
			Server:       srvs[i],
			Rejected:     rejected,
		}
		if edit != nil {
			edit(&cfg)
		}
		reps[i] = mustNew(t, cfg)
	}

	run := func(ctx context.Context) {
		var wg sync.WaitGroup
		for _, r := range reps {
			wg.Go(func() {
				if err := r.Run(ctx); !errors.Is(err, context.Canceled) {
					t.Errorf("replica %d: Run returned %v, want context.Canceled", r.ID(), err)
				}
			})
		}
		wg.Wait()
	}
	return reps, run
}

func mustNew(t *testing.T, cfg Config) *Replica {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func depths(reps []*Replica) []int {
	d := make([]int, len(reps))
	for i, r := range reps {
		d[i] = len(r.Log())
	}
	return d
}

// TestClusterCommitsIdenticalPrefix runs four replicas over real
// Gorums and checks they commit an agreeing, genesis-rooted chain with nothing
// dropped or rejected on the happy path. Every block id on the receiving side
// was recomputed from the wire form, so an agreeing chain is also the proof
// that the wire round trip is faithful.
func TestClusterCommitsIdenticalPrefix(t *testing.T) {
	const n = 4
	reps, run := cluster(t, n, testRound, nil)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()

	const wantDepth = 20
	if !waitFor(10*time.Second, func() bool {
		for _, r := range reps {
			if len(r.Log()) < wantDepth {
				return false
			}
		}
		return true
	}) {
		t.Fatalf("depths after timeout: %v, want every replica >= %d", depths(reps), wantDepth)
	}

	logs := make([][]*diempb.Block, n)
	for i, r := range reps {
		logs[i] = r.Log()
	}
	for i := range logs {
		for j := i + 1; j < n; j++ {
			for k := range min(len(logs[i]), len(logs[j])) {
				if !bytes.Equal(logs[i][k].GetId(), logs[j][k].GetId()) {
					t.Fatalf("replicas %d and %d disagree at commit %d: round %d against round %d",
						i+1, j+1, k, logs[i][k].GetRound(), logs[j][k].GetRound())
				}
			}
		}
	}
	for i, log := range logs {
		if !bytes.Equal(log[0].ParentID(), diem.GenesisQC().BlockID()) {
			t.Errorf("replica %d: the first commit does not extend genesis", i+1)
		}
		for k := 1; k < len(log); k++ {
			if !bytes.Equal(log[k].ParentID(), log[k-1].GetId()) {
				t.Errorf("replica %d: commit %d does not extend commit %d", i+1, k, k-1)
			}
			if log[k].GetRound() <= log[k-1].GetRound() {
				t.Errorf("replica %d: commit rounds not increasing: %d then %d", i+1, log[k-1].GetRound(), log[k].GetRound())
			}
		}
	}

	for _, r := range reps {
		c := r.Counters()
		if c.OutboundDropped != 0 || c.Rejected != 0 {
			// Either would mean the harness misconfigured a replica (a missing
			// peer or a bad key), not a protocol-level fault.
			t.Errorf("replica %d: Counters = %+v, want zero OutboundDropped and Rejected", r.ID(), c)
		}
		// Not an assertion: a replica that misses a proposal declines to vote
		// on its descendants until it has fetched it, and the rate is what the
		// report quotes about that gap.
		t.Logf("replica %d: committed %d, declined for a missing ancestor %d",
			r.ID(), len(r.Log()), r.State().DeclinedMissingAncestor)
	}

	cancel()
	<-allDone
}

// TestResultCountsOwnCommands pins that a replica's result counts only the
// commands committed in its own blocks, here those submitted to it, so the
// replicas' throughputs sum to the system rate rather than n times it, and that
// the interval stream covers every op.
func TestResultCountsOwnCommands(t *testing.T) {
	reps, run := cluster(t, 4, testRound, nil)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()

	const perReplica = 5
	var wg sync.WaitGroup
	for _, r := range reps {
		wg.Go(func() {
			<-r.Started()
			for i := range perReplica {
				p, ok := r.Submit(command(uint64(r.ID()), uint64(i+1)))
				if !ok {
					t.Errorf("replica %d: Submit refused command %d", r.ID(), i)
					return
				}
				select {
				case <-p.Done():
				case <-time.After(10 * time.Second):
					t.Errorf("replica %d: command %d did not commit", r.ID(), i)
					return
				}
			}
		})
	}
	wg.Wait()
	cancel()
	<-allDone

	for _, r := range reps {
		res := r.Result()
		if got := res.GetTotalOps(); got != perReplica {
			t.Errorf("replica %d: TotalOps = %d, want %d of %d committed commands", r.ID(), got, perReplica, r.Commands())
		}
		var streamed uint64
		for _, e := range res.GetEvents() {
			streamed += e.GetThroughput().GetOps()
		}
		if streamed != perReplica {
			t.Errorf("replica %d: interval events carry %d ops, want %d", r.ID(), streamed, perReplica)
		}
	}
}

// command is seq of client, with a payload naming both.
func command(client, seq uint64) *diempb.Command {
	return diempb.Command_builder{Client: client, Seq: seq, Payload: fmt.Appendf(nil, "%d-%d", client, seq)}.Build()
}

// TestSubmitCommitsOnEveryReplica pins that a command submitted to one replica
// reaches every replica's OnCommit once, and that its submitter is told once
// it has committed there. Replica 1 submits one command twice, which shares
// one Pending and commits once.
func TestSubmitCommitsOnEveryReplica(t *testing.T) {
	const n = 4
	var mu sync.Mutex
	seen := make([]map[string]int, n)
	reps, run := cluster(t, n, testRound, func(cfg *Config) {
		i := cfg.ID - 1
		seen[i] = map[string]int{}
		cfg.OnCommit = func(b *diempb.Block) {
			mu.Lock()
			defer mu.Unlock()
			for _, cmd := range b.GetPayload() {
				seen[i][string(cmd)]++
			}
		}
	})
	if _, ok := reps[0].Submit(command(1, 1)); ok {
		t.Error("Submit before Started accepted a command")
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()

	want := map[string]int{}
	var pending []*Pending
	submit := func(r *Replica, cmd *diempb.Command) {
		p, ok := r.Submit(cmd)
		if !ok {
			t.Fatalf("replica %d: Submit refused %v", r.ID(), cmd)
		}
		pending = append(pending, p)
		want[string(cmd.Encode())] = 1
	}
	for _, r := range reps {
		<-r.Started()
		submit(r, command(uint64(r.ID()), 1))
	}
	twice := command(9, 1)
	submit(reps[0], twice)
	submit(reps[0], twice)
	if pending[n] != pending[n+1] {
		t.Error("the same command submitted twice got two Pendings")
	}
	for i, p := range pending {
		select {
		case <-p.Done():
		case <-time.After(10 * time.Second):
			t.Fatalf("command %d did not commit", i)
		}
	}
	all := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for i := range seen {
			if len(seen[i]) < len(want) {
				return false
			}
		}
		return true
	}
	if !waitFor(10*time.Second, all) {
		t.Fatal("not every replica committed every command")
	}
	cancel()
	<-allDone
	if _, ok := reps[0].Submit(command(1, 2)); ok {
		t.Error("Submit after Run returned accepted a command")
	}

	for i, m := range seen {
		if !maps.Equal(m, want) {
			t.Errorf("replica %d committed %v, want %v", i+1, m, want)
		}
	}
}

// TestNetworkClientGetsAProof: a client submits to every replica over Gorums
// and gets back a proof, which it checks, that its command committed; its last
// command waits for f+1 answers instead. Every replica may propose a command,
// and a leader leaves out what its branch carries, so every log carries each
// command once.
func TestNetworkClientGetsAProof(t *testing.T) {
	const n, cmds, client = 4, 4, 6
	var keys map[uint32]*ecdsa.PublicKey
	reps, run := cluster(t, n, testRound, func(cfg *Config) { keys = cfg.Keys })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()

	addrs := make(map[uint32]string, n)
	for _, r := range reps {
		addrs[r.ID()] = r.net.Addr()
	}
	c, err := diemnet.Dial(addrs, nil, diem.NewVerifier(diemcrypto.New(nil, keys), diem.QuorumSize(n)))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(c.Close)
	for seq := uint64(1); seq <= cmds; seq++ {
		sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
		if seq == cmds {
			err := c.SubmitAck(sctx, command(client, seq))
			scancel()
			if err != nil {
				t.Fatalf("SubmitAck %d: %v", seq, err)
			}
			continue
		}
		_, err := c.Submit(sctx, command(client, seq))
		scancel()
		if err != nil {
			t.Fatalf("Submit %d: %v", seq, err)
		}
	}
	committed := func() bool {
		for _, r := range reps {
			if r.Commands() < cmds {
				return false
			}
		}
		return true
	}
	if !waitFor(10*time.Second, committed) {
		t.Fatal("not every replica committed every command")
	}
	cancel()
	<-allDone
	for _, r := range reps {
		var carried int
		for _, b := range r.Log() {
			carried += len(b.GetPayload())
		}
		if carried != cmds {
			t.Errorf("replica %d: the log carries %d commands, want each of %d once", r.ID(), carried, cmds)
		}
	}
}

// alone is replica 1 of 2, whose peer never comes up.
func alone(t *testing.T, startTimeout time.Duration) *Replica {
	t.Helper()
	privs, pubs, err := diemcrypto.GenerateKeys(2)
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	down, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := down.Close(); err != nil {
		t.Fatal(err)
	}
	return mustNew(t, Config{
		ID: 1, Key: privs[1], Keys: pubs,
		Listen:       "127.0.0.1:0",
		Peers:        map[uint32]string{1: "127.0.0.1:0", 2: down.Addr().String()},
		StartTimeout: startTimeout,
	})
}

// TestNetworkClientOutlivesACrashedReplica: no replica owns a client's
// commands, so a client keeps committing when any one replica crashes. Client
// 6 is the one replica 3 would own by client mod n.
func TestNetworkClientOutlivesACrashedReplica(t *testing.T) {
	const n, cmds, client, crashed = 4, 3, 6, 3
	var keys map[uint32]*ecdsa.PublicKey
	reps, _ := cluster(t, n, testRound, func(cfg *Config) { keys = cfg.Keys })
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait) // after cancel: cleanups run last first
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	crashCtx, crash := context.WithCancel(ctx)
	down := make(chan struct{})
	for _, r := range reps {
		if r.ID() == crashed {
			wg.Go(func() { _ = r.Run(crashCtx); close(down) })
			continue
		}
		wg.Go(func() { _ = r.Run(ctx) })
	}

	addrs := make(map[uint32]string, n)
	for _, r := range reps {
		<-r.Started()
		addrs[r.ID()] = r.net.Addr()
	}
	c, err := diemnet.Dial(addrs, nil, diem.NewVerifier(diemcrypto.New(nil, keys), diem.QuorumSize(n)))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(c.Close)
	crash()
	<-down
	for seq := uint64(1); seq <= cmds; seq++ {
		sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := c.Submit(sctx, command(client, seq))
		scancel()
		if err != nil {
			t.Fatalf("Submit %d with replica %d crashed: %v", seq, crashed, err)
		}
	}
}

// TestRunFailsAtStartTimeout: a replica whose peer never comes up gives up at
// the start timeout instead of waiting for ever.
func TestRunFailsAtStartTimeout(t *testing.T) {
	lone := alone(t, 200*time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- lone.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStartTimeout) {
			t.Fatalf("Run returned %v, want ErrStartTimeout", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run still waiting 10 s past a 200 ms start timeout")
	}
}

// TestStartedWaitsForPeers pins that Started, which cmd/diem counts
// -fault-kill-after from, closes only once every peer is connected: not while
// one is down, and once the whole cluster is up.
func TestStartedWaitsForPeers(t *testing.T) {
	lone := alone(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := lone.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run with a peer down returned %v, want context.DeadlineExceeded", err)
	}
	select {
	case <-lone.Started():
		t.Fatal("Started closed while a peer was down")
	default:
	}

	reps, run := cluster(t, 4, testRound, nil)
	ctx, cancel = context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()
	for _, r := range reps {
		select {
		case <-r.Started():
		case <-time.After(10 * time.Second):
			t.Fatalf("replica %d: Started not closed with every peer up", r.ID())
		}
	}
	cancel()
	<-allDone
}

// TestStartWaitsForEveryReplica holds replica 1's streams to its peers, so
// replicas 2-4 have every peer connected and replica 1 has none. No replica may
// start while the streams are held, and every one starts once they are let go.
func TestStartWaitsForEveryReplica(t *testing.T) {
	const n = 4
	privs, pubs, err := diemcrypto.GenerateKeys(n)
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	peers := make(map[uint32]string, n)
	for id := uint32(1); id <= n; id++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		peers[id] = l.Addr().String()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	release := make(chan struct{})
	hold := gorums.WithGRPCDialOptions(grpc.WithStreamInterceptor(
		func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return streamer(ctx, desc, cc, method, opts...)
		}))

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	reps := make([]*Replica, n)
	for i := range reps {
		id := uint32(i + 1)
		cfg := Config{ID: id, Key: privs[id], Keys: pubs, RoundTimeout: testRound, Listen: peers[id], Peers: peers}
		if id == 1 {
			cfg.DialOptions = []gorums.DialOption{hold}
		}
		reps[i] = mustNew(t, cfg)
		wg.Go(func() { _ = reps[i].Run(ctx) })
	}

	// Replicas 2-4 have every peer before anything is checked, so without the
	// barrier they would start at once.
	waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
	defer waitCancel()
	for _, r := range reps[1:] {
		if err := r.net.WaitForPeers(waitCtx); err != nil {
			t.Fatalf("replica %d: peers not connected: %v", r.ID(), err)
		}
	}
	started := func() bool {
		for _, r := range reps {
			select {
			case <-r.Started():
				return true
			default:
			}
		}
		return false
	}
	if waitFor(300*time.Millisecond, started) {
		for _, r := range reps {
			select {
			case <-r.Started():
				t.Errorf("replica %d started while replica 1 reached no peer", r.ID())
			default:
			}
		}
	}
	close(release)
	for _, r := range reps {
		select {
		case <-r.Started():
		case <-time.After(10 * time.Second):
			t.Fatalf("replica %d: Started not closed once every stream was let go", r.ID())
		}
	}
}

// stallStreams makes every stream stop sending once stall is set, as it does
// when the peer stops reading, until the stream closes.
func stallStreams(stall *atomic.Bool) gorums.DialOption {
	return gorums.WithGRPCDialOptions(grpc.WithStreamInterceptor(
		func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
			cs, err := streamer(ctx, desc, cc, method, opts...)
			if err != nil {
				return nil, err
			}
			return stalled{cs, stall}, nil
		}))
}

type stalled struct {
	grpc.ClientStream
	stall *atomic.Bool
}

func (s stalled) SendMsg(m any) error {
	if !s.stall.Load() {
		return s.ClientStream.SendMsg(m)
	}
	<-s.Context().Done()
	return s.Context().Err()
}

// TestStalledPeersDropInsteadOfBlocking stalls every stream behind a one-slot
// send queue once the replicas have started. Each replica's round timer must
// keep firing, so its sends fill the queues and are counted as drops instead
// of blocking the core with mu held, and cancelling must still stop every
// replica.
func TestStalledPeersDropInsteadOfBlocking(t *testing.T) {
	stall := new(atomic.Bool)
	reps, run := cluster(t, 4, testRound, nil, gorums.WithDialBufferSizes(0, 1), stallStreams(stall))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	allDone := make(chan struct{})
	go func() { run(ctx); close(allDone) }()
	for _, r := range reps {
		select {
		case <-r.Started():
		case <-time.After(10 * time.Second):
			t.Fatalf("replica %d: Started not closed", r.ID())
		}
	}
	stall.Store(true)

	dropping := func() bool {
		for _, r := range reps {
			if r.Counters().OutboundDropped == 0 {
				return false
			}
		}
		return true
	}
	if !waitFor(10*time.Second, dropping) {
		for _, r := range reps {
			if r.Counters().OutboundDropped == 0 {
				t.Errorf("replica %d: OutboundDropped = 0, want > 0", r.ID())
			}
		}
	}
	cancel()
	select {
	case <-allDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return with every stream stalled")
	}
}

func TestNewRejectsMismatchedPeersAndKeys(t *testing.T) {
	privs, pubs, err := diemcrypto.GenerateKeys(4)
	if err != nil {
		t.Fatal(err)
	}
	servers, stop, err := diemnet.LocalServers(4, diemcrypto.New(nil, pubs), new(atomic.Uint64), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"too few peers", func(c *Config) { delete(c.Peers, 4) }, "replica: 3 peer addresses but 4 public keys"},
		{"wrong peer", func(c *Config) {
			c.Peers[5] = c.Peers[4]
			delete(c.Peers, 4)
		}, "replica: no public key for peer 5"},
		{"own key missing", func(c *Config) { c.ID = 9 }, "replica: no public key registered for this replica's own ID 9"},
		{"wrong signing key", func(c *Config) { c.Key = privs[2] }, "replica: signing key does not match replica ID 1"},
		{"nil peer key", func(c *Config) { c.Keys[4] = nil }, "replica: no public key for peer 4"},
		{"wrong server", func(c *Config) { c.Server = servers[1] }, "replica: server ID 2 differs from replica ID 1"},
		{"wrong server membership", func(c *Config) {
			c.Server = servers[0]
			c.Keys[5] = c.Keys[4]
			delete(c.Keys, 4)
		}, "replica: no public key for peer 4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{
				ID: 1, Key: privs[1], Keys: maps.Clone(pubs),
				Peers: map[uint32]string{
					1: servers[0].Addr(), 2: servers[1].Addr(),
					3: servers[2].Addr(), 4: servers[3].Addr(),
				},
			}
			tc.edit(&c)
			defer func() {
				if got := recover(); got != tc.want {
					t.Errorf("New panic = %v, want %q", got, tc.want)
				}
			}()
			_, _ = New(c)
		})
	}

	t.Run("server overrides addresses", func(t *testing.T) {
		c := Config{ID: 1, Key: privs[1], Keys: pubs, Server: servers[0], Peers: map[uint32]string{5: "unused"}}
		r := mustNew(t, c)
		t.Cleanup(r.net.Stop)
	})
}
