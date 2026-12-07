// Command diem runs one DiemBFT replica, or a whole cluster in a single process
// with -local.
//
// The standard flags come from benchkit.RegisterFlags and -output writes a
// benchkit result file, so benchkit/cmd/sweep can drive this binary across a
// cluster. Standard flags with no meaning for one protocol are accepted and
// ignored. -benchmarks picks one of the variants diem, diem-notls, diem-state
// and diem-notls-state, the first it matches, so a sweep over several
// interleaves their repetitions: -notls adds -no-tls, and -state keeps each
// replica's safety counters in -state-fresh.
//
// Each replica runs -workers clients in its own process. A client submits one
// command of -payload bytes and waits for it to commit; together a replica's
// clients send at most -rate commands per second. An op in the result file is
// a committed command, timed submit to commit. -batch caps the commands per
// block. It is not a benchkit dimension, so through sweep it goes in
// -extra-args. With -workers 0 blocks are empty.
//
// With -client it runs no replica: it runs -workers network clients against
// the replicas in -remotes, once all of them answer. Each submits one command
// to every replica, waits for the first reply that proves the command
// committed, and checks it; an op is then a command timed until its proof
// checked out, and one past -call-timeout (10s if unset) a failed op. With
// -ack a client checks no proof and waits for f+1 replicas to answer instead.
// With -ping an op is an empty call to every replica, answered at the first
// reply: the network's share of that latency. Run the replicas with -workers 0
// to measure only these clients.
//
// sweep starts the same command on every host, so -clients K picks the roles
// by position instead: the last K entries of -remotes run as -client does,
// against the replicas before them, and those replicas run no clients of
// their own. A client starts once every replica runs consensus, and the
// replicas stop once every client is done.
//
// -fault-kill-after crashes replica -fault-replica that long after its first
// round, the point -time also counts from, so the wait for peers is not in it.
// Through sweep, pass both in -extra-args, for example
// -extra-args "-insecure-seeded-keys -fault-kill-after=10s -fault-replica=1".
//
// -state FILE keeps the replica's safety counters across a restart, so it must
// sit on a disk that outlives the process.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DanyGoT/diembft/diemcrypto"
	"github.com/DanyGoT/diembft/diemnet"
	"github.com/DanyGoT/diembft/replica"
	"github.com/relab/gorums"
	"github.com/relab/gorums/benchkit"
)

// options holds the parsed command line.
type options struct {
	std *benchkit.StandardFlags

	local          int
	keys           string
	noTLS          bool
	insecureSeeded bool
	genKeys        bool
	viewDuration   time.Duration
	batch          int
	sendBuffer     uint
	recvBuffer     uint
	faultReplica   int
	reputation     bool
	state          string
	stateFresh     string
	bench          variant
	client, ping   bool
	netClients     int
	ack            bool
}

// newOptions registers the standard benchkit flags and diem's own on fs.
func newOptions(fs *flag.FlagSet) *options {
	o := &options{std: benchkit.RegisterFlags(fs)}
	fs.IntVar(&o.local, "local", 0, "run this many replicas in one process")
	fs.StringVar(&o.keys, "keys", "", "directory holding <id>.key, <id>.pub and <id>.crt; replicas then talk over mutual TLS; required unless -insecure-seeded-keys")
	fs.BoolVar(&o.noTLS, "no-tls", false, "with -keys, sign with those keys but talk without TLS, to measure what TLS costs")
	fs.BoolVar(&o.insecureSeeded, "insecure-seeded-keys", false, "without -keys, derive every replica's keys from a public seed and talk without TLS; anyone can sign for any replica")
	fs.BoolVar(&o.genKeys, "gen-keys", false, "write a key pair and TLS certificate per replica into -keys and exit")
	fs.IntVar(&o.batch, "batch", 0, "the most commands per block; 0 picks a default")
	fs.DurationVar(&o.viewDuration, "view-duration", 0, "round timer α; it grows by α/2 per round since the last commit; 0 picks a default")
	fs.UintVar(&o.sendBuffer, "send-buffer", 0, "Gorums send queue capacity per peer; 0 picks Gorums' default")
	fs.UintVar(&o.recvBuffer, "recv-buffer", 0, "Gorums receive queue capacity per stream; 0 picks Gorums' default")
	fs.StringVar(&o.stateFresh, "state-fresh", "", "for benchmarks only: the file the variants diem-state and diem-notls-state keep this replica's safety counters in, started from zero every run and overwriting what is there; those variants fail without it")
	fs.StringVar(&o.state, "state", "", "file that keeps this replica's safety counters across restarts; without it a restarted replica can vote twice in a round; not with -local")
	fs.BoolVar(&o.client, "client", false, "run -workers network clients against the replicas in -remotes instead of a replica")
	fs.IntVar(&o.netClients, "clients", 0, "run the last N entries of -remotes as network clients, as -client does, against the replicas before them, which then run no clients of their own")
	fs.BoolVar(&o.ping, "ping", false, "with -client, time empty calls instead of commands")
	fs.BoolVar(&o.ack, "ack", false, "with -client, wait for f+1 replicas to answer instead of checking a commit proof")
	fs.BoolVar(&o.reputation, "reputation", false, "elect leaders by reputation from committed history instead of round-robin")
	fs.IntVar(&o.faultReplica, "fault-replica", 1, "the replica -fault-kill-after stops, counted from its first round as -time is; every node gets the same sweep -extra-args, so only this one exits")
	return o
}

// variant is a configuration that -benchmarks picks. It adds to the flags.
type variant struct {
	name         string
	noTLS, state bool
}

// variants are what -benchmarks picks from, the first it matches, so the
// default picks diem.
var variants = []variant{
	{"diem", false, false},
	{"diem-notls", true, false},
	{"diem-state", false, true},
	{"diem-notls-state", true, true},
}

// pickVariant sets the variant -benchmarks picks and adds its flags.
func (o *options) pickVariant() error {
	i := slices.IndexFunc(variants, func(v variant) bool { return o.std.Benchmarks.MatchString(v.name) })
	if i < 0 {
		return fmt.Errorf("-benchmarks %q matches none of the variants diem, diem-notls, diem-state and diem-notls-state", o.std.Benchmarks)
	}
	o.bench = variants[i]
	o.noTLS = o.noTLS || o.bench.noTLS
	switch {
	case !o.bench.state:
	case o.stateFresh == "":
		return fmt.Errorf("%s needs -state-fresh FILE", o.bench.name)
	case o.state != "":
		return fmt.Errorf("%s keeps its counters in -state-fresh, so not with -state", o.bench.name)
	}
	return nil
}

// faultTarget is the ID of the replica -fault-kill-after stops in an n-replica
// cluster, or 0 when no fault is asked for.
func (o *options) faultTarget(n int) (uint32, error) {
	if o.std.FaultKillAfter <= 0 {
		return 0, nil
	}
	if o.faultReplica < 1 || o.faultReplica > n {
		return 0, fmt.Errorf("-fault-replica %d is not one of the replicas 1..%d", o.faultReplica, n)
	}
	return uint32(o.faultReplica), nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func run(args []string) (err error) {
	fs := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	o := newOptions(fs)
	_ = fs.Parse(args) // ExitOnError exits on a bad flag
	if err := o.pickVariant(); err != nil {
		return err
	}
	level := slog.LevelInfo
	if o.std.Verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	stop, err := benchkit.StartProfilers(o.std.CPUProfile, o.std.MemProfile, o.std.Trace)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, stop()) }()

	if o.netClients != 0 && (o.client || o.local > 0) {
		return errors.New("-clients picks roles from -remotes, so not with -client or -local")
	}
	switch {
	case o.genKeys:
		return o.writeKeys()
	case o.client:
		addrs, err := o.addresses()
		if err != nil {
			return err
		}
		return o.runClient(addrs, len(addrs))
	case o.local > 0:
		return o.runLocal(o.local)
	case o.std.Self != "":
		return o.runOne()
	}
	return errors.New("nothing to do: pass -local N, or -self with -remotes")
}

func (o *options) writeKeys() error {
	n := o.local
	if n == 0 {
		addrs, err := o.addresses()
		if err != nil {
			return err
		}
		n = len(addrs)
	}
	if n == 0 || o.keys == "" {
		return errors.New("-gen-keys needs -keys and either -local N or -remotes")
	}
	privs, _, err := diemcrypto.GenerateKeys(n)
	if err != nil {
		return err
	}
	if err := diemcrypto.WriteKeys(o.keys, privs); err != nil {
		return err
	}
	slog.Info("wrote keys", "dir", o.keys, "replicas", n)
	return nil
}

// runLocal runs a whole cluster in one process, over mutual TLS.
// diemnet.LocalServers pre-allocates the loopback listeners and numbers the
// servers 1..n, which is what makes this possible at all: WithPeers needs every
// address before any server exists. Each replica verifies with its own
// Verifier over the public keys, and they share one reject counter.
func (o *options) runLocal(n int) error {
	if o.state != "" || o.bench.state {
		return errors.New("-state and -state-fresh are one replica's file and cannot serve -local's replicas")
	}
	target, err := o.faultTarget(n)
	if err != nil {
		return err
	}
	reps, stop, err := o.localCluster(n)
	if err != nil {
		return err
	}
	defer stop()
	return o.runAll(n, reps, target, nil)
}

// localCluster builds the n replicas of runLocal; stop shuts their servers.
func (o *options) localCluster(n int) ([]*replica.Replica, func(), error) {
	privs, pubs, err := diemcrypto.GenerateKeys(n)
	if err != nil {
		return nil, nil, err
	}
	tlsByID, err := o.localTLS(privs)
	if err != nil {
		return nil, nil, err
	}
	rejected := new(atomic.Uint64)
	srvs, stop, err := diemnet.LocalServers(n, diemcrypto.New(nil, pubs), rejected, tlsByID, o.serverOptions(), o.dialOptions()...)
	if err != nil {
		return nil, nil, err
	}

	reps := make([]*replica.Replica, n)
	for i := range n {
		id := uint32(i + 1)
		if reps[i], err = replica.New(replica.Config{
			ID: id, Key: privs[id], Keys: pubs,
			Batch:        o.batch,
			RoundTimeout: o.viewDuration,
			Reputation:   o.reputation,
			Measure:      o.std.Options(),
			Server:       srvs[i],
			Rejected:     rejected,
		}); err != nil {
			stop()
			return nil, nil, err
		}
	}
	return reps, stop, nil
}

// localTLS is each local replica's mutual TLS configuration, or nil with
// -no-tls.
func (o *options) localTLS(privs map[uint32]*ecdsa.PrivateKey) (map[uint32]*tls.Config, error) {
	if o.noTLS {
		return nil, nil
	}
	certs, err := diemcrypto.Certificates(privs)
	if err != nil {
		return nil, err
	}
	tlsByID := make(map[uint32]*tls.Config, len(privs))
	for id, key := range privs {
		if tlsByID[id], err = diemcrypto.TLSConfig(id, key, certs); err != nil {
			return nil, err
		}
	}
	return tlsByID, nil
}

// replicaKeys reads id's keys from -keys. Without it, the seeded set every
// replica computes alike is used only when -insecure-seeded-keys asks for it.
func (o *options) replicaKeys(id uint32, n int) (*ecdsa.PrivateKey, map[uint32]*ecdsa.PublicKey, error) {
	if o.keys != "" {
		return diemcrypto.ReadKeys(o.keys, id, n)
	}
	if !o.insecureSeeded {
		return nil, nil, errors.New("no -keys: pass -keys DIR, or -insecure-seeded-keys to use public-seed keys")
	}
	slog.Warn("using insecure seeded keys")
	privs, pubs, err := diemcrypto.SeededKeys(n)
	if err != nil {
		return nil, nil, err
	}
	return privs[id], pubs, nil
}

// replicaTLS is id's mutual TLS configuration over the certificates of n
// replicas in -keys, or nil, for no transport security, without -keys or with
// -no-tls.
func (o *options) replicaTLS(id uint32, key *ecdsa.PrivateKey, n int) (*tls.Config, error) {
	if o.keys == "" || o.noTLS {
		return nil, nil
	}
	certs, err := diemcrypto.ReadCerts(o.keys, n)
	if err != nil {
		return nil, err
	}
	return diemcrypto.TLSConfig(id, key, certs)
}

// runOne runs this process's single replica, or with -clients one of the
// network clients.
func (o *options) runOne() error {
	addrs, id, err := o.role()
	if err != nil {
		return err
	}
	if id == 0 {
		return o.runClient(addrs, len(addrs)+o.netClients)
	}
	self := strings.TrimSpace(o.std.Self)
	target, err := o.faultTarget(len(addrs))
	if err != nil {
		return err
	}
	priv, pubs, err := o.replicaKeys(id, len(addrs))
	if err != nil {
		return err
	}
	tlsConfig, err := o.replicaTLS(id, priv, len(pubs))
	if err != nil {
		return err
	}
	peers := make(map[uint32]string, len(addrs))
	for i, addr := range addrs {
		peers[uint32(i+1)] = addr
	}
	state := o.state
	if o.bench.state {
		// Each run of a state variant is a new cluster, not a restart.
		if err := os.Remove(o.stateFresh); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		state = o.stateFresh
	}
	// With -clients the replicas outlive their clients: they stop once every
	// client is done. A client may wait readyTimeout to start, so -time past
	// that is only a fallback, and reaching it fails the run.
	measure := o.std.Options()
	var clientsDone chan struct{}
	var onDone func(uint64)
	if o.netClients > 0 {
		if measure.Duration > 0 {
			measure.Duration += readyTimeout
		}
		clientsDone = make(chan struct{})
		onDone = doneAfter(o.netClients, clientsDone)
	}
	r, err := replica.New(replica.Config{
		ID: id, Peers: peers, Listen: self, TLS: tlsConfig,
		Key: priv, Keys: pubs,
		Batch:         o.batch,
		RoundTimeout:  o.viewDuration,
		Reputation:    o.reputation,
		Measure:       measure,
		DialOptions:   o.dialOptions(),
		ServerOptions: o.serverOptions(),
		StateFile:     state,
		ClientDone:    onDone,
	})
	if err != nil {
		return err
	}
	if err := o.runAll(len(addrs), []*replica.Replica{r}, target, clientsDone); err != nil {
		return err
	}
	if clientsDone != nil {
		select {
		case <-clientsDone:
		default:
			return fmt.Errorf("stopped at the fallback with fewer than %d clients done", o.netClients)
		}
	}
	return nil
}

// doneAfter returns a callback that closes ch once k distinct clients have
// called it.
func doneAfter(k int, ch chan struct{}) func(client uint64) {
	var mu sync.Mutex
	seen := make(map[uint64]bool, k)
	return func(client uint64) {
		mu.Lock()
		defer mu.Unlock()
		if len(seen) == k || seen[client] {
			return
		}
		seen[client] = true
		if len(seen) == k {
			close(ch)
		}
	}
}

// role splits -remotes into the replicas, which come first in ID order, and
// the last -clients entries, the network clients. It returns the replicas'
// addresses and -self's replica ID, which is its position, or 0 for a client.
func (o *options) role() ([]string, uint32, error) {
	addrs, err := o.addresses()
	if err != nil {
		return nil, 0, err
	}
	self := strings.TrimSpace(o.std.Self)
	idx := slices.Index(addrs, self)
	if idx < 0 {
		return nil, 0, fmt.Errorf("-self %q does not appear in -remotes", self)
	}
	if o.netClients < 0 || o.netClients >= len(addrs) {
		return nil, 0, fmt.Errorf("-clients %d leaves no replica among the %d entries in -remotes", o.netClients, len(addrs))
	}
	replicas := addrs[:len(addrs)-o.netClients]
	if idx >= len(replicas) {
		return replicas, 0, nil
	}
	return replicas, uint32(idx + 1), nil
}

// runAll runs reps, this process's share of an n-replica cluster, and their
// clients for -time from its first round, until until is closed, or until the
// process is interrupted, then reports what each committed. Replica target, if it is here, stops -fault-kill-after past
// its first round, so neither counts the wait for peers.
// A replica that fails, for example because not every replica was ready within
// the start timeout, stops the others and fails the run, and nothing is
// reported.
func (o *options) runAll(n int, reps []*replica.Replica, target uint32, until <-chan struct{}) error {
	root, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	var wg sync.WaitGroup
	var fault *time.Timer
	var mu sync.Mutex
	var failed error
	for _, r := range reps {
		ctx, stop := context.WithCancel(root)
		if r.ID() == target {
			wg.Go(func() {
				select {
				case <-r.Started():
					fault = o.armFault(stop)
				case <-ctx.Done():
				}
			})
		}
		if until != nil {
			wg.Go(func() {
				select {
				case <-until:
					stop()
				case <-ctx.Done():
				}
			})
		}
		if o.netClients == 0 {
			wg.Go(func() { o.clients(ctx, r, 0) })
		}
		wg.Go(func() {
			defer stop()
			if err := r.Run(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				mu.Lock()
				failed = errors.Join(failed, fmt.Errorf("replica %d: %w", r.ID(), err))
				mu.Unlock()
				cancel()
			}
		})
	}
	wg.Wait()
	if fault != nil {
		fault.Stop()
	}
	if failed != nil {
		return failed
	}
	sums := make([]summary, len(reps))
	results := make([]*benchkit.Result, len(reps))
	for i, r := range reps {
		sums[i], results[i] = summarize(r), r.Result()
	}
	if err := report(os.Stderr, sums); err != nil {
		return err
	}
	// With -clients only the clients' results go to sweep: a replica's would
	// add its own timing of the same commands to theirs.
	if o.std.Output == "" || o.netClients > 0 {
		return nil
	}
	return o.writeResults(n, results)
}

// armFault stops the fault target -fault-kill-after from now. With -local the
// target's run is cancelled and it still reports. On the cluster the process
// exits and writes no result, which sweep reads as a crashed node.
func (o *options) armFault(stop context.CancelFunc) *time.Timer {
	if o.local > 0 {
		return time.AfterFunc(o.std.FaultKillAfter, stop)
	}
	return benchkit.ArmFaultInjection(o.std.FaultKillAfter)
}

// addresses is -remotes as a list, whitespace trimmed. A replica's position in
// it is its ID, so an empty or repeated entry would hand two replicas the same
// identity rather than fail.
func (o *options) addresses() ([]string, error) {
	if len(o.std.Remotes) == 1 && strings.TrimSpace(o.std.Remotes[0]) == "" {
		return nil, nil
	}
	addrs := make([]string, len(o.std.Remotes))
	seen := make(map[string]bool, len(addrs))
	for i, addr := range o.std.Remotes {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return nil, fmt.Errorf("-remotes entry %d is empty", i+1)
		}
		if seen[addr] {
			return nil, fmt.Errorf("-remotes lists %q twice; each entry is one replica's ID", addr)
		}
		seen[addr] = true
		addrs[i] = addr
	}
	return addrs, nil
}

func (o *options) dialOptions() []gorums.DialOption {
	return []gorums.DialOption{gorums.WithDialBufferSizes(o.recvBuffer, o.sendBuffer)}
}

func (o *options) serverOptions() []gorums.ServerOption {
	return []gorums.ServerOption{gorums.WithBufferSizes(o.recvBuffer, o.sendBuffer)}
}
