package diemnet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DanyGoT/diembft/diem"
	"github.com/DanyGoT/diembft/diemcrypto"
	"github.com/DanyGoT/diembft/proto/diempb"
	"github.com/relab/gorums"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

const recvTimeout = 5 * time.Second

// testKeys caches one key set per group size, with its certificates, so every
// signer a test builds for a group of n verifies the others' signatures.
var testKeys = map[int]struct {
	privs map[uint32]*ecdsa.PrivateKey
	pubs  map[uint32]*ecdsa.PublicKey
	certs map[uint32][]byte
}{}

// signer is replica id's signer in a group of n.
func signer(t *testing.T, id uint32, n int) *diemcrypto.Signer {
	t.Helper()
	ks, ok := testKeys[n]
	if !ok {
		privs, pubs, err := diemcrypto.GenerateKeys(n)
		if err != nil {
			t.Fatalf("GenerateKeys: %v", err)
		}
		certs, err := diemcrypto.Certificates(privs)
		if err != nil {
			t.Fatalf("Certificates: %v", err)
		}
		ks.privs, ks.pubs, ks.certs = privs, pubs, certs
		testKeys[n] = ks
	}
	return diemcrypto.New(ks.privs[id], ks.pubs)
}

// recv reads one input off q, failing the test after a generous timeout rather
// than blocking forever on a bug.
func recv(t *testing.T, q chan any) any {
	t.Helper()
	select {
	case e := <-q:
		return e
	case <-time.After(recvTimeout):
		t.Fatal("timed out waiting for an input")
		return nil
	}
}

// recorder is an inbound handler that records every message it is handed,
// and answers a block request with held.
type recorder struct {
	q    chan any
	held *diempb.Block
}

func (r *recorder) Proposal(_ gorums.ServerContext, in *diempb.ProposalMsg) { r.q <- in }
func (r *recorder) Vote(_ gorums.ServerContext, in *diempb.VoteMsg)         { r.q <- in }
func (r *recorder) Timeout(_ gorums.ServerContext, in *diempb.TimeoutMsg)   { r.q <- in }

func (r *recorder) Ready(gorums.ServerContext, *emptypb.Empty) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

func (r *recorder) RequestBlock(gorums.ServerContext, *diempb.BlockHash) (*diempb.Block, error) {
	if r.held == nil {
		return nil, errNoBlock
	}
	return r.held, nil
}

// record serves p's transport with a recorder in place of a core.
func record(p *peer) { p.tr.serve(&recorder{q: p.q}) }

type peer struct {
	id uint32
	tr *Transport
	q  chan any
}

// newGroup builds n Gorums-local replicas wired into one peer group, starts
// each with start, and waits until every replica has every peer.
func newGroup(t *testing.T, n int, start func(*peer)) []*peer {
	t.Helper()
	peers := group(t, n, nil, start)
	waitForPeers(t, peers)
	return peers
}

// waitForPeers waits until every replica has every peer. A one-way message
// sent before then can be lost.
func waitForPeers(t *testing.T, peers []*peer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i, p := range peers {
		if err := p.tr.WaitForPeers(ctx); err != nil {
			t.Fatalf("replica %d WaitForPeers: %v", i+1, err)
		}
	}
}

// group builds n Gorums-local replicas wired into one peer group, over the TLS
// configurations in tlsByID if set and with dial added to every replica's dial
// options, and starts each with start, registering cleanup to stop everything
// in the right order.
// GORUMS: peer addresses must all be known before any server is constructed,
// so this binds n real loopback listeners via NewLocalServers rather than
// letting each transport pick its own port.
func group(t *testing.T, n int, tlsByID map[uint32]*tls.Config, start func(*peer), dial ...gorums.DialOption) []*peer {
	t.Helper()
	srvs, rejected, stop := localServers(t, n, signer(t, 1, n), tlsByID, dial...)
	t.Cleanup(stop)

	peers := make([]*peer, n)
	for i := range n {
		id := uint32(i + 1)
		q := make(chan any, 256)
		peers[i] = &peer{
			id: id,
			tr: New(Config{
				ID: id, Server: srvs[i], Rejected: rejected,
				Verifier: diem.NewVerifier(signer(t, id, n), diem.QuorumSize(n)),
			}),
			q: q,
		}
	}
	for _, p := range peers {
		start(p)
	}
	t.Cleanup(func() {
		for _, p := range peers {
			p.tr.Stop()
		}
	})
	return peers
}

// localServers is n Gorums local servers verifying with c's keys, with the
// counter they reject into.
func localServers(t *testing.T, n int, c diem.Crypto, tlsByID map[uint32]*tls.Config, dial ...gorums.DialOption) ([]*gorums.Server, *atomic.Uint64, func()) {
	t.Helper()
	rejected := new(atomic.Uint64)
	srvs, stop, err := LocalServers(n, c, rejected, tlsByID, nil, dial...)
	if err != nil {
		t.Fatalf("LocalServers: %v", err)
	}
	return srvs, rejected, stop
}

// tlsConfigs is each replica's TLS configuration in a group of n, where
// replica id presents the certificate of replica certOf(id).
func tlsConfigs(t *testing.T, n int, certOf func(id uint32) uint32) map[uint32]*tls.Config {
	t.Helper()
	signer(t, 1, n) // caches the group's keys
	privs, certs := testKeys[n].privs, testKeys[n].certs
	cfgs := make(map[uint32]*tls.Config, n)
	for id := range privs {
		c := certOf(id)
		var err error
		if cfgs[id], err = diemcrypto.TLSConfig(c, privs[c], certs); err != nil {
			t.Fatalf("TLSConfig: %v", err)
		}
	}
	return cfgs
}

// sig signs digest as signer and wraps the result as a proto Signature.
func sig(t *testing.T, signer *diemcrypto.Signer, id uint32, digest []byte) *diempb.Signature {
	t.Helper()
	raw, err := signer.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	return diempb.Signature_builder{Signer: id, Sig: raw}.Build()
}

// round1 builds the three message types for round 1 over the genesis
// certificate, signed by from in a group of n.
func round1(t *testing.T, from uint32, n int) (*diempb.ProposalMsg, *diempb.VoteMsg, *diempb.TimeoutMsg) {
	t.Helper()
	signer := signer(t, from, n)

	qc := diem.GenesisQC()
	blk := diem.NewBlock(from, 1, [][]byte{[]byte("x")}, qc)
	proposal := diempb.ProposalMsg_builder{
		Block:        blk,
		HighCommitQc: qc,
		Sender:       from,
		Sig:          sig(t, signer, from, blk.GetId()),
	}.Build()

	timeout := diempb.TimeoutMsg_builder{
		TmoInfo: diempb.TimeoutInfo_builder{
			Round:  1,
			HighQc: qc,
			Sender: from,
			Sig:    sig(t, signer, from, diempb.TimeoutDigest(1, 0)),
		}.Build(),
		HighCommitQc: qc,
	}.Build()
	return proposal, voteOn(t, from, n, blk), timeout
}

// voteOn is from's vote for blk, a round-1 block over the genesis certificate,
// in a group of n.
func voteOn(t *testing.T, from uint32, n int, blk *diempb.Block) *diempb.VoteMsg {
	t.Helper()
	qc := diem.GenesisQC()
	voteInfo := diempb.VoteInfo_builder{
		Id:          blk.GetId(),
		Round:       1,
		ParentId:    qc.BlockID(),
		ExecStateId: diem.ExecuteHash(make([]byte, 32), blk.GetPayload()),
	}.Build()
	commit := diempb.LedgerCommitInfo_builder{
		CommitStateId: make([]byte, 32),
		VoteInfoHash:  voteInfo.Hash(),
	}.Build()
	return diempb.VoteMsg_builder{
		VoteInfo:         voteInfo,
		LedgerCommitInfo: commit,
		HighCommitQc:     qc,
		Sender:           from,
		Sig:              sig(t, signer(t, from, n), from, commit.Digest()),
	}.Build()
}

// TestMulticastReachesAll checks that a proposal and a timeout reach all four
// replicas, the sender included.
//
// The sender receiving its own message over the same in-process local node is
// what keeps every replica's inbound path identical regardless of who sent the
// message, so Core needs no "this one is mine" branch.
func TestMulticastReachesAll(t *testing.T) {
	const n = 4
	peers := newGroup(t, n, record)
	proposal, _, timeout := round1(t, 1, n)

	t.Run("Proposal", func(t *testing.T) {
		peers[0].tr.Proposal(proposal)
		for i, p := range peers {
			m, ok := recv(t, p.q).(*diempb.ProposalMsg)
			if !ok {
				t.Fatalf("replica %d: got a non-proposal input", i+1)
			}
			if !bytes.Equal(m.GetBlock().GetId(), proposal.GetBlock().GetId()) {
				t.Errorf("replica %d: block id = %x, want %x", i+1, m.GetBlock().GetId(), proposal.GetBlock().GetId())
			}
		}
	})

	t.Run("Timeout", func(t *testing.T) {
		peers[0].tr.Timeout(timeout)
		for i, p := range peers {
			m, ok := recv(t, p.q).(*diempb.TimeoutMsg)
			if !ok {
				t.Fatalf("replica %d: got a non-timeout input", i+1)
			}
			if m.GetTmoInfo().GetRound() != 1 || m.GetTmoInfo().GetSender() != 1 {
				t.Errorf("replica %d: tmo info = %+v, want round 1 from sender 1", i+1, m.GetTmoInfo())
			}
		}
	})
}

// TestMutualTLS runs a group over mutual TLS, where Gorums authenticates each
// peer by its certificate: a proposal reaches every replica, the sender
// included.
func TestMutualTLS(t *testing.T) {
	const n = 4
	peers := group(t, n, tlsConfigs(t, n, func(id uint32) uint32 { return id }), record)
	waitForPeers(t, peers)
	proposal, _, _ := round1(t, 1, n)

	peers[0].tr.Proposal(proposal)
	for i, p := range peers {
		if m, _ := recv(t, p.q).(proto.Message); !proto.Equal(m, proposal) {
			t.Errorf("replica %d: did not receive the proposal", i+1)
		}
	}
}

// TestWrongCertificateIsRefused: replica 2 presents replica 3's certificate,
// which the group trusts but which names another replica, so replica 1 must
// refuse to talk to it as replica 2.
func TestWrongCertificateIsRefused(t *testing.T) {
	const n = 4
	cfgs := tlsConfigs(t, n, func(id uint32) uint32 {
		if id == 2 {
			return 3
		}
		return id
	})
	peers := group(t, n, cfgs, record)
	proposal, _, _ := round1(t, 1, n)

	peers[0].tr.Proposal(proposal)
	node := peers[0].tr.srv.PeerConfig().Node(2)
	if !waitFor(recvTimeout, func() bool { return status.Code(node.LastErr()) == codes.Unauthenticated }) {
		t.Errorf("replica 1's last error from replica 2 = %v, want Unauthenticated", node.LastErr())
	}
}

// TestClientNeedsNoCertificate: a client that presents no certificate reaches
// a TLS group, but cannot pass for a replica: replica 1's vote, sent by the
// client, is rejected, since the client's stream names no replica.
func TestClientNeedsNoCertificate(t *testing.T) {
	const n = 4
	peers := group(t, n, tlsConfigs(t, n, func(id uint32) uint32 { return id }), record)
	waitForPeers(t, peers)
	clientTLS, err := diemcrypto.ClientTLSConfig(testKeys[n].certs)
	if err != nil {
		t.Fatal(err)
	}
	addrs := make(map[uint32]string, n)
	for _, p := range peers {
		addrs[p.id] = p.tr.srv.Addr()
	}
	dial, _ := security(clientTLS)
	cfg, closeCfg, err := gorums.NewConfig(nodes(addrs, true), dial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeCfg)

	ctx, cancel := context.WithTimeout(t.Context(), recvTimeout)
	defer cancel()
	if _, err := diempb.NewDiemClient(cfg).Ready(ctx, &emptypb.Empty{}).All(); err != nil {
		t.Fatalf("a client without a certificate could not reach the group: %v", err)
	}
	_, vote, _ := round1(t, 1, n)
	if err := diempb.NewDiemNodeClient(cfg.Node(2)).Vote(ctx, vote).Send(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(recvTimeout, func() bool { return peers[1].tr.Counters().Rejected == 1 }) {
		t.Errorf("Rejected = %d, want the client's vote", peers[1].tr.Counters().Rejected)
	}
	select {
	case m := <-peers[1].q:
		t.Errorf("replica 2 was handed %v from a client", m)
	default:
	}
}

// TestVoteIsUnicast: DiemBFT 3.1 sends a vote to the next round's leader alone,
// so exactly one replica must see it and the other three must see nothing.
func TestVoteIsUnicast(t *testing.T) {
	const n, to = 4, uint32(3)
	peers := newGroup(t, n, record)
	_, vote, timeout := round1(t, 1, n)

	// The timeout marks the end: Gorums delivers one sender's messages to a
	// replica in order, so a vote sent to a replica arrives before the timeout.
	peers[0].tr.Vote(vote, to)
	peers[0].tr.Timeout(timeout)

	for i, p := range peers {
		m := recv(t, p.q)
		if v, ok := m.(*diempb.VoteMsg); ok {
			if uint32(i+1) != to {
				t.Errorf("replica %d received a vote addressed to replica %d", i+1, to)
			} else if v.GetSender() != vote.GetSender() || !bytes.Equal(v.GetVoteInfo().GetId(), vote.GetVoteInfo().GetId()) {
				t.Errorf("vote = %+v, want sender %d on block %x", v, vote.GetSender(), vote.GetVoteInfo().GetId())
			}
			m = recv(t, p.q)
		} else if uint32(i+1) == to {
			t.Errorf("replica %d: got %T before the vote", to, m)
		}
		if _, ok := m.(*diempb.TimeoutMsg); !ok {
			t.Errorf("replica %d: got %T, want the closing timeout", i+1, m)
		}
	}
}

// TestVoteToUnknownReplicaIsDropped: the peer configuration has no node for
// that ID, so the send is counted rather than panicking on a nil node.
func TestVoteToUnknownReplicaIsDropped(t *testing.T) {
	const n = 4
	peers := newGroup(t, n, record)
	_, vote, _ := round1(t, 1, n)

	before := peers[0].tr.Counters().OutboundDropped
	peers[0].tr.Vote(vote, uint32(n+1))

	if !waitFor(recvTimeout, func() bool { return peers[0].tr.Counters().OutboundDropped > before }) {
		t.Errorf("OutboundDropped = %d, want > %d", peers[0].tr.Counters().OutboundDropped, before)
	}
}

// TestDropsAreCountedPerPeer stalls every stream to one peer behind a one-slot
// send queue. One vote to it blocks in the stalled send and a second fills the
// slot, so one proposal to every replica is then a drop to that peer and to no
// other.
func TestDropsAreCountedPerPeer(t *testing.T) {
	const n, stalled = 4, 3
	var target atomic.Pointer[string]
	sending := make(chan struct{}, 1)
	peers := group(t, n, nil, record, gorums.WithDialBufferSizes(0, 1), stallStreamsTo(&target, sending))
	waitForPeers(t, peers)
	tr := peers[0].tr
	addr := tr.peers.Node(stalled).Address()
	target.Store(&addr)

	proposal, vote, _ := round1(t, 1, n)
	tr.Vote(vote, stalled)
	select {
	case <-sending:
	case <-time.After(recvTimeout):
		t.Fatal("the vote to the stalled peer never reached its send")
	}
	tr.Vote(vote, stalled)

	before := tr.Counters()
	tr.Proposal(proposal)
	after := tr.Counters()
	if got := after.OutboundDropped - before.OutboundDropped; got != 1 {
		t.Errorf("OutboundDropped grew by %d, want 1", got)
	}
	for id := uint32(1); id <= n; id++ {
		want := uint64(0)
		if id == stalled {
			want = 1
		}
		if got := after.DroppedTo[id] - before.DroppedTo[id]; got != want {
			t.Errorf("peer %d: Dropped grew by %d, want %d", id, got, want)
		}
	}
}

// stallStreamsTo makes every stream to the address in target stop sending, as
// it does when the peer stops reading, until the stream closes. Each send that
// stalls signals on sending, if it has room.
func stallStreamsTo(target *atomic.Pointer[string], sending chan<- struct{}) gorums.DialOption {
	return gorums.WithGRPCDialOptions(grpc.WithStreamInterceptor(
		func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
			cs, err := streamer(ctx, desc, cc, method, opts...)
			if err != nil {
				return nil, err
			}
			return stalledTo{cs, cc.Target(), target, sending}, nil
		}))
}

type stalledTo struct {
	grpc.ClientStream
	addr    string
	target  *atomic.Pointer[string]
	sending chan<- struct{}
}

func (s stalledTo) SendMsg(m any) error {
	if t := s.target.Load(); t == nil || *t != s.addr {
		return s.ClientStream.SendMsg(m)
	}
	select {
	case s.sending <- struct{}{}:
	default:
	}
	<-s.Context().Done()
	return s.Context().Err()
}

// TestForgedNeverReachesTheHandler sends a forged proposal and then the real
// one from the same sender. Gorums keeps one sender's requests in order, so the
// first message a handler sees is the real one only if the forgery was dropped
// in front of it. It covers a server New builds and one from NewLocalServers.
func TestForgedNeverReachesTheHandler(t *testing.T) {
	alone := func(t *testing.T) []*peer {
		p := &peer{id: 1, q: make(chan any, 8), tr: New(Config{
			ID: 1, Listen: "127.0.0.1:0",
			Peers:    map[uint32]string{1: "127.0.0.1:0"},
			Verifier: diem.NewVerifier(signer(t, 1, 1), diem.QuorumSize(1)),
		})}
		t.Cleanup(p.tr.Stop)
		record(p)
		return []*peer{p}
	}
	group := func(t *testing.T) []*peer { return newGroup(t, 4, record) }

	for _, tc := range []struct {
		name  string
		peers func(*testing.T) []*peer
	}{
		{"server built by New", alone},
		{"server from NewLocalServers", group},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := tc.peers(t)
			n := len(peers)
			proposal, _, _ := round1(t, 1, n)
			forged := proto.Clone(proposal).(*diempb.ProposalMsg)
			forged.SetSig(diempb.Signature_builder{Signer: 1, Sig: []byte("forged")}.Build())

			peers[0].tr.Proposal(forged)
			peers[0].tr.Proposal(proposal)
			for i, p := range peers {
				if m, _ := recv(t, p.q).(proto.Message); !proto.Equal(m, proposal) {
					t.Errorf("replica %d: first message is not the real proposal", i+1)
				}
			}
			// A local group shares one counter, so every replica reports all n.
			for i, p := range peers {
				if got := p.tr.Counters().Rejected; got != uint64(n) {
					t.Errorf("replica %d: Rejected = %d, want %d", i+1, got, n)
				}
			}
		})
	}
}

// TestRelayedNeverReachesTheHandler has replica 2 relay replica 1's signed
// proposal, timeout and votes, then send a timeout of its own. Each relayed
// message verifies, but its sender is not the peer that sent it, so the first
// message every replica sees must be replica 2's own timeout.
func TestRelayedNeverReachesTheHandler(t *testing.T) {
	const n = 4
	peers := newGroup(t, n, record)
	proposal, vote, timeout := round1(t, 1, n)
	_, _, own := round1(t, 2, n)

	relay := peers[1].tr
	relay.Proposal(proposal)
	relay.Timeout(timeout)
	for _, p := range peers {
		relay.Vote(vote, p.id)
	}
	relay.Timeout(own)

	for i, p := range peers {
		if m, _ := recv(t, p.q).(proto.Message); !proto.Equal(m, own) {
			t.Errorf("replica %d: first message is not replica 2's own timeout", i+1)
		}
	}
	if got := peers[0].tr.Counters().Rejected; got != 3*n {
		t.Errorf("Rejected = %d, want %d", got, 3*n)
	}
}

// TestAccept drives the interceptor's check directly, with no server
// involved. A message from replica 1 must pass only if it verifies, and a
// request it does not verify must pass. A valid message from replica 1 must not
// pass when another peer sends it. This is the test that shows the transport
// boundary is the security boundary.
func TestAccept(t *testing.T) {
	const n = 4
	v := diem.NewVerifier(signer(t, 1, n), diem.QuorumSize(n))
	proposal, vote, timeout := round1(t, 1, n)

	forged := diempb.Signature_builder{Signer: 1, Sig: []byte("forged")}.Build()

	steps := []struct {
		name string
		msg  func() proto.Message
		pass bool
	}{
		{"proposal with no block", func() proto.Message {
			return diempb.ProposalMsg_builder{Sender: 1, Sig: forged}.Build()
		}, false},
		{"proposal whose signature does not verify", func() proto.Message {
			in := proto.Clone(proposal).(*diempb.ProposalMsg)
			in.SetSig(forged)
			return in
		}, false},
		{"proposal whose sender is not its signer", func() proto.Message {
			in := proto.Clone(proposal).(*diempb.ProposalMsg)
			in.SetSender(2)
			return in
		}, false},
		{"vote whose signature does not verify", func() proto.Message {
			in := proto.Clone(vote).(*diempb.VoteMsg)
			in.SetSig(forged)
			return in
		}, false},
		{"vote whose vote info was swapped behind the hash", func() proto.Message {
			in := proto.Clone(vote).(*diempb.VoteMsg)
			in.GetVoteInfo().SetRound(99)
			return in
		}, false},
		{"timeout with no tmo info", func() proto.Message {
			return diempb.TimeoutMsg_builder{}.Build()
		}, false},
		{"timeout whose signature does not verify", func() proto.Message {
			in := proto.Clone(timeout).(*diempb.TimeoutMsg)
			in.GetTmoInfo().SetSig(forged)
			return in
		}, false},
		{"valid proposal", func() proto.Message { return proto.Clone(proposal) }, true},
		{"valid vote", func() proto.Message { return proto.Clone(vote) }, true},
		{"valid timeout", func() proto.Message { return proto.Clone(timeout) }, true},
		{"block request", func() proto.Message { return diempb.BlockHash_builder{}.Build() }, true},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			if got := accept(v, 1, step.msg()); got != step.pass {
				t.Errorf("accept = %v, want %v", got, step.pass)
			}
		})
	}
	t.Run("valid messages sent by another peer", func(t *testing.T) {
		for _, m := range []proto.Message{proposal, vote, timeout} {
			if accept(v, 2, m) {
				t.Errorf("accept(%T from peer 2) = true, want false", m)
			}
		}
	})
}

// TestHandlerAcceptsWellFormed: well-formed messages of each type must reach
// the core, and each shows in its state. The proposal leaves its block in the
// tree, a quorum of timeouts moves the core to round 2 on a TC, and then a
// quorum of votes for the proposal forms a QC.
func TestHandlerAcceptsWellFormed(t *testing.T) {
	const n = 4
	core, mu := newCore(t, 2)
	h := &handler{core: core, mu: mu}
	state := func() diem.State {
		mu.Lock()
		defer mu.Unlock()
		return core.State()
	}
	proposal, _, _ := round1(t, 1, n)
	blk := proposal.GetBlock()

	h.Proposal(gorums.ServerContext{}, proposal)
	mu.Lock()
	held := core.Block(blk.GetId())
	mu.Unlock()
	if held == nil {
		t.Error("the proposal's block did not reach the core")
	}

	for _, from := range []uint32{1, 3, 4} {
		_, _, timeout := round1(t, from, n)
		h.Timeout(gorums.ServerContext{}, timeout)
	}
	if got := state().Round; got != 2 {
		t.Errorf("round = %d after a quorum of timeouts, want 2", got)
	}

	for _, from := range []uint32{1, 3, 4} {
		h.Vote(gorums.ServerContext{}, voteOn(t, from, n, blk))
	}
	if got := state().HighQCRound; got != 1 {
		t.Errorf("high QC round = %d after a quorum of votes, want 1", got)
	}
}

// newCore is a started core for replica id of 4 that sends nothing, with the
// lock it is called under. Its round timer is long enough never to fire in a
// test.
func newCore(t *testing.T, id uint32) (*diem.Core, *sync.Mutex) {
	t.Helper()
	mu := new(sync.Mutex)
	c := diem.New(diem.Config{
		ID:         id,
		Validators: []uint32{1, 2, 3, 4},
		Ledger:     diem.NewMemLedger(),
		Crypto:     signer(t, id, 4),
		Transport:  nopNet{},
		Clock:      diem.SystemClock{},
		RoundTimer: diem.RoundTimer{Alpha: time.Hour},
		Lock:       mu,
	})
	mu.Lock()
	c.Start()
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		c.Stop()
		mu.Unlock()
	})
	return c, mu
}

type nopNet struct{}

func (nopNet) Proposal(*diempb.ProposalMsg) {}
func (nopNet) Vote(*diempb.VoteMsg, uint32) {}
func (nopNet) Timeout(*diempb.TimeoutMsg)   {}
func (nopNet) RequestBlock([]byte)          {}

// TestRequestBlockChecksTheID has one peer answer a block request with a
// forgery that claims the requested id. Only a block whose recomputed id is
// the one asked for may reach the core.
func TestRequestBlockChecksTheID(t *testing.T) {
	const n = 4
	proposal, _, _ := round1(t, 1, n)
	want := proposal.GetBlock()
	forged := diempb.Block_builder{
		Author:  want.GetAuthor(),
		Round:   want.GetRound(),
		Payload: [][]byte{[]byte("forged")},
		Qc:      want.GetQc(),
		Id:      want.GetId(),
	}.Build()

	for _, tc := range []struct {
		name string
		held *diempb.Block // what the third peer answers with
	}{
		{"forgery only", nil},
		{"forgery and block", want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Replica 2 asks; it does not lead round 1, so its core holds no
			// block of its own. The others answer with what they hold.
			core, mu := newCore(t, 2)
			held := map[uint32]*diempb.Block{1: forged, 3: nil, 4: tc.held}
			peers := newGroup(t, n, func(p *peer) {
				if p.id == 2 {
					p.tr.Start(core, mu)
					return
				}
				p.tr.serve(&recorder{q: p.q, held: held[p.id]})
			})

			peers[1].tr.fetch(want.GetId())

			mu.Lock()
			got := core.Block(want.GetId())
			mu.Unlock()
			if tc.held == nil {
				if got != nil {
					t.Fatalf("a fetch no correct peer answered reached the core with %+v", got)
				}
				return
			}
			if !proto.Equal(got, want) {
				t.Fatalf("the core holds %+v, want the requested block", got)
			}
		})
	}
}

func TestServerOptionsCannotReplaceMembership(t *testing.T) {
	const addr = "127.0.0.1:0"
	tr := New(Config{
		ID: 1, Listen: addr, Peers: map[uint32]string{1: addr},
		ServerOptions: []gorums.ServerOption{gorums.WithPeers(2, nodes(map[uint32]string{2: addr}, false))},
	})
	t.Cleanup(tr.Stop)
	if tr.srv.NodeID() != 1 || tr.peers.Size() != 1 || !tr.peers.Contains(1) {
		t.Fatalf("server ID %d, peers %v, want ID 1 and peers [1]", tr.srv.NodeID(), tr.peers.NodeIDs())
	}
}

// TestStopIdempotent checks Stop is safe to call twice, whether or not Start
// was ever called.
func TestStopIdempotent(t *testing.T) {
	newTransport := func() *Transport {
		return New(Config{
			ID: 1, Listen: "127.0.0.1:0",
			Peers:    map[uint32]string{1: "127.0.0.1:0"},
			Verifier: diem.NewVerifier(signer(t, 1, 1), diem.QuorumSize(1)),
		})
	}

	t.Run("never started", func(t *testing.T) {
		tr := newTransport()
		tr.Stop()
		tr.Stop()
	})

	t.Run("started", func(t *testing.T) {
		tr := newTransport()
		tr.serve(&recorder{q: make(chan any, 1)})
		tr.Stop()
		tr.Stop()
	})
}

// --- the end-to-end run ---

const testAlpha = 20 * time.Millisecond

// node is one replica's full stack over the Gorums transport, plus the commit
// log the test reads. mu serializes every core call, as replica.Replica does,
// and guards the log, which the ledger appends to inside those calls.
type node struct {
	id   uint32
	tr   *Transport
	core *diem.Core

	mu      sync.Mutex
	commits []*diempb.Block
}

func (n *node) log() []*diempb.Block {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]*diempb.Block(nil), n.commits...)
}

// newCluster builds n replicas on one process's Gorums local servers, each with
// a real ECDSA key.
func newCluster(t *testing.T, n int) []*node {
	t.Helper()
	privs, pubs, err := diemcrypto.GenerateKeys(n)
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	srvs, rejected, stopSrvs := localServers(t, n, diemcrypto.New(nil, pubs), nil)
	t.Cleanup(stopSrvs)
	validators := make([]uint32, n)
	for i := range n {
		validators[i] = uint32(i + 1)
	}

	nodes := make([]*node, n)
	for i := range n {
		id := uint32(i + 1)
		nd := &node{id: id}
		signer := diemcrypto.New(privs[id], pubs)
		ledger := diem.NewMemLedger()
		ledger.OnCommit = func(chain []*diempb.Block, _ *diempb.QuorumCert) { nd.commits = append(nd.commits, chain...) }
		nd.tr = New(Config{
			ID: id, Server: srvs[i], Rejected: rejected,
			Verifier: diem.NewVerifier(signer, diem.QuorumSize(n)),
		})
		nd.core = diem.New(diem.Config{
			ID:         id,
			Validators: validators,
			Ledger:     ledger,
			Crypto:     signer,
			Transport:  nd.tr,
			Clock:      diem.SystemClock{},
			RoundTimer: diem.RoundTimer{Alpha: testAlpha, Beta: testAlpha / 2},
			Lock:       &nd.mu,
		})
		nodes[i] = nd
	}
	return nodes
}

// run starts every node and returns the func that stops them all. Each node's
// mu is held until its core has started, so an early message waits for it.
// Stopping takes the transports down first, since a core call waiting on a
// send holds mu, then stops every core under its mu, because Gorums never
// waits for its handler goroutines. It is idempotent, so a test can both
// defer it and call it early to quiesce the cluster before reading core state.
func run(t *testing.T, nodes []*node) func() {
	t.Helper()
	for _, nd := range nodes {
		nd.mu.Lock()
		nd.tr.Start(nd.core, &nd.mu)
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer waitCancel()
	for _, nd := range nodes {
		if err := nd.tr.WaitForPeers(waitCtx); err != nil {
			for _, nd := range nodes {
				nd.mu.Unlock()
				nd.tr.Stop()
			}
			t.Fatalf("replica %d WaitForPeers: %v", nd.id, err)
		}
	}
	for _, nd := range nodes {
		nd.core.Start()
		nd.mu.Unlock()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			for _, nd := range nodes {
				nd.tr.Stop()
			}
			for _, nd := range nodes {
				nd.mu.Lock()
				nd.core.Stop()
				nd.mu.Unlock()
			}
		})
	}
}

// waitFor polls pred until it holds or timeout passes, so no test needs a sleep
// to synchronise on a condition.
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

func depths(nodes []*node) []int {
	d := make([]int, len(nodes))
	for i, nd := range nodes {
		d[i] = len(nd.log())
	}
	return d
}

// TestClusterCommitsOverGorums is the box this whole package exists for: four
// DiemBFT replicas, real ECDSA, real Gorums over loopback, committing an
// agreeing chain. Everything before it tests one message at a time.
func TestClusterCommitsOverGorums(t *testing.T) {
	const n, wantDepth = 4, 10
	nodes := newCluster(t, n)
	stop := run(t, nodes)
	t.Cleanup(stop)

	if !waitFor(20*time.Second, func() bool {
		for _, nd := range nodes {
			if len(nd.log()) < wantDepth {
				return false
			}
		}
		return true
	}) {
		t.Fatalf("commit depths %v, want every replica >= %d", depths(nodes), wantDepth)
	}

	// Quiesce before reading anything, so the logs compared are final.
	stop()

	logs := make([][]*diempb.Block, n)
	for i, nd := range nodes {
		logs[i] = nd.log()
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
	// Every block id here was recomputed by the receiver from the wire form.
	// A chain this deep that still agrees is the round-trip assertion at scale.
	for i, log := range logs {
		for k := 1; k < len(log); k++ {
			if !bytes.Equal(log[k].ParentID(), log[k-1].GetId()) {
				t.Fatalf("replica %d: commit %d does not extend commit %d", i+1, k, k-1)
			}
		}
	}

	// Every replica here is honest and nothing is corrupted in flight, so
	// anything rejected is a message an honest replica built and its peers
	// would discard.
	for i, nd := range nodes {
		if c := nd.tr.Counters(); c.Rejected != 0 || c.OutboundDropped != 0 {
			t.Errorf("replica %d: Counters = %+v, want zero", i+1, c)
		}
	}
	for i, nd := range nodes {
		if got := nd.core.State().DeclinedMissingAncestor; got != 0 {
			t.Logf("replica %d declined %d votes for a missing ancestor, lost while it was fetched", i+1, got)
		}
	}
}

// TestClientReadyWaitsForReplicas pins that Ready keeps asking until every
// replica answers, here one whose server starts only after the client dialed.
func TestClientReadyWaitsForReplicas(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Dial(map[uint32]string{1: l.Addr().String()}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	started := make(chan struct{})
	close(started)
	srv := gorums.NewServer()
	diempb.RegisterClientServer(srv, clientHandler{started: started})
	t.Cleanup(srv.Stop)
	time.AfterFunc(200*time.Millisecond, func() { _ = srv.Serve(l) })

	ctx, cancel := context.WithTimeout(t.Context(), recvTimeout)
	defer cancel()
	if err := c.Ready(ctx); err != nil {
		t.Fatalf("Ready = %v, want it to wait for the replica", err)
	}
}

// TestClientReadyWaitsForStart pins that a replica answers Ping only once
// consensus has started, so Ready does not pass on a replica that merely
// listens.
func TestClientReadyWaitsForStart(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := gorums.NewServer()
	diempb.RegisterClientServer(srv, clientHandler{started: started})
	t.Cleanup(srv.Stop)
	go func() { _ = srv.Serve(l) }()
	c, err := Dial(map[uint32]string{1: l.Addr().String()}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := c.Ready(ctx); err == nil {
		t.Fatal("Ready passed before the replica started")
	}
	close(started)
	ctx, cancel = context.WithTimeout(t.Context(), recvTimeout)
	defer cancel()
	if err := c.Ready(ctx); err != nil {
		t.Fatalf("Ready after start = %v", err)
	}
}
