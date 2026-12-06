package diem

import "github.com/DanyGoT/diembft/proto/diempb"

// hashOf is a full-length hash whose leading bytes are b.
func hashOf(b ...byte) []byte {
	out := make([]byte, hashLen)
	copy(out, b)
	return out
}

// voteInfo builds a VoteInfo with a zero exec state. A nil id or parent is the
// zero hash.
func voteInfo(id []byte, round uint64, parent []byte, parentRound uint64) *diempb.VoteInfo {
	return diempb.VoteInfo_builder{
		Id:          orZero(id),
		Round:       round,
		ParentId:    orZero(parent),
		ParentRound: parentRound,
		ExecStateId: zeroHash[:],
	}.Build()
}

// commitInfo builds a LedgerCommitInfo over vi that commits commitState; a nil
// commitState is the paper's bottom.
func commitInfo(commitState []byte, vi *diempb.VoteInfo) *diempb.LedgerCommitInfo {
	return diempb.LedgerCommitInfo_builder{
		CommitStateId: orZero(commitState),
		VoteInfoHash:  vi.Hash(),
	}.Build()
}

// bareQC is an unsigned certificate for round, over the block id.
func bareQC(id []byte, round uint64) *diempb.QuorumCert {
	return qcWith(voteInfo(id, round, nil, 0), nil)
}

// qcWith is an unsigned certificate over vi whose commit info commits
// commitState.
func qcWith(vi *diempb.VoteInfo, commitState []byte) *diempb.QuorumCert {
	return diempb.QuorumCert_builder{
		VoteInfo:         vi,
		LedgerCommitInfo: commitInfo(commitState, vi),
	}.Build()
}

func orZero(h []byte) []byte {
	if h == nil {
		return zeroHash[:]
	}
	return h
}

// blockID is the id of a block with these fields.
func blockID(author uint32, round uint64, payload [][]byte, qc *diempb.QuorumCert) []byte {
	return diempb.Block_builder{Author: author, Round: round, Payload: payload, Qc: qc}.Build().ComputeID()
}

// sigs builds signatures with the given signers and an empty body.
func sigs(signers ...uint32) []*diempb.Signature {
	out := make([]*diempb.Signature, len(signers))
	for i, s := range signers {
		out[i] = diempb.Signature_builder{Signer: s}.Build()
	}
	return out
}

// link is one block of a committed test chain: its round, its author and the
// signers of the certificate it carries.
type link struct {
	round   uint64
	author  uint32
	signers []uint32
}

// commitChain commits one block per link on top of genesis, each certifying
// the one before it, and returns the blocks. Equal links give equal blocks on
// every ledger.
func commitChain(l *MemLedger, links ...link) []*diempb.Block {
	parent, parentRound := genesisBlock.GetId(), uint64(0)
	out := make([]*diempb.Block, len(links))
	for i, k := range links {
		qc := diempb.QuorumCert_builder{
			VoteInfo:   voteInfo(parent, parentRound, nil, 0),
			Signatures: sigs(k.signers...),
		}.Build()
		b := NewBlock(k.author, k.round, nil, qc)
		l.Speculate(b)
		l.Commit(committing(b.GetId()))
		out[i] = b
		parent, parentRound = b.GetId(), k.round
	}
	return out
}
