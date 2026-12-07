import React from 'react';

// Result of GET /audit/entries/{id}/verify: a Merkle proof checked on-chain, or a match with logAccess
export const VerifyResult = ({ result }) => {
  const ok = result.verified;
  const tone = ok === true ? 'border-emerald-400' : ok === false ? 'border-rose-400' : 'border-slate-300';
  return (
    <div className={`rounded-2xl bg-white/70 border-l-4 ${tone} px-4 py-3 text-sm space-y-2`}>
      <p className={`font-semibold ${ok === true ? 'text-emerald-700' : ok === false ? 'text-rose-700' : 'text-slate-600'}`}>
        {ok === true ? '✓ Verified on Layer 2' : ok === false ? '✗ Does not match Layer 2' : 'Not verifiable yet'}
      </p>
      <p className="text-slate-600">{result.explanation}</p>
      {result.mode === 'batched' && (
        <dl className="grid gap-1 text-xs">
          <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Batch</dt><dd>#{result.chain_batch_id} · {result.batch_size} entries</dd></div>
          <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Merkle root (on-chain)</dt><dd className="font-mono break-all">{result.merkle_root}</dd></div>
          <div className="flex flex-wrap gap-x-2"><dt className="text-slate-500">Leaf (re-hashed from the database now)</dt><dd className="font-mono break-all">{result.leaf}</dd></div>
          <div>
            <dt className="text-slate-500">Proof ({result.proof.length} sibling hash{result.proof.length === 1 ? '' : 'es'})</dt>
            {result.proof.map((p, i) => <dd key={p} className="font-mono break-all">{i + 1}. {p}</dd>)}
            {result.proof.length === 0 && <dd className="text-slate-500">Only entry in its batch: the leaf is the root.</dd>}
          </div>
        </dl>
      )}
      {result.l2_tx_hash && <p className="text-xs text-slate-500">Layer 2 tx: <span className="font-mono">{result.l2_tx_hash}</span></p>}
    </div>
  );
};

export default VerifyResult;
