/**
 * Bundle honesto 2-de-3 para tests del verificador web.
 * No es un entregable: solo fixtures. Las pruebas se generan aquí;
 * el verificador las comprueba fail-closed.
 */
import {
  type Ciphertext,
  type QuestionContext,
  addCiphertexts,
  aggregatePublicKey,
  b64uEncode,
  bytesToHex,
  combineReceivedShares,
  deal,
  dkgMessageDigest,
  dkgMessagePayload,
  encodeBallot,
  encodeRound3Body,
  encrypt,
  generateEd25519Keypair,
  hashAggregates,
  partialDecrypt,
  partialDecryptionContext,
  proveQuestion,
  serializeDlogEqualityProof,
  signEd25519,
  transcriptRoot,
  verificationKey,
  verifyBallot,
} from './crypto';
import { sealClosure } from './closure';

export const VOTING_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
export const Q_ID = '11111111-1111-1111-1111-111111111111';
export const OPT_A = 'aaaaaaaa-0000-0000-0000-000000000001';
export const OPT_B = 'aaaaaaaa-0000-0000-0000-000000000002';
export const OPT_C = 'aaaaaaaa-0000-0000-0000-000000000003';
export const CEREMONY_ID = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
export const K = 2;
export const N = 3;

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

export function makeHonestBundle(): Record<string, unknown> {
  const keys = Array.from({ length: N }, generateEd25519Keypair);
  const allShares: Map<number, Uint8Array[]> = new Map();
  for (let m = 1; m <= N; m++) allShares.set(m, []);
  const feldmans: Uint8Array[][] = [];
  for (let i = 1; i <= N; i++) {
    const { feldman, shares } = deal(K, N);
    feldmans.push(feldman);
    for (const [m, value] of shares) allShares.get(m)!.push(value);
  }
  const finalShares = new Map<number, Uint8Array>();
  for (const [m, values] of allShares) finalShares.set(m, combineReceivedShares(values));
  const pk = aggregatePublicKey(feldmans);
  const vks = new Map<number, Uint8Array>();
  for (let m = 1; m <= N; m++) vks.set(m, verificationKey(K, N, m, feldmans));

  const messages: unknown[] = [];
  const digests: Uint8Array[] = [];
  for (let i = 1; i <= N; i++) {
    const body = encodeRound3Body(feldmans[i - 1]);
    const payload = dkgMessagePayload(CEREMONY_ID, VOTING_ID, 'round3_feldman', i, body);
    const signature = signEd25519(payload, keys[i - 1].secretKey);
    const digest = dkgMessageDigest(payload, signature);
    digests.push(digest);
    messages.push({
      seq: i,
      kind: 'round3_feldman',
      sender: i,
      body_b64: b64uEncode(body),
      signature_b64: b64uEncode(signature),
      digest_hex: bytesToHex(digest),
    });
  }
  const root = transcriptRoot(digests);

  const ctx: QuestionContext = {
    votingId: VOTING_ID,
    questionId: Q_ID,
    minSelections: 1,
    maxSelections: 1,
    allowBlank: false,
  };
  const specs = [{ context: ctx, optionIds: [OPT_A, OPT_B, OPT_C] }];
  const choices = [
    [1, 0, 0],
    [1, 0, 0],
    [0, 1, 0],
  ];
  const ballots: Array<{ payload_hex: string }> = [];
  const parsedAll = [];
  for (const bits of choices) {
    const cts: Ciphertext[] = [];
    const rs: bigint[] = [];
    for (const bit of bits) {
      const enc = encrypt(pk, bit);
      cts.push(enc.ciphertext);
      rs.push(enc.r);
    }
    const proof = proveQuestion(pk, bits, cts, rs, ctx);
    const payload = encodeBallot([{ index: 0, cts, proof }]);
    parsedAll.push(verifyBallot(payload, pk, specs));
    ballots.push({ payload_hex: bytesToHex(payload) });
  }

  const acc: Array<Ciphertext | null> = [null, null, null];
  for (const parsed of parsedAll) {
    for (let j = 0; j < 3; j++) {
      const ct = parsed[0].ciphertexts[j];
      acc[j] = acc[j] === null ? ct : addCiphertexts(acc[j]!, ct);
    }
  }
  const entries = [OPT_A, OPT_B, OPT_C].map((optionId, j) => ({
    questionId: Q_ID,
    optionId,
    ciphertext: acc[j]!,
  }));
  const aggHash = hashAggregates(VOTING_ID, entries, parsedAll.length);

  const contributions = [];
  for (const idx of [1, 2]) {
    const partials = [];
    for (const entry of entries) {
      const context = partialDecryptionContext(VOTING_ID, entry.questionId, idx, entry.ciphertext);
      const partial = partialDecrypt(finalShares.get(idx)!, entry.ciphertext, idx, context);
      partials.push({
        question_id: entry.questionId,
        option_id: entry.optionId,
        d_hex: bytesToHex(partial.d),
        proof_hex: bytesToHex(serializeDlogEqualityProof(partial.proof)),
      });
    }
    contributions.push({
      holder_index: idx,
      aggregate_hash_hex: bytesToHex(aggHash),
      partials,
    });
  }

  const custodians = keys.map((k, i) => ({
    holder_index: i + 1,
    ed25519_pubkey_hex: bytesToHex(k.publicKey),
    x25519_pubkey_sha256_hex: '00'.repeat(32),
  }));

  const doc = {
    document_type: 'tally-v2',
    scheme: 'elgamal-ristretto-v1',
    manifest_payload: {
      protocol: 'kvoice-manifest-v1',
      definition: {
        voting_id: VOTING_ID,
        voting_type: 'single_choice',
        questions: [
          {
            id: Q_ID,
            position: 0,
            voting_type: 'single_choice',
            max_selections: 1,
            options: [
              { id: OPT_A, label: 'A', position: 0 },
              { id: OPT_B, label: 'B', position: 1 },
              { id: OPT_C, label: 'C', position: 2 },
            ],
          },
        ],
        options: [],
      },
      crypto: {
        algorithm: 'elgamal-ristretto-v1',
        session_pubkey_hex: bytesToHex(pk),
        threshold_k: K,
        threshold_n: N,
        custodians,
        dkg: {
          ceremony_id: CEREMONY_ID,
          transcript_root_hex: bytesToHex(root),
          verification_keys: Object.fromEntries(
            [...vks.entries()].map(([m, vk]) => [String(m), bytesToHex(vk)]),
          ),
        },
      },
    },
    transcript: { messages },
    ballots,
    contributions,
    aggregate_hash_hex: bytesToHex(aggHash),
    option_counts: { [OPT_A]: 2, [OPT_B]: 1, [OPT_C]: 0 },
  };
  const sealed = sealClosure(VOTING_ID, ballots);
  const censusRootHex = String(sealed.census_root_hex);
  delete sealed.census_root_hex;
  (doc.manifest_payload as { census?: unknown }).census = {
    root_hex: censusRootHex,
    eligible_count: (sealed.census as unknown[]).length,
    scheme: 'kvoice-census-leaf-v2',
  };
  (doc as { closure?: unknown }).closure = sealed;
  return doc;
}

export function publicClone(bundle: Record<string, unknown>): Record<string, unknown> {
  return clone(bundle);
}
