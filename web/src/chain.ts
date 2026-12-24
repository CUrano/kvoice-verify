/**
 * Lo que hay que preguntar a Telos y no al fichero.
 *
 * El fichero lo escribe KVoice, así que las raíces ancladas, el permiso de
 * anclaje y las claves del doble sello se leen de un nodo público. Mismo
 * criterio que `_apply_telos_closure` en el verificador de Python.
 */
import type { Check } from './tally';

export type Post = (path: string, body: unknown) => Promise<unknown>;

/** Fijados aquí a propósito: nunca se toman del fichero. */
export const CHAIN_ID = '4667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d11';
export const CONTRACT = 'icaronutriti';
const NODE = 'https://mainnet.telos.net';
const TRUST = `nodo público ${NODE}`;

export const telosPost: Post = async (path, body) => {
  const response = await fetch(`${NODE}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${path} ${response.status}`);
  return response.json();
};

interface Weighted {
  weight?: number;
}
interface Permission {
  perm_name?: string;
  required_auth?: {
    threshold?: number;
    keys?: (Weighted & { key?: string })[];
    accounts?: Weighted[];
    waits?: Weighted[];
  };
}
interface Account {
  permissions?: Permission[];
}
interface Rows<T> {
  rows?: T[];
}

function permission(account: Account, name: string): Permission | undefined {
  return (account.permissions ?? []).find((item) => item.perm_name === name);
}

function keysOf(account: Account, name: string): string[] {
  return (permission(account, name)?.required_auth?.keys ?? [])
    .map((item) => String(item.key ?? ''))
    .filter(Boolean);
}

/**
 * Sustituye en `doc.closure` lo que dice el fichero por lo que dice la
 * cadena y devuelve las comprobaciones de anclaje. Sin nodo, falla.
 */
export async function readChain(
  doc: Record<string, unknown>,
  post: Post,
): Promise<Check[]> {
  const closure = doc.closure as Record<string, unknown> | undefined;
  if (!closure || typeof closure !== 'object') return [];
  const fail = (detail: string): Check => ({ name: 'anclaje', ok: false, detail });
  const checks: Check[] = [];
  closure.anchor_authority = { threshold: 1, key_weights: [1] };
  const seal = closure.seal as Record<string, unknown> | undefined;
  if (seal) seal.account_keys = {};
  try {
    const info = (await post('/v1/chain/get_info', {})) as { chain_id?: string };
    if (String(info.chain_id ?? '').toLowerCase() !== CHAIN_ID) {
      return [fail('el nodo consultado no es Telos')];
    }
    const kvoice = (await post('/v1/chain/get_account', {
      account_name: CONTRACT,
    })) as Account;
    const auth = permission(kvoice, 'anchor')?.required_auth;
    if (!auth) return [fail('la cuenta de anclaje no tiene el permiso anchor')];
    closure.anchor_authority = {
      threshold: Number(auth.threshold),
      key_weights: [...(auth.keys ?? []), ...(auth.accounts ?? []), ...(auth.waits ?? [])].map(
        (item) => Number(item.weight ?? 0),
      ),
    };
    for (const [label, batchKey, rootKey] of [
      ['votos', 'vote_batch_index', 'anchored_vote_root_hex'],
      ['emisiones', 'issuance_batch_index', 'anchored_issuance_root_hex'],
    ]) {
      const batch = closure[batchKey];
      if (batch === null || batch === undefined) {
        checks.push(fail(`el fichero no dice el lote de ${label} en Telos`));
        continue;
      }
      const table = (await post('/v1/chain/get_table_rows', {
        code: CONTRACT,
        scope: CONTRACT,
        table: 'anchors',
        index_position: 2,
        key_type: 'i64',
        lower_bound: String(batch),
        upper_bound: String(batch),
        limit: 20,
        json: true,
      })) as Rows<{ merkle_root?: string }>;
      const declared = String(closure[rootKey] ?? '').toLowerCase();
      const found = (table.rows ?? []).some(
        (row) => String(row.merkle_root ?? '').toLowerCase() === declared,
      );
      checks.push(
        found
          ? {
              name: 'anclaje',
              ok: true,
              detail: `la raíz de ${label} está en Telos, lote ${batch}`,
              trust: TRUST,
            }
          : fail(`la raíz de ${label} no está en Telos para el lote ${batch}`),
      );
    }
    await attachSealKeys(doc, kvoice, post);
  } catch (exc) {
    checks.push(
      fail(
        `no se pudo preguntar a Telos (${(exc as Error).message}). Comprueba la conexión y vuelve a intentarlo.`,
      ),
    );
  }
  return checks;
}

/** Elecciones: claves con las que se comprueba el doble sello. */
async function attachSealKeys(
  doc: Record<string, unknown>,
  kvoice: Account,
  post: Post,
): Promise<void> {
  const definition = (
    doc.manifest_payload as
      | { definition?: { voting_id?: string; seal?: { mode?: string; approver_account?: string } } }
      | undefined
  )?.definition;
  const seal = definition?.seal;
  const claimed = (doc.closure as { seal?: Record<string, unknown> }).seal;
  if (seal?.mode !== 'dual' || !claimed || claimed.status !== 'sealed') return;
  const approver = String(seal.approver_account ?? '');
  const votingId = String(definition?.voting_id ?? '').replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(votingId)) return;
  const votingBytes = Uint8Array.from({ length: 16 }, (_, i) =>
    parseInt(votingId.slice(i * 2, i * 2 + 2), 16),
  );
  const digest = await crypto.subtle.digest('SHA-256', votingBytes);
  const election = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  if (String(claimed.election_id_hex ?? '').toLowerCase() !== election) return;
  const table = (await post('/v1/chain/get_table_rows', {
    code: CONTRACT,
    scope: CONTRACT,
    table: 'elections',
    index_position: '2',
    key_type: 'sha256',
    lower_bound: election,
    limit: 1,
    json: true,
  })) as Rows<{ election_id?: string; approver?: string }>;
  const row = table.rows?.[0];
  if (String(row?.election_id ?? '').toLowerCase() !== election || row?.approver !== approver) {
    return;
  }
  const client = (await post('/v1/chain/get_account', { account_name: approver })) as Account;
  const anchorKeys = keysOf(kvoice, 'anchor');
  claimed.account_keys = {
    [CONTRACT]: anchorKeys.length ? anchorKeys : keysOf(kvoice, 'active'),
    [approver]: keysOf(client, 'active'),
  };
  claimed.contract = CONTRACT;
}
