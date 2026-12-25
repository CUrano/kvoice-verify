import { readChain, telosPost } from './chain';
import { isTallyV2Document, verifyTallyV2, type Report } from './tally';

const drop = document.getElementById('drop') as HTMLElement;
const fileInput = document.getElementById('file') as HTMLInputElement;
const statusEl = document.getElementById('status') as HTMLElement;
const reportEl = document.getElementById('report') as HTMLElement;

function setStatus(text: string, kind: 'idle' | 'ok' | 'fail' | 'busy' = 'idle'): void {
  statusEl.textContent = text;
  statusEl.dataset.kind = kind;
}

function render(report: Report): void {
  const ok = report.ok;
  setStatus(ok ? 'El recuento cuadra.' : 'El recuento NO cuadra.', ok ? 'ok' : 'fail');
  const facts = report.facts;
  const counts = facts.option_counts as Record<string, number> | undefined;
  const countRows = counts
    ? Object.entries(counts)
        .map(([id, n]) => `<li><code>${escapeHtml(id)}</code> → <strong>${n}</strong></li>`)
        .join('')
    : '';
  reportEl.innerHTML = `
    <ol class="checks">
      ${report.checks
        .map(
          (c) => `<li class="${c.ok ? 'ok' : 'fail'}">
            <span class="mark">${c.ok ? 'OK' : 'NO'}</span>
            <div>
              <strong>${escapeHtml(c.name)}</strong>
              <p>${escapeHtml(c.detail)}</p>
              ${c.trust ? `<p class="trust">Fuente de verdad: ${escapeHtml(c.trust)}</p>` : ''}
            </div>
          </li>`,
        )
        .join('')}
    </ol>
    ${
      countRows
        ? `<h2>Recuento reproducido</h2><ul class="counts">${countRows}</ul>`
        : ''
    }
    <p class="note">El recuento se rehace en este navegador con las papeletas del fichero. Para saber que no falta ni sobra ninguna se pregunta a un nodo público de Telos. No demuestra que el censo fuese limpio ni que no se excluyera un voto que nunca llegó a esta urna (eso es el recibo).</p>
  `;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function verifyJson(text: string): Promise<void> {
  setStatus('Comprobando…', 'busy');
  reportEl.innerHTML = '';
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    setStatus('El fichero no es JSON válido.', 'fail');
    return;
  }
  if (!isTallyV2Document(doc)) {
    setStatus(
      'Este JSON no es un bundle tally-v2. Esta página solo verifica el recuento (no recibos ni manifests).',
      'fail',
    );
    return;
  }
  try {
    const chain = await readChain(doc as Record<string, unknown>, telosPost);
    const report = verifyTallyV2(doc);
    const checks = [...report.checks, ...chain];
    render({ checks, facts: report.facts, ok: report.ok && chain.every((c) => c.ok) });
  } catch (exc) {
    setStatus(`Error interno: ${(exc as Error).message}`, 'fail');
  }
}

async function fromFile(file: File): Promise<void> {
  setStatus(`Leyendo ${file.name}…`, 'busy');
  await verifyJson(await file.text());
}

drop.addEventListener('dragover', (ev) => {
  ev.preventDefault();
  drop.classList.add('over');
});
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (ev) => {
  ev.preventDefault();
  drop.classList.remove('over');
  const file = ev.dataTransfer?.files[0];
  if (file) void fromFile(file);
});
drop.addEventListener('click', () => fileInput.click());
drop.addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter' || ev.key === ' ') {
    ev.preventDefault();
    fileInput.click();
  }
});
fileInput.addEventListener('change', () => {
  const file = fileInput.files?.[0];
  if (file) void fromFile(file);
});
