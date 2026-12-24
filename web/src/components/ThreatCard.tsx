import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useJson } from '../api/client';
import type { ThreatDetail } from '../api/types';
import { cleanTitle, frDate, productName, published, safeUrl } from '../lib/format';
import {
  ASI_LABELS, ASI_OTHER_LABELS, AI_OTHER_LABELS, CONFIDENCE_LABELS, FLAG_LABELS, ITEM_TYPE_LABEL_ONE, LLM_LABELS,
  METHOD_LABELS, PRECISION_LABELS, PRODUCT_SOURCE_LABELS, SEVERITY_LABELS, SEVERITY_SOURCE_LABELS,
  WEAKNESS_LABELS, WEAKNESS_OTHER_LABELS, label, llmCode,
} from '../lib/labels';
import { pageHref } from '../nav';
import { aiReasonFr, asiReasonFr, exclusionFr, relevanceReasonFr, weaknessReasonFr } from '../lib/reasons';

/** The two parts of classification_reason: "weakness: ... | ai: ...". */
export function splitReason(reason: string | null): { weakness: string; ai: string } {
  const out = { weakness: '', ai: '' };
  for (const part of (reason ?? '').split(' | ')) {
    const m = /^(weakness|ai):\s*(.*)$/s.exec(part.trim());
    if (m) out[m[1] as 'weakness' | 'ai'] = m[2]!.trim();
  }
  return out;
}

export const aiLabel = (v: string | null): string =>
  v === null ? 'Non classée' : v in LLM_LABELS ? `${llmCode(v)} ${LLM_LABELS[v]}` : label(AI_OTHER_LABELS, v);
export const asiLabel = (v: string | null): string =>
  v === null ? 'Non classée' : v in ASI_LABELS ? `${v} ${ASI_LABELS[v]}` : label(ASI_OTHER_LABELS, v);
export const weaknessLabel = (v: string | null): string =>
  v === null ? 'Non classé' : label({ ...WEAKNESS_LABELS, ...WEAKNESS_OTHER_LABELS }, v);

/** A reason in French; the original text when no sentence pattern reads it (older rule version). */
function Reason({ raw, fr }: { raw: string; fr: string | null }) {
  if (!raw) return null;
  if (fr !== null) return <p className="reason small"><span className="sr-only">Raison : </span>{fr}</p>;
  return (
    <p className="reason small">
      <span className="muted">Raison non traduite (texte d’origine) : </span><span lang="en">{raw}</span>
    </p>
  );
}

function Axis({ title, value, method, confidence, reason, fr, origin, onOrigin }:
  { title: string; value: string; method: string | null; confidence: string | null; reason: string;
    fr: string | null; origin?: string | null; onOrigin?: (id: string) => void }) {
  return (
    <div className="axis">
      <h4>{title}</h4>
      <p><b>{value}</b></p>
      <p className="muted small">
        Méthode : {method ? label(METHOD_LABELS, method) : 'non renseignée'} · confiance : {confidence ? label(CONFIDENCE_LABELS, confidence) : 'non renseignée'}
      </p>
      {method === 'group' && origin ? (
        <p className="small">
          Classement le plus précis du groupe de doublons, repris de la fiche{' '}
          {onOrigin
            ? <button type="button" className="link-button mono" onClick={() => onOrigin(origin)}>{origin}</button>
            : <span className="mono">{origin}</span>}.
        </p>
      ) : <Reason raw={reason} fr={fr} />}
    </div>
  );
}

/** Long descriptions open on demand ("Lire la suite"), short ones are shown whole. */
export const DESCRIPTION_FOLD_CHARS = 480;

export type DescriptionBlock = { kind: 'heading' | 'text'; text: string };

/**
 * Inline Markdown of the source text: **bold**, `code` and links become React elements
 * (never injected HTML). A link [text](url) or <url> is a link only for http and https;
 * any other address is shown as its text alone. Other characters stay as written.
 */
export function inlineMarkdown(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /\[([^\]\n]+)\]\(\s*([^)\s]+)\s*\)|<(https?:\/\/[^>\s]+)>|\*\*([^*\n]+?)\*\*|`([^`\n]+)`/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[1] !== undefined || m[3] !== undefined) {
      const label = m[1] !== undefined ? m[1].replace(/`/g, '').trim() : m[3]!;
      const href = safeUrl(m[2] ?? m[3]);
      out.push(href
        ? <a key={m.index} className="theme-link" href={href} target="_blank" rel="noopener noreferrer nofollow">{label}</a>
        : label);
    } else {
      out.push(m[4] !== undefined
        ? <strong key={m.index}>{m[4].replace(/`/g, '')}</strong>
        : <code key={m.index}>{m[5]}</code>);
    }
    last = re.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

/** Markdown headings of the source text ("### Impact") become sub-headings; the rest stays as written. */
export function descriptionBlocks(text: string): DescriptionBlock[] {
  const blocks: DescriptionBlock[] = [];
  let buf: string[] = [];
  const flush = () => {
    const t = buf.join('\n').trim();
    if (t) blocks.push({ kind: 'text', text: t });
    buf = [];
  };
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) { flush(); blocks.push({ kind: 'heading', text: m[1]! }); } else buf.push(line);
  }
  flush();
  return blocks;
}

function Description({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > DESCRIPTION_FOLD_CHARS;
  return (
    <>
      <div id="fiche-desc" className={`description small${long && !open ? ' folded' : ''}`}>
        {descriptionBlocks(text).map((b, i) => (b.kind === 'heading'
          ? <h4 key={i} className="desc-h">{b.text}</h4>
          : <p key={i}>{inlineMarkdown(b.text)}</p>))}
      </div>
      {long && (
        <button type="button" className="link-button" aria-expanded={open} aria-controls="fiche-desc"
                onClick={() => setOpen((v) => !v)}>{open ? 'Réduire' : 'Lire la suite'}</button>
      )}
    </>
  );
}

const Row = ({ term, children }: { term: string; children: ReactNode }) => (
  <><dt>{term}</dt><dd>{children}</dd></>
);

interface Props {
  id: string;
  /** Another record to show (a linked duplicate). */
  onSelect: (id: string) => void;
  onClose: () => void;
  /** Move the focus to the card once loaded (after a click in the list). */
  focus: number;
}

/** Detailed card of one threat (GET /v1/threats/{id}). */
export function ThreatCard({ id, onSelect, onClose, focus }: Props) {
  const res = useJson<ThreatDetail>(`/threats/${encodeURIComponent(id)}`);
  const heading = useRef<HTMLHeadingElement>(null);
  const t = res.data && res.data.threat_id === id ? res.data : null;

  useEffect(() => {
    if (focus && t) heading.current?.focus();
  }, [focus, t]);

  if (res.error) {
    return (
      <aside className="card fiche" aria-label="Fiche de la menace">
        <p role="alert">La fiche de {id} n’a pas pu être chargée ({res.error}).</p>
        <button type="button" className="link-button" onClick={onClose}>Fermer la fiche</button>
      </aside>
    );
  }
  if (!t) {
    return <aside className="card fiche" aria-label="Fiche de la menace" aria-busy="true"><p className="muted" role="status">Chargement de la fiche…</p></aside>;
  }

  const reasons = splitReason(t.classification_reason);
  const link = safeUrl(t.url);
  const title = cleanTitle(t.title);
  // NVD titles are the start of the description, cut mid-sentence: not repeated when the description follows.
  const flat = (x: string) => x.replace(/\s+/g, ' ').trim();
  const titleIsDescriptionStart = !!t.description && !!title && flat(t.description).startsWith(flat(title).replace(/(…|\.\.\.)$/, ''));
  const product = t.product ? productName(t.product) : 'Produit non renseigné';
  const productsHref = pageHref('products');
  const dup = (other: string) => (
    <button key={other} type="button" className="link-button mono" onClick={() => onSelect(other)}>{other}</button>
  );

  return (
    <aside className="card fiche" aria-labelledby="fiche-title"
           onKeyDown={(e) => { if (e.key === 'Escape') onClose(); }}>
      <div className="fiche-bar">
        <button type="button" className="button" onClick={onClose}>← Retour à la liste</button>
      </div>
      <div className="fiche-head">
        <span className="mono small muted">{t.threat_id}</span>
        <h2 id="fiche-title" ref={heading} tabIndex={-1}>{product}</h2>
        {!titleIsDescriptionStart && <p>{title}</p>}
        <div className="badges">
          {t.kev_date_added && <span className="badge badge-kev">Exploitée (KEV)</span>}
          {(t.record_flags ?? []).map((f) => <span key={f} className="badge">{label(FLAG_LABELS, f)}</span>)}
        </div>
        {(t.record_flags ?? []).includes('cve_alias_rejected') && (
          <p className="pill-warn fiche-note small">
            La CVE associée à cet avis
            {(() => { const c = (t.cve_aliases ?? []).filter((a) => a.startsWith('CVE-')); return c.length ? ` (${c.join(', ')})` : ''; })()}
            {' '}a été rejetée par le CVE Program, sans CVE de remplacement. L’avis lui-même reste publié par sa
            source ; ses versions affectées restent utilisables.
          </p>
        )}
        {t.excluded_by.length > 0 && (
          <p className="pill-warn fiche-note small">
            Hors de la vue par défaut : {t.excluded_by.map((e) => exclusionFr(e) ?? e).join(', ')}.
          </p>
        )}
      </div>

      <section className="why" aria-labelledby="why-t">
        <h3 id="why-t">Pourquoi ce classement</h3>
        <Axis title="Type de faille (CWE)" value={weaknessLabel(t.weakness_class)} method={t.weakness_method}
              confidence={t.weakness_confidence} reason={reasons.weakness} fr={weaknessReasonFr(reasons.weakness)} />
        <Axis title="Mécanisme propre à l’IA (OWASP LLM 2025)" value={aiLabel(t.ai_category)} method={t.ai_method}
              confidence={t.ai_confidence} reason={reasons.ai} fr={aiReasonFr(reasons.ai, t.notes_fr)}
              origin={t.ai_origin} onOrigin={onSelect} />
        <Axis title="Risque agent (OWASP Agentic 2026)" value={asiLabel(t.asi_category)} method={t.asi_method}
              confidence={t.asi_confidence} reason={t.asi_reason ?? ''} fr={asiReasonFr(t.asi_reason ?? '', t.notes_fr)}
              origin={t.asi_origin} onOrigin={onSelect} />
        <p className="muted small">
          Raisons traduites de celles écrites par les règles de classement, avec toutes les catégories détectées.
          Entre guillemets : les mots cités du texte source, tels quels, et les notes des tables de correspondance.
        </p>
        <details className="tech">
          <summary>Détail technique</summary>
          <p className="muted small">Texte brut écrit par les règles (en anglais).</p>
          <dl className="tech-list">
            <dt>classification_reason</dt><dd lang="en">{t.classification_reason ?? '—'}</dd>
            <dt>asi_reason</dt><dd lang="en">{t.asi_reason ?? '—'}</dd>
            <dt>relevance_reason</dt><dd lang="en">{t.relevance_reason ?? '—'}</dd>
            {t.excluded_by.length > 0 && <><dt>excluded_by</dt><dd lang="en">{t.excluded_by.join('; ')}</dd></>}
          </dl>
        </details>
      </section>

      <dl className="facts">
        <Row term="Source">{t.source}</Row>
        <Row term="Type d’élément">{label(ITEM_TYPE_LABEL_ONE, t.item_type ?? '')}</Row>
        <Row term="Publication">
          {published(t.published_at, t.published_precision)}
          {t.published_precision && t.published_precision !== 'day' && ` (${label(PRECISION_LABELS, t.published_precision)})`}
        </Row>
        {t.collected_at && <Row term="Collecte">{frDate(t.collected_at)}</Row>}
        <Row term="Gravité">
          {label(SEVERITY_LABELS, t.severity ?? 'unknown')}
          {t.cvss_score !== null && ` · ${String(t.cvss_score).replace('.', ',')}`}
          <span className="muted small"> · {label(SEVERITY_SOURCE_LABELS, t.severity_source ?? 'unknown')}</span>
          {t.cvss_vector && <span className="mono small block">{t.cvss_vector}</span>}
        </Row>
        <Row term="Exploitation (KEV)">
          {t.kev_date_added
            ? <>ajoutée au catalogue CISA le {frDate(t.kev_date_added)}{t.kev_ransomware_use === 'Known' ? ' · usage par rançongiciel connu' : ''}</>
            : 'absente du catalogue CISA KEV'}
        </Row>
        <Row term="Produit">
          {t.product === null ? 'non renseigné' : <>nom brut <span className="mono">{t.product}</span></>}
          {t.vendor && <span className="muted"> · éditeur {t.vendor}</span>}
          {t.product !== null && (
            <span className="muted small block">
              écosystème : {t.product_ecosystem ?? 'aucun dans le nom'}
              {t.product_source && <> · d’après {label(PRODUCT_SOURCE_LABELS, t.product_source)}</>}
            </span>
          )}
          {t.product_key && t.product_key !== t.product?.toLowerCase() && (
            <span className="muted small block">compté dans les chiffres sous « {t.product_key} »</span>
          )}
          {t.product_key && productsHref && (
            <a className="small block theme-link" href={`${productsHref}?produit=${encodeURIComponent(t.product_key)}`}>Voir ce produit dans la page Produits</a>
          )}
        </Row>
        <Row term="CWE">{t.cwe_ids?.length ? t.cwe_ids.join(', ') : 'aucun'}</Row>
        {t.cve_aliases && t.cve_aliases.length > 0 && <Row term="Alias">{t.cve_aliases.join(', ')}</Row>}
        <Row term="Doublons reliés">
          {t.duplicate_of_threat_id && <span className="block">Doublon de {dup(t.duplicate_of_threat_id)}</span>}
          {t.duplicates.length > 0 && <span className="block">Doublons rattachés : {t.duplicates.map(dup)}</span>}
          {!t.duplicate_of_threat_id && t.duplicates.length === 0 && 'aucun'}
        </Row>
        {t.relevance_reason && (
          <Row term="Pertinence IA">
            {relevanceReasonFr(t.relevance_reason) ?? <span lang="en">{t.relevance_reason}</span>}
          </Row>
        )}
      </dl>

      {t.description && (
        <section aria-labelledby="desc-t">
          <h3 id="desc-t">Description (texte de la source)</h3>
          <Description key={t.threat_id} text={t.description} />
        </section>
      )}

      <div className="fiche-actions">
        {link
          ? <a className="button-link" href={link} target="_blank" rel="noopener noreferrer">Ouvrir la fiche à la source<span className="sr-only"> (nouvel onglet)</span></a>
          : <span className="muted small">Pas de lien vers la source.</span>}
        <button type="button" className="link-button" onClick={onClose}>Fermer la fiche</button>
      </div>
    </aside>
  );
}
