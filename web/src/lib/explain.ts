import type { Count } from '../api/types';
import { fmt } from './format';

/**
 * The sentence under each chart, written from the figures the API returns
 * (never a figure typed in by hand).
 */

/** 0.84 -> "Plus de huit vulnérabilités sur dix". */
export function shareInWords(share: number, noun: string): string {
  if (share >= 0.9) return `Plus de neuf ${noun} sur dix`;
  if (share >= 0.8) return `Plus de huit ${noun} sur dix`;
  if (share >= 0.75) return `Trois ${noun} sur quatre`;
  if (share >= 2 / 3) return `Deux ${noun} sur trois`;
  if (share > 0.5) return `Plus de la moitié des ${noun}`;
  return `${Math.round(share * 100)} % des ${noun}`;
}

export function explainNature(classic: number, aiSpecific: number): string {
  const total = classic + aiSpecific;
  if (!total) return 'Aucune vulnérabilité dans cette vue.';
  const share = classic / total;
  if (share > 0.5) {
    return `${shareInWords(share, 'vulnérabilités')} sont des failles classiques : les réflexes de sécurité `
      + 'habituels s’appliquent, à condition de savoir où sont les composants d’IA.';
  }
  return `${shareInWords(1 - share, 'vulnérabilités')} reposent sur un mécanisme propre à l’IA.`;
}

export function explainLeader(rows: Count[], name: (v: string) => string, what: string): string {
  const [first, second] = rows;
  if (!first) return `Aucune ${what} dans cette vue.`;
  if (!second) return `${name(first.value)} est la seule ${what} présente.`;
  const verb = first.count >= 2 * second.count ? 'domine largement' : 'arrive en tête';
  return `${name(first.value)} ${verb}, devant ${name(second.value).toLowerCase()}.`;
}

export function explainAgents(linked: number, classic: number, specific: number): string {
  return `Sur ${fmt(linked)} vulnérabilités liées à un agent, ${fmt(classic)} sont des failles classiques et `
    + `${fmt(specific)} portent un risque propre aux agents. ASI08 et ASI10 relèvent du comportement en `
    + 'fonctionnement : le scanner les couvrira.';
}

export function explainSources(rows: Count[], total: number): string {
  const [first] = rows;
  if (!first || !total) return 'Aucune source dans cette vue.';
  const share = first.count / total;
  const part = share > 0.5 ? 'plus de la moitié' : `${Math.round(share * 100)} %`;
  return `${first.value} fournit ${part} des menaces.`;
}
