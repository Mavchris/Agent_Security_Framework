import { describe, expect, it } from 'vitest';
import { explainAgents, explainLeader, explainNature, explainSources, shareInWords } from './explain';

describe('explanations are written from the figures', () => {
  it('names the share of classic flaws', () => {
    expect(explainNature(3028, 567)).toMatch(/^Plus de huit vulnérabilités sur dix sont des failles classiques/);
    expect(explainNature(3072, 1002)).toMatch(/^Trois vulnérabilités sur quatre/);
    expect(explainNature(100, 300)).toMatch(/^Trois vulnérabilités sur quatre reposent sur un mécanisme propre/);
    expect(explainNature(0, 0)).toBe('Aucune vulnérabilité dans cette vue.');
  });
  it('words a share', () => {
    expect(shareInWords(0.42, 'menaces')).toBe('42 % des menaces');
  });
  it('names the leader and how far ahead it is', () => {
    const rows = [{ value: 'a', count: 300 }, { value: 'b', count: 120 }];
    expect(explainLeader(rows, (v) => v.toUpperCase(), 'catégorie')).toBe('A domine largement, devant b.');
    expect(explainLeader([{ value: 'a', count: 10 }, { value: 'b', count: 9 }], (v) => v, 'x')).toBe('a arrive en tête, devant b.');
    expect(explainLeader([], (v) => v, 'famille')).toBe('Aucune famille dans cette vue.');
  });
  it('gives the agent figures it is passed', () => {
    expect(explainAgents(1896, 1557, 312).replace(/\s/g, ' ')).toContain('Sur 1 896 vulnérabilités liées à un agent, 1 557 sont des failles classiques et 312');
  });
  it('says when the first source gives more than half', () => {
    expect(explainSources([{ value: 'NVD', count: 2170 }], 4025)).toBe('NVD fournit plus de la moitié des menaces.');
    expect(explainSources([{ value: 'NVD', count: 1000 }], 4025)).toBe('NVD fournit 25 % des menaces.');
  });
});
