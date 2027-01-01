import { describe, expect, it } from 'vitest';
import { TAB_LABEL_KEY, translate } from './translations';

describe('translations', () => {
  it('translates core tabs across all 3 locales', () => {
    expect(translate('pt-BR', 'tabOrgs')).toBe('Empresas & Setores');
    expect(translate('en-US', 'tabOrgs')).toBe('Companies & Sectors');
    expect(translate('es-ES', 'tabOrgs')).toBe('Empresas y Sectores');
  });

  it('maps all 21 views in TAB_LABEL_KEY', () => {
    expect(Object.keys(TAB_LABEL_KEY)).toHaveLength(21);
  });
});
