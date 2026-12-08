/**
 * EN-TÊTES DE SÉCURITÉ — ce qu'une réponse annonce, jamais ce qu'on pourrait lui faire dire.
 *
 * Six en-têtes, lus sur la réponse déjà obtenue (aucune requête de plus) :
 *   HSTS, CSP, X-Content-Type-Options, X-Frame-Options (ou `frame-ancestors` de la CSP), Referrer-Policy, Permissions-Policy.
 * Chacun est `ok`, `faible` (présent mais insuffisant) ou `manquant`.
 */

export const ENTETES = [
  { cle: 'hsts', nom: 'Strict-Transport-Security' },
  { cle: 'csp', nom: 'Content-Security-Policy' },
  { cle: 'xcto', nom: 'X-Content-Type-Options' },
  { cle: 'cadre', nom: 'X-Frame-Options / frame-ancestors' },
  { cle: 'referrer', nom: 'Referrer-Policy' },
  { cle: 'permissions', nom: 'Permissions-Policy' },
];

const HSTS_MIN_SECONDES = 15_552_000; // 180 jours

function evaluerUn(cle, e, { https }) {
  const v = (n) => e[n] ?? null;
  switch (cle) {
    case 'hsts': {
      if (!https) return { statut: 'ok', valeur: null, remarque: 'Sans objet en http.' };
      const val = v('strict-transport-security');
      if (!val) return { statut: 'manquant', valeur: null };
      const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(val)?.[1] ?? 0);
      return age >= HSTS_MIN_SECONDES ? { statut: 'ok', valeur: val } : { statut: 'faible', valeur: val, remarque: 'max-age inférieur à 180 jours.' };
    }
    case 'csp': {
      const val = v('content-security-policy');
      return val ? { statut: 'ok', valeur: val.slice(0, 300) } : { statut: 'manquant', valeur: null };
    }
    case 'xcto': {
      const val = v('x-content-type-options');
      if (!val) return { statut: 'manquant', valeur: null };
      return /nosniff/i.test(val) ? { statut: 'ok', valeur: val } : { statut: 'faible', valeur: val, remarque: 'La valeur attendue est nosniff.' };
    }
    case 'cadre': {
      const xfo = v('x-frame-options');
      const csp = v('content-security-policy');
      if (csp && /frame-ancestors\s+[^;]+/i.test(csp)) return { statut: 'ok', valeur: 'frame-ancestors' };
      if (xfo) return /^(deny|sameorigin)/i.test(xfo.trim()) ? { statut: 'ok', valeur: xfo } : { statut: 'faible', valeur: xfo, remarque: 'Valeur non reconnue.' };
      return { statut: 'manquant', valeur: null };
    }
    case 'referrer': {
      const val = v('referrer-policy');
      if (!val) return { statut: 'manquant', valeur: null };
      return /unsafe-url/i.test(val) ? { statut: 'faible', valeur: val, remarque: 'unsafe-url envoie l’adresse complète.' } : { statut: 'ok', valeur: val };
    }
    case 'permissions': {
      const val = v('permissions-policy');
      return val ? { statut: 'ok', valeur: val.slice(0, 300) } : { statut: 'manquant', valeur: null };
    }
    default:
      return { statut: 'manquant', valeur: null };
  }
}

/** @param {Record<string,string>} entetes en-têtes de réponse (clés en minuscules) */
export function analyserEntetes(entetes, { https = true } = {}) {
  const lignes = ENTETES.map(({ cle, nom }) => ({ cle, nom, ...evaluerUn(cle, entetes || {}, { https }) }));
  return {
    lignes,
    manquants: lignes.filter((l) => l.statut === 'manquant').map((l) => l.cle),
    faibles: lignes.filter((l) => l.statut === 'faible').map((l) => l.cle),
    score: lignes.filter((l) => l.statut === 'ok').length,
    total: lignes.length,
  };
}
