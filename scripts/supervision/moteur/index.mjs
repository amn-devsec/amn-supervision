/**
 * LE MOTEUR DE SUPERVISION EXTERNE — disponibilité, certificat TLS, en-têtes de sécurité, DNS.
 *
 * Passif uniquement : une requête GET de la page d'accueil, une poignée de main TLS, des requêtes de résolution DNS.
 * Aucun balayage de ports, aucun chemin deviné, aucun envoi de charge. Sans dépendance : Node ≥ 20.
 *
 * Ce dossier est la SOURCE de vérité. Une copie identique vit dans amn-api (`src/supervision/moteur/`) pour les contrôles
 * en direct de l'application ; `scripts/supervision/exporter-moteur.mjs` la produit et `--verifier` la compare.
 */
import { controleHttp } from './http.mjs';
import { controleTls, paliersTls } from './tls.mjs';
import { controleDns } from './dns.mjs';
import { evaluer } from './evaluer.mjs';
import { verifierPort } from './reseau.mjs';

export { controleHttp, controleTls, controleDns, evaluer };
export { analyserEntetes, ENTETES } from './entetes.mjs';
export { comparerDns, domaineApex, TYPES_DNS } from './dns.mjs';
export { paliersTls, SEUILS_TLS } from './tls.mjs';
export { estAdressePublique } from './reseau.mjs';
export { SEUIL_LENT_MS } from './evaluer.mjs';

export const VERSION_RELEVE = 1;
export const CONTROLES = ['http', 'tls', 'dns'];

/** Une adresse saisie « example.test » devient « https://example.test/ » ; tout autre schéma que http(s) est refusé. */
export function normaliserAdresse(brut) {
  const v = String(brut ?? '').trim();
  if (!v) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(v) && !/^https?:\/\//i.test(v)) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (u.username || u.password) return null; // jamais d'identifiants dans une adresse surveillée
    return u.toString();
  } catch {
    return null;
  }
}

/**
 * Contrôle une cible et rend un relevé évalué.
 *
 * @param {{id?:string, url:string, domaine?:string}} cible
 * @param {{precedent?:object|null, autoriserPrive?:boolean, serveursDns?:string[]|null, resolveur?:object|null, delaiMs?:number, controles?:string[], maintenant?:()=>number}} [opts]
 */
export async function controlerCible(cible, opts = {}) {
  const { precedent = null, autoriserPrive = false, serveursDns = null, resolveur = null, delaiMs = 10_000, controles: voulus = CONTROLES, maintenant = () => Date.now() } = opts;
  const debut = maintenant();
  const adresse = normaliserAdresse(cible?.url);
  if (!adresse) throw Object.assign(new Error('Adresse de cible invalide : une URL http(s) est attendue.'), { code: 'adresse_invalide' });
  const url = new URL(adresse);
  // Passif : ports 80/443 seulement (un port libre ferait du moteur un détecteur de ports ouverts) et page d'accueil seulement
  // (jamais le chemin ni la requête saisis). Les essais sur faux serveurs locaux posent `autoriserPrive`.
  try { verifierPort(url, { autoriserPrive }); } catch (err) { throw Object.assign(new Error(err.message), { code: 'adresse_invalide' }); }
  url.pathname = '/';
  url.search = '';
  url.hash = '';
  const hote = url.hostname;
  const https = url.protocol === 'https:';
  const port = url.port ? Number(url.port) : 443;

  const [http, tls, dns] = await Promise.all([
    voulus.includes('http') ? controleHttp(url.toString(), { delaiMs, autoriserPrive }) : null,
    voulus.includes('tls') && https ? controleTls(hote, { port, delaiMs, autoriserPrive, maintenant }) : null,
    voulus.includes('dns') ? controleDns(cible.domaine ? String(cible.domaine) : hote, { serveurs: serveursDns, resolveur, delaiMs }) : null,
  ]);
  const brut = { http, tls, dns };
  const evaluation = evaluer(brut, precedent);
  return {
    version: VERSION_RELEVE,
    cibleId: cible.id ?? null,
    hote,
    horodatage: new Date(debut).toISOString(),
    dureeMs: maintenant() - debut,
    controles: brut,
    ...evaluation,
  };
}

/**
 * Contrôle plusieurs cibles avec une concurrence bornée. Une cible en échec n'arrête jamais les autres : son relevé porte
 * l'erreur, `etat: 'rouge'`.
 */
export async function controlerCibles(cibles, opts = {}) {
  const { concurrence = 6, precedents = {} } = opts;
  const sortie = new Array(cibles.length);
  let suivant = 0;
  async function travailleur() {
    while (suivant < cibles.length) {
      const i = suivant++;
      const cible = cibles[i];
      try {
        sortie[i] = await controlerCible(cible, { ...opts, precedent: precedents[cible.id] ?? null });
      } catch (err) {
        sortie[i] = {
          version: VERSION_RELEVE, cibleId: cible?.id ?? null, hote: null, horodatage: new Date().toISOString(), dureeMs: 0, controles: {}, etat: 'rouge',
          alertes: [{ code: 'cible_invalide', niveau: 'critique', message: String(err?.message || 'Cible invalide.').slice(0, 200) }], entetes: null, dns: null,
        };
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrence, cibles.length) }, travailleur));
  return sortie;
}

const texte = (v, max) => (typeof v === 'string' ? v.slice(0, max) : null);
const nombre = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const liste = (v, max, maxTexte) => (Array.isArray(v) ? v.slice(0, max).map((x) => String(x).slice(0, maxTexte)) : []);
const erreurPropre = (e) => (e && typeof e === 'object' ? { code: texte(e.code, 40) ?? 'erreur', message: texte(e.message, 200) ?? '' } : null);
const ENTETES_CONNUS = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy'];

/**
 * Reconstruit un relevé reçu de l'extérieur (Actions, poste) en n'y gardant que les champs connus, bornés. Le serveur ne
 * stocke jamais une structure que le client aurait inventée, et recalcule l'évaluation lui-même.
 * Rend `null` si la forme n'est pas celle d'un relevé.
 */
export function normaliserControles(brut) {
  const c = brut?.controles ?? brut;
  if (!c || typeof c !== 'object') return null;
  const h = c.http && typeof c.http === 'object' ? c.http : null;
  const t = c.tls && typeof c.tls === 'object' ? c.tls : null;
  const d = c.dns && typeof c.dns === 'object' ? c.dns : null;
  if (!h && !t && !d) return null;
  const entetes = {};
  for (const [k, v] of Object.entries(h?.entetes ?? {})) if (ENTETES_CONNUS.includes(k)) entetes[k] = String(v).slice(0, 2000);
  const enregistrements = {};
  for (const type of ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']) {
    if (Array.isArray(d?.enregistrements?.[type])) enregistrements[type] = liste(d.enregistrements[type], 50, type === 'TXT' ? 500 : 255);
  }
  return {
    http: h && { ok: nombre(h.status) !== null && h.status >= 200 && h.status < 400, status: nombre(h.status), tempsMs: nombre(h.tempsMs), urlFinale: texte(h.urlFinale, 300), redirections: nombre(h.redirections) ?? 0, entetes, erreur: erreurPropre(h.erreur) },
    tls: t && {
      ok: t.ok === true, emetteur: texte(t.emetteur, 200), sujet: texte(t.sujet, 200), valideDu: texte(t.valideDu, 40), valideJusqua: texte(t.valideJusqua, 40),
      joursRestants: nombre(t.joursRestants), palier: paliersTls(nombre(t.joursRestants)), chaineValide: t.chaineValide === true,
      erreurChaine: texte(t.erreurChaine, 120), protocole: texte(t.protocole, 20), erreur: erreurPropre(t.erreur),
    },
    dns: d && {
      ok: d.ok === true, domaine: texte(d.domaine, 255), enregistrements,
      erreurs: Object.fromEntries(Object.entries(d.erreurs ?? {}).slice(0, 6).map(([k, v]) => [String(k).slice(0, 8), String(v).slice(0, 30)])),
      empreinte: texte(d.empreinte, 40), erreur: erreurPropre(d.erreur),
    },
  };
}
