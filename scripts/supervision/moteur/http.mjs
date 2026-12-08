/**
 * DISPONIBILITÉ ET EN-TÊTES — UNE requête GET vers la page d'accueil (plus, au plus, quelques redirections du même site).
 *
 * Passif : on lit le code, le temps de réponse et les en-têtes de sécurité, on ne lit pas le corps de la page (la
 * connexion est fermée dès les en-têtes reçus). Toujours la racine « / » (le chemin et les paramètres de l'adresse saisie sont
 * écartés), jamais un port autre que 80/443, jamais une autre méthode que GET, pas d'authentification.
 */
import http from 'node:http';
import https from 'node:https';
import { creerLookup, verifierHoteLitteral, verifierPort, classerErreur } from './reseau.mjs';

export const USER_AGENT = 'AMN-Supervision/1 (surveillance passive de disponibilité ; AMN DevSec)';

/** Les seuls en-têtes conservés : ceux que l'analyse lit. Rien d'autre ne sort du moteur. */
const ENTETES_GARDES = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
];

const memeSite = (a, b) => a.replace(/^www\./, '') === b.replace(/^www\./, '');

function uneRequete(url, { delaiMs, autoriserPrive }) {
  return new Promise((resolve) => {
    const debut = performance.now();
    let fini = false;
    const terminer = (valeur) => {
      if (fini) return;
      fini = true;
      clearTimeout(minuteur);
      resolve(valeur);
    };
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(
      url,
      {
        method: 'GET',
        headers: { 'user-agent': USER_AGENT, accept: 'text/html,*/*;q=0.5', 'accept-encoding': 'identity', connection: 'close' },
        lookup: creerLookup({ autoriserPrive }),
        agent: false,
      },
      (res) => {
        const tempsMs = Math.round(performance.now() - debut);
        const entetes = {};
        for (const nom of ENTETES_GARDES) {
          const v = res.headers[nom];
          if (v !== undefined) entetes[nom] = String(Array.isArray(v) ? v.join(', ') : v).slice(0, 2000);
        }
        const location = res.headers.location ? String(res.headers.location) : null;
        res.destroy(); // le corps ne nous regarde pas
        terminer({ status: res.statusCode ?? 0, tempsMs, entetes, location });
      },
    );
    const minuteur = setTimeout(() => {
      const e = new Error('délai dépassé');
      e.code = 'DELAI';
      req.destroy(e);
    }, delaiMs);
    req.on('error', (err) => terminer({ erreur: classerErreur(err), tempsMs: Math.round(performance.now() - debut) }));
    req.end();
  });
}

/**
 * @param {string} adresse  URL http(s) de la page d'accueil
 * @param {{delaiMs?:number, autoriserPrive?:boolean, maxRedirections?:number}} [opts]
 */
export async function controleHttp(adresse, opts = {}) {
  const { delaiMs = 10_000, autoriserPrive = false, maxRedirections = 3 } = opts;
  let url;
  try {
    url = new URL(adresse);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('protocole');
    verifierHoteLitteral(url.hostname, { autoriserPrive });
    verifierPort(url, { autoriserPrive });
    // La page d'accueil, rien d'autre : un chemin ou une requête saisis ne sont jamais demandés (pas de balayage, pas d'effet de bord).
    url.pathname = '/';
    url.search = '';
    url.hash = '';
    url.username = '';
    url.password = '';
  } catch (err) {
    return { ok: false, status: null, tempsMs: null, urlFinale: null, redirections: 0, entetes: {}, erreur: err?.code === 'CIBLE_PRIVEE' ? { code: 'cible_refusee', message: err.message } : { code: 'adresse_invalide', message: 'Adresse http(s) invalide.' } };
  }
  const depart = url.hostname;
  let redirections = 0;
  let dernier = null;
  for (;;) {
    dernier = await uneRequete(url, { delaiMs, autoriserPrive });
    if (dernier.erreur) break;
    const suivre = [301, 302, 303, 307, 308].includes(dernier.status) && dernier.location && redirections < maxRedirections;
    if (!suivre) break;
    let prochaine;
    try {
      prochaine = new URL(dernier.location, url);
    } catch {
      break;
    }
    // On ne suit que les redirections du MÊME site (http→https, apex↔www) : jamais ailleurs.
    if ((prochaine.protocol !== 'http:' && prochaine.protocol !== 'https:') || !memeSite(prochaine.hostname, depart)) break;
    // Chaque saut est revérifié : adresse littérale, port. Le nom, lui, est refiltré à la connexion (`lookup`).
    try {
      verifierHoteLitteral(prochaine.hostname, { autoriserPrive });
      verifierPort(prochaine, { autoriserPrive });
    } catch {
      break;
    }
    // Un saut vers le même site ne dicte jamais un chemin : on ne redemande que la page d'accueil, sans requête ni identifiants.
    prochaine.pathname = '/';
    prochaine.search = '';
    prochaine.hash = '';
    prochaine.username = '';
    prochaine.password = '';
    url = prochaine;
    redirections += 1;
  }
  if (dernier.erreur) {
    return { ok: false, status: null, tempsMs: dernier.tempsMs, urlFinale: url.origin, redirections, entetes: {}, erreur: dernier.erreur };
  }
  return {
    ok: dernier.status >= 200 && dernier.status < 400,
    status: dernier.status,
    tempsMs: dernier.tempsMs,
    urlFinale: url.origin,
    redirections,
    entetes: dernier.entetes,
    erreur: null,
  };
}
