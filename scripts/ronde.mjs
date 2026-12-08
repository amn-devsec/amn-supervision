#!/usr/bin/env node
/**
 * UNE RONDE DE SUPERVISION — contrôle passif des cibles, puis envoi des relevés à l'API.
 *
 * Ce dépôt est PUBLIC : le journal d'une exécution est lisible de tous. Ce script n'écrit donc jamais autre chose que
 * l'un de ces deux états, et rien d'autre, ni sur la sortie standard ni sur la sortie d'erreur :
 *
 *     Ronde faite.     (sortie standard, code 0)
 *     Envoi échoué.    (sortie d'erreur, code 1)
 *
 * Jamais de nom d'hôte, d'adresse IP, de port, de code HTTP, de nombre de cibles, de jeton, de résultat ni de message
 * d'erreur brut. Les erreurs et les exceptions sont attrapées ici, sans être décrites. Aucun fichier n'est écrit.
 *
 * Entrées (variables d'environnement, posées par le workflow depuis des SECRETS) :
 *   SUPERVISION_API_URL  adresse de l'API (https ; http seulement vers 127.0.0.1, pour les essais)
 *   SUPERVISION_JETON    jeton d'ingestion de l'API (ne sert qu'à lire la liste des cibles et à envoyer les relevés)
 *   SUPERVISION_CIBLES   facultatif : JSON `[{"id":"…","url":"…"}]`. Absent ou vide : la liste est lue auprès de l'API.
 *
 * Options réservées aux essais locaux (le workflow n'en passe aucune) :
 *   --autoriser-prive  autorise 127.0.0.1 et les ports libres (faux serveurs) ; --attente-ms N entre deux essais d'envoi ;
 *   --delai-global-ms N  durée maximale de la ronde.
 *
 * Une cible en panne n'est pas une panne de la ronde : le relevé « rouge » est envoyé comme les autres. Une ronde qui n'a
 * rien pu enregistrer (aucune cible valable, envoi refusé, jeton refusé) est un échec : un contrôle qui ne surveille rien
 * ne doit pas passer pour réussi.
 */
import { controlerCibles, normaliserAdresse } from './supervision/moteur/index.mjs';

const ETAT_OK = 'Ronde faite.';
const ETAT_KO = 'Envoi échoué.';

// Aucun avertissement de Node (il pourrait citer une adresse) : ni sur la sortie d'erreur, ni ailleurs.
process.removeAllListeners('warning');

let termine = false;
/** La SEULE fonction qui écrit sur la sortie : un état global, puis la sortie du processus. */
function finir(ok) {
  if (termine) return;
  termine = true;
  const flux = ok ? process.stdout : process.stderr;
  const sortir = () => process.exit(ok ? 0 : 1);
  setTimeout(sortir, 500).unref();
  flux.write(`${ok ? ETAT_OK : ETAT_KO}\n`, sortir);
}

// Rien ne s'échappe : une exception ou un rejet non attrapés ne sont jamais décrits.
process.on('uncaughtException', () => finir(false));
process.on('unhandledRejection', () => finir(false));

const args = process.argv.slice(2);
const drapeau = (nom) => args.includes(`--${nom}`);
const valeur = (nom) => { const i = args.indexOf(`--${nom}`); return i >= 0 ? args[i + 1] : undefined; };
const nombre = (v, defaut) => (Number.isFinite(Number(v)) && Number(v) >= 0 && v !== undefined ? Number(v) : defaut);

const autoriserPrive = drapeau('autoriser-prive');
const attenteMs = nombre(valeur('attente-ms'), 1500);
const delaiGlobalMs = nombre(valeur('delai-global-ms'), 240_000);
const API = (process.env.SUPERVISION_API_URL ?? '').trim().replace(/\/+$/, '');
const JETON = (process.env.SUPERVISION_JETON ?? '').trim();

// Si quelque chose se bloque, la ronde s'arrête d'elle-même avant le délai du job.
setTimeout(() => finir(false), delaiGlobalMs).unref();

/** Échec sans message : rien de ce qui a causé l'échec ne doit pouvoir remonter jusqu'au journal. */
const echec = () => { throw new Error('x'); };

function verifierConfiguration() {
  if (!API || !JETON) echec();
  const u = new URL(API);
  // Le jeton ne voyage jamais en clair sur Internet.
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(u.hostname))) echec();
}

const ESSAIS = 5;

async function appelApi(chemin, options = {}) {
  let derniere;
  // Une API gratuite endormie met environ une minute à se réveiller : cinq essais de 30 s, de plus en plus espacés.
  for (let essai = 1; essai <= ESSAIS; essai += 1) {
    try {
      const r = await fetch(`${API}${chemin}`, {
        ...options,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${JETON}` },
        redirect: 'error', // le jeton ne suit jamais une redirection
        signal: AbortSignal.timeout(30_000),
      });
      if (r.ok) return await r.json();
      if (r.status < 500 && r.status !== 429) return echec(); // refus définitif : inutile de réessayer
      derniere = new Error('x');
    } catch (err) {
      derniere = err;
    }
    if (essai < ESSAIS) await new Promise((res) => setTimeout(res, attenteMs * essai));
  }
  throw derniere;
}

async function lireCibles() {
  const secret = (process.env.SUPERVISION_CIBLES ?? '').trim();
  const brut = secret ? JSON.parse(secret) : (await appelApi('/v1/supervision/cibles')).cibles;
  const liste = Array.isArray(brut) ? brut : brut?.cibles;
  if (!Array.isArray(liste)) echec();
  return liste.filter((c) => c && typeof c.id === 'string' && c.id && typeof c.url === 'string' && normaliserAdresse(c.url));
}

async function ronde() {
  verifierConfiguration();
  const cibles = await lireCibles();
  if (cibles.length === 0) echec();
  const releves = await controlerCibles(cibles, { concurrence: 6, autoriserPrive });
  // Les résultats ne quittent le processus que par cette requête authentifiée vers l'API.
  const aEnvoyer = releves
    .filter((r) => r.cibleId && Object.keys(r.controles ?? {}).length > 0)
    .map((r) => ({ cibleId: r.cibleId, horodatage: r.horodatage, dureeMs: r.dureeMs, controles: r.controles }));
  if (aEnvoyer.length === 0) echec();
  let enregistres = 0;
  // Par paquets de 25 : l'API plafonne le corps à 256 Ko et les envois à 50 relevés.
  for (let i = 0; i < aEnvoyer.length; i += 25) {
    const reponse = await appelApi('/v1/supervision/releves', { method: 'POST', body: JSON.stringify({ source: 'actions', releves: aEnvoyer.slice(i, i + 25) }) });
    enregistres += Number(reponse?.enregistres) || 0;
  }
  if (enregistres === 0) echec();
}

try {
  await ronde();
  finir(true);
} catch {
  finir(false);
}
