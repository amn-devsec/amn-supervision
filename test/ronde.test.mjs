/**
 * LA RONDE CONTRE DE FAUSSES CIBLES LOCALES — le journal public ne doit RIEN apprendre.
 *
 * Faux sites et fausse API en 127.0.0.1, faux jeton. La ronde réelle (`scripts/ronde.mjs`) est lancée comme un vrai processus,
 * sa sortie standard et sa sortie d'erreur sont capturées, et le test échoue si l'une d'elles contient autre chose que l'état
 * global : une cible, une adresse, un port, le jeton, un identifiant, un résultat, un code HTTP, un message d'erreur brut.
 *
 * Il vérifie aussi l'autre moitié du contrat : les résultats PARTENT vers l'API, par une requête authentifiée.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RONDE = path.join(RACINE, 'scripts', 'ronde.mjs');
const PRELOAD = path.join(RACINE, 'test', 'support', 'precharge-defaillance.mjs');

const FAUX_JETON = 'faux-jeton-d-essai-4f1c9a7e2b';
const MARQUE_ERREUR_API = 'MESSAGE-ERREUR-BRUT-DE-L-API';
const MARQUE_RESULTAT = 'valeur-d-en-tete-propre-a-la-cible';

const ecouter = (serveur) => new Promise((resolve) => serveur.listen(0, '127.0.0.1', () => resolve(serveur.address().port)));
const fermer = (serveur) => new Promise((resolve) => { serveur.closeAllConnections?.(); serveur.close(resolve); });

/** Deux faux sites (un sain, un en panne) et une fausse API qui note ce qu'elle reçoit. */
async function decor(t, { api: modeApi = 'ok', cibles: listeApi = null } = {}) {
  const site = (status) => http.createServer((req, res) => { res.writeHead(status, { 'x-content-type-options': 'nosniff', 'x-essai': MARQUE_RESULTAT }); res.end('ok'); });
  const sain = site(200);
  const panne = site(503);
  const portSain = await ecouter(sain);
  const portPanne = await ecouter(panne);
  const cibles = [
    { id: '11111111-aaaa-4aaa-8aaa-000000000001', url: `http://127.0.0.1:${portSain}/` },
    { id: '22222222-bbbb-4bbb-8bbb-000000000002', url: `http://127.0.0.1:${portPanne}/` },
  ];

  const vu = { cibles: 0, releves: [], jetons: [], essais: {} };
  const api = http.createServer((req, res) => {
    vu.jetons.push(req.headers.authorization ?? null);
    const corps = [];
    req.on('data', (c) => corps.push(c));
    req.on('end', () => {
      const repondre = (status, objet) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(objet)); };
      if (modeApi === 'lente') return undefined; // ne répond jamais (la ronde doit s'arrêter seule)
      if (modeApi === 'refuse') return repondre(500, { error: MARQUE_ERREUR_API });
      if (modeApi === 'reveil' && (vu.essais[req.url] = (vu.essais[req.url] ?? 0) + 1) <= 2) return repondre(503, { error: MARQUE_ERREUR_API }); // l'API gratuite se réveille
      if (req.headers.authorization !== `Bearer ${FAUX_JETON}`) return repondre(401, { error: MARQUE_ERREUR_API });
      if (req.method === 'GET' && req.url === '/v1/supervision/cibles') {
        vu.cibles += 1;
        return repondre(200, { cibles: listeApi ?? cibles });
      }
      if (req.method === 'POST' && req.url === '/v1/supervision/releves') {
        const recu = JSON.parse(Buffer.concat(corps).toString('utf8'));
        vu.releves.push(...recu.releves);
        return repondre(201, { enregistres: recu.releves.length, ignores: 0 });
      }
      return repondre(404, { error: MARQUE_ERREUR_API });
    });
  });
  const portApi = await ecouter(api);
  t.after(async () => { await Promise.all([fermer(sain), fermer(panne), fermer(api)]); });

  const secretsDeLaRonde = { SUPERVISION_API_URL: `http://127.0.0.1:${portApi}`, SUPERVISION_JETON: FAUX_JETON };
  // Tout ce qui ne doit JAMAIS apparaître dans un journal public.
  const interdits = [
    '127.0.0.1', 'localhost', String(portSain), String(portPanne), String(portApi), FAUX_JETON,
    ...cibles.flatMap((c) => [c.id, c.url]), MARQUE_ERREUR_API, MARQUE_RESULTAT,
    'http://', 'https://', 'HTTP', 'status', 'rouge', 'vert', 'orange', 'cible', 'releve', 'relevé', '200', '503', '401', '500',
    'Error', 'at ', 'node:', 'stack',
  ];
  return { cibles, vu, secretsDeLaRonde, interdits, portSain, portPanne, portApi };
}

/** Lance la ronde comme le fait le workflow (variables d'environnement seulement) et capture les deux sorties. */
function lancer({ env, options = ['--autoriser-prive', '--attente-ms', '10'], precharger = null, delaiMs = 30_000 }) {
  return new Promise((resolve) => {
    // Environnement fermé : aucune variable de la machine, pour qu'une vraie configuration ne se mêle jamais à l'essai.
    const enfant = spawn(process.execPath, [...(precharger ? ['--import', precharger] : []), RONDE, ...options], { cwd: RACINE, env: { PATH: process.env.PATH, ...env } });
    let sortie = '';
    let erreur = '';
    enfant.stdout.on('data', (c) => { sortie += c; });
    enfant.stderr.on('data', (c) => { erreur += c; });
    const garde = setTimeout(() => enfant.kill('SIGKILL'), delaiMs);
    enfant.on('close', (code) => { clearTimeout(garde); resolve({ code, sortie, erreur }); });
  });
}

/** L'état global, et rien d'autre : l'égalité stricte attrape tout ; la liste des interdits dit CE qui fuit. */
function verifierJournal({ sortie, erreur }, interdits, attendu) {
  const journal = `${sortie}${erreur}`;
  for (const mot of interdits) assert.ok(!journal.includes(mot), `le journal public contient « ${mot} » : ${JSON.stringify(journal.slice(0, 200))}`);
  assert.equal(sortie, attendu === 'faite' ? 'Ronde faite.\n' : '', 'sortie standard');
  assert.equal(erreur, attendu === 'faite' ? '' : 'Envoi échoué.\n', 'sortie d’erreur');
}

test('la liste des cibles lue auprès de l’API : le journal ne dit que « Ronde faite. », les résultats partent vers l’API avec le jeton', async (t) => {
  const d = await decor(t);
  const r = await lancer({ env: d.secretsDeLaRonde });
  assert.equal(r.code, 0);
  verifierJournal(r, d.interdits, 'faite');

  // L'autre moitié : l'API a bien reçu les relevés (le test ne se contente pas d'un silence), par requêtes authentifiées.
  assert.equal(d.vu.cibles, 1, 'la liste des cibles est lue auprès de l’API');
  assert.deepEqual(d.vu.releves.map((x) => x.cibleId).sort(), d.cibles.map((c) => c.id).sort());
  assert.ok(d.vu.jetons.length >= 2 && d.vu.jetons.every((j) => j === `Bearer ${FAUX_JETON}`), 'chaque requête porte le jeton');
  const parId = Object.fromEntries(d.vu.releves.map((x) => [x.cibleId, x]));
  assert.equal(parId[d.cibles[0].id].controles.http.status, 200);
  assert.equal(parId[d.cibles[1].id].controles.http.status, 503, 'un site en panne est un relevé comme un autre, pas un échec de la ronde');
});

test('une API endormie qui répond 503 pendant son réveil : la ronde réessaie, puis envoie', async (t) => {
  const d = await decor(t, { api: 'reveil' });
  const r = await lancer({ env: d.secretsDeLaRonde });
  assert.equal(r.code, 0);
  verifierJournal(r, d.interdits, 'faite');
  assert.equal(d.vu.releves.length, 2);
});

test('les cibles posées en secret : la liste de l’API n’est pas lue, le journal reste muet', async (t) => {
  const d = await decor(t);
  const r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_CIBLES: JSON.stringify(d.cibles) } });
  assert.equal(r.code, 0);
  verifierJournal(r, d.interdits, 'faite');
  assert.equal(d.vu.cibles, 0);
  assert.equal(d.vu.releves.length, 2);
});

test('l’API refuse l’envoi (erreur 500 avec un message) : « Envoi échoué. », sans code ni message', async (t) => {
  const d = await decor(t, { api: 'refuse' });
  const r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_CIBLES: JSON.stringify(d.cibles) } });
  assert.equal(r.code, 1);
  verifierJournal(r, d.interdits, 'echec');
});

test('jeton refusé par l’API (401) : « Envoi échoué. » seulement', async (t) => {
  const d = await decor(t);
  const r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_JETON: 'un-autre-faux-jeton-0000000000' } });
  assert.equal(r.code, 1);
  verifierJournal(r, [...d.interdits, 'un-autre-faux-jeton'], 'echec');
  assert.equal(d.vu.releves.length, 0);
});

test('secrets absents ou adresse invalide : « Envoi échoué. » seulement', async (t) => {
  const d = await decor(t);
  for (const env of [{}, { SUPERVISION_API_URL: d.secretsDeLaRonde.SUPERVISION_API_URL }, { ...d.secretsDeLaRonde, SUPERVISION_API_URL: 'pas une adresse' }, { ...d.secretsDeLaRonde, SUPERVISION_API_URL: 'http://api.exemple.test' }]) {
    const r = await lancer({ env });
    assert.equal(r.code, 1);
    verifierJournal(r, d.interdits, 'echec');
  }
});

test('liste de cibles illisible : le message de l’analyseur JSON (qui cite le texte) n’atteint jamais le journal', async (t) => {
  const d = await decor(t);
  const casse = `[{"id":"${d.cibles[0].id}","url":"${d.cibles[0].url}"`; // JSON tronqué : l'erreur de Node en cite un extrait
  const r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_CIBLES: casse } });
  assert.equal(r.code, 1);
  verifierJournal(r, d.interdits, 'echec');
});

test('aucune cible valable, ou liste vide : un échec, jamais un succès vert pour rien', async (t) => {
  const d = await decor(t, { cibles: [] });
  let r = await lancer({ env: d.secretsDeLaRonde });
  assert.equal(r.code, 1);
  verifierJournal(r, d.interdits, 'echec');
  r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_CIBLES: JSON.stringify([{ id: 'x', url: 'ftp://127.0.0.1/' }, { url: d.cibles[0].url }]) } });
  assert.equal(r.code, 1);
  verifierJournal(r, d.interdits, 'echec');
  assert.equal(d.vu.releves.length, 0);
});

test('hors essai, un port libre est refusé : seuls les ports web ordinaires sont contrôlés, rien n’est envoyé', async (t) => {
  const d = await decor(t);
  const r = await lancer({ env: { ...d.secretsDeLaRonde, SUPERVISION_CIBLES: JSON.stringify(d.cibles) }, options: ['--attente-ms', '10'] });
  assert.equal(r.code, 1);
  verifierJournal(r, d.interdits, 'echec');
  assert.equal(d.vu.releves.length, 0, 'aucun relevé exploitable : rien à envoyer, donc échec');
});

test('une exception non attrapée, ou un rejet non attrapé, en pleine ronde : rien n’est décrit', async (t) => {
  for (const variante of ['exception', 'rejet']) {
    const d = await decor(t, { api: 'lente' });
    const r = await lancer({ env: { ...d.secretsDeLaRonde, ESSAI_DEFAILLANCE: variante, ESSAI_TEXTE: `${d.cibles[0].url} ${FAUX_JETON}` }, precharger: PRELOAD });
    assert.equal(r.code, 1, variante);
    verifierJournal(r, d.interdits, 'echec');
  }
});

test('une ronde qui se bloque s’arrête d’elle-même, sans rien dire', async (t) => {
  const d = await decor(t, { api: 'lente' });
  const debut = Date.now();
  const r = await lancer({ env: d.secretsDeLaRonde, options: ['--autoriser-prive', '--delai-global-ms', '1000'] });
  assert.equal(r.code, 1);
  assert.ok(Date.now() - debut < 10_000);
  verifierJournal(r, d.interdits, 'echec');
});

test('la ronde n’écrit aucun fichier et n’utilise ni console ni sortie hors de son état global', async () => {
  const { readFileSync } = await import('node:fs');
  const code = readFileSync(RONDE, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  assert.ok(!/\bconsole\b/.test(code), 'console.* interdit');
  assert.ok(!/node:fs|writeFile|appendFile|createWriteStream|GITHUB_STEP_SUMMARY|GITHUB_OUTPUT/.test(code), 'aucune écriture de fichier');
  assert.equal((code.match(/\.write\(/g) ?? []).length, 1, 'une seule écriture sur une sortie : celle de l’état global');
});
