/**
 * CONTRÔLE STATIQUE DES WORKFLOWS — ce qui ne doit jamais apparaître dans un dépôt public qui porte des secrets.
 *
 * Lecture ligne à ligne (le dépôt n'a aucune dépendance, donc pas d'analyseur YAML) : les règles ci-dessous visent la forme
 * des fichiers écrits ici, et toute forme inattendue qui les contournerait fait échouer le test plutôt que passer.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOSSIER = path.join(RACINE, '.github', 'workflows');
const fichiers = fs.readdirSync(DOSSIER).filter((f) => /\.ya?ml$/.test(f)).sort();
const lire = (f) => fs.readFileSync(path.join(DOSSIER, f), 'utf8');
/** Le texte d'un workflow sans ses commentaires (un commentaire peut citer ce qu'on interdit). */
const sansCommentaires = (texte) => texte.split('\n').map((l) => l.replace(/(^|\s)#.*$/, '')).join('\n');
const SECRETS_ATTENDUS = ['SUPERVISION_API_URL', 'SUPERVISION_JETON', 'SUPERVISION_CIBLES'];

/** Les blocs `run:` : le texte de chaque script en ligne (ligne seule ou bloc `|` / `>`). */
function blocsRun(texte) {
  const lignes = texte.split('\n');
  const blocs = [];
  for (let i = 0; i < lignes.length; i += 1) {
    const m = /^(\s*)(?:- )?run:\s*(.*)$/.exec(lignes[i]);
    if (!m) continue;
    const retrait = m[1].length;
    const bloc = [m[2]];
    if (/^[|>][+-]?$/.test(m[2].trim())) {
      bloc.length = 0;
      for (let j = i + 1; j < lignes.length; j += 1) {
        if (lignes[j].trim() !== '' && lignes[j].search(/\S/) <= retrait) break;
        bloc.push(lignes[j]);
      }
    }
    blocs.push(bloc.join('\n'));
  }
  return blocs;
}

test('il y a des workflows, et seulement ceux qu’on attend', () => {
  assert.deepEqual(fichiers, ['supervision.yml', 'verifier.yml']);
});

for (const f of fichiers) {
  const brut = lire(f);
  const texte = sansCommentaires(brut);

  test(`${f} : permissions minimales (contents: read, rien d’écriture)`, () => {
    assert.match(texte, /^permissions:\n {2}contents: read\n(?=\S|$)/m, 'permissions: au niveau du workflow, contents: read seul');
    assert.ok(!/^\s*permissions:/m.test(texte.replace(/^permissions:\n {2}contents: read\n/m, '')), 'aucun autre bloc permissions');
    assert.ok(!/:\s*(write|write-all)\b|permissions:\s*write-all/i.test(texte), 'aucune permission d’écriture');
    assert.ok(!/id-token/.test(texte), 'pas de jeton OIDC');
  });

  test(`${f} : aucun déclenchement exposé aux demandes de fusion d’ailleurs`, () => {
    assert.ok(!/pull_request_target/.test(texte), 'pull_request_target interdit');
    assert.ok(!/^\s*(pull_request|issue_comment|issues|workflow_run|repository_dispatch|fork|watch)\b\s*:/m.test(texte), 'seuls schedule, push sur main et workflow_dispatch');
    const push = /^\s*push:\s*\n\s*branches:\s*\[main\]/m.test(texte);
    assert.ok(!/^\s*push:/m.test(texte) || push, 'push : sur main seulement');
  });

  test(`${f} : aucun artefact, cache, résumé, sortie de job ni fichier de résultat commité`, () => {
    const interdits = [
      [/upload-artifact|download-artifact|upload-pages-artifact|deploy-pages/, 'artefact'],
      [/actions\/cache|restore-keys|^\s*cache\s*:|cache-dependency-path/m, 'cache'],
      [/GITHUB_STEP_SUMMARY/, 'résumé d’exécution'],
      [/GITHUB_OUTPUT|::set-output|GITHUB_ENV|GITHUB_PATH|GITHUB_STATE|^\s*outputs:/m, 'sortie de job ou variable transmise'],
      [/\bgit\s+(add|commit|push|tag)\b|stefanzweifel|EndBug|git-auto-commit/, 'fichier commité'],
      [/::(add-mask|notice|warning|group|debug|error)\b/, 'commande de journal : seul le script écrit « Ronde faite. » ou « Envoi échoué. »'],
    ];
    for (const [motif, nom] of interdits) {
      // « echo "Envoi échoué." » n'est pas une commande de journal ; seules les commandes `::xxx` le sont.
      assert.ok(!motif.test(texte), `${f} : ${nom}`);
    }
  });

  test(`${f} : toute action tierce est épinglée par SHA de commit`, () => {
    const usages = [...texte.matchAll(/^\s*(?:- )?uses:\s*(\S+)/gm)].map((m) => m[1]);
    assert.ok(usages.length > 0);
    for (const u of usages) {
      assert.match(u, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, `action non épinglée : ${u}`);
    }
    assert.ok(!/docker:\/\//.test(texte), 'pas d’image Docker');
  });

  test(`${f} : pas de set -x, pas de débogage, aucun secret dans un script, aucun secret hors des trois attendus`, () => {
    assert.ok(!/set\s+-[a-z]*x|xtrace|ACTIONS_STEP_DEBUG|ACTIONS_RUNNER_DEBUG|RUNNER_DEBUG|--verbose|\bcurl\b|\bwget\b/i.test(texte), 'ni set -x, ni débogage, ni curl en clair');
    for (const bloc of blocsRun(texte)) {
      assert.ok(!/\$\{\{/.test(bloc), 'aucune expression ${{ }} dans un script (injection, fuite de secret)');
      assert.ok(!/SUPERVISION_|secrets|\$\{?[A-Z_]*(TOKEN|JETON|CIBLE|URL)/.test(bloc), 'un script ne lit ni n’affiche aucune variable secrète');
    }
    for (const m of texte.matchAll(/\$\{\{\s*([^}]*?)\s*\}\}/g)) {
      assert.match(m[1], /^secrets\.(SUPERVISION_API_URL|SUPERVISION_JETON|SUPERVISION_CIBLES)$/, `expression interdite : ${m[1]}`);
    }
    // Un secret n'est lu que dans un bloc `env:` de la forme NOM: ${{ secrets.NOM }} (même nom des deux côtés).
    for (const l of texte.split('\n').filter((x) => /secrets\./.test(x))) {
      const m = /^\s+([A-Z_]+):\s*\$\{\{\s*secrets\.([A-Z_]+)\s*\}\}\s*$/.exec(l);
      assert.ok(m && m[1] === m[2] && SECRETS_ATTENDUS.includes(m[1]), `secret mal placé : ${l.trim()}`);
    }
  });

  test(`${f} : durée bornée, un seul passage à la fois par groupe`, () => {
    const delais = [...texte.matchAll(/^\s*timeout-minutes:\s*(\d+)\s*$/gm)].map((m) => Number(m[1]));
    const jobs = (texte.match(/^ {4}runs-on:/gm) ?? []).length;
    assert.equal(delais.length, jobs, 'chaque job a un timeout-minutes');
    assert.ok(delais.every((d) => d >= 1 && d <= 10), 'timeout-minutes court (10 au plus)');
    assert.match(texte, /^concurrency:\n {2}group: \S+\n {2}cancel-in-progress: (true|false)\n/m, 'groupe concurrency');
  });
}

test('supervision.yml : cron toutes les 60 minutes sur une minute non ronde, et workflow_dispatch', () => {
  const texte = sansCommentaires(lire('supervision.yml'));
  const crons = [...texte.matchAll(/^\s*- cron:\s*'([^']+)'\s*$/gm)].map((m) => m[1]);
  assert.equal(crons.length, 1, 'un seul horaire');
  const m = /^(\d{1,2}) \* \* \* \*$/.exec(crons[0]);
  assert.ok(m, `une fois par heure : « M * * * * » (lu : ${crons[0]})`);
  assert.ok(Number(m[1]) < 60 && Number(m[1]) % 5 !== 0, 'minute non ronde (ni 0, ni multiple de 5)');
  assert.match(texte, /^\s*workflow_dispatch:\s*$/m);
  assert.ok(!/^\s*workflow_dispatch:\s*\n\s+inputs:/m.test(texte), 'aucune saisie libre au déclenchement manuel');
});

test('verifier.yml : aucun horaire, aucun secret', () => {
  const texte = sansCommentaires(lire('verifier.yml'));
  assert.ok(!/schedule:|cron:/.test(texte));
  assert.ok(!/secrets\./.test(texte));
  assert.ok(!/^\s*environment:/m.test(texte));
});

test('supervision.yml : un seul pas lance la ronde, sa sortie est jetée, l’état global vient du code de sortie, le job est dans l’environnement des secrets', () => {
  const texte = sansCommentaires(lire('supervision.yml'));
  assert.match(texte, /^ {4}environment: supervision$/m);
  const blocs = blocsRun(texte);
  assert.equal(blocs.length, 1);
  const lignes = blocs[0].split('\n').map((l) => l.trim()).filter(Boolean);
  assert.deepEqual(lignes, [
    'if node scripts/ronde.mjs > /dev/null 2>&1; then',
    'echo "Ronde faite."',
    'else',
    'echo "Envoi échoué."',
    'exit 1',
    'fi',
  ]);
  assert.ok(!/autoriser-prive|delai-global|attente-ms/.test(texte), 'aucune option d’essai en production');
  // Les trois secrets, et eux seuls, dans l'environnement du pas qui lance la ronde.
  const noms = [...texte.matchAll(/^\s+([A-Z_]+):\s*\$\{\{\s*secrets\./gm)].map((x) => x[1]).sort();
  assert.deepEqual(noms, [...SECRETS_ATTENDUS].sort());
  // Et rien d'autre dans ce bloc `env:` qu'un réglage de Node : jamais une cible, une adresse ou un jeton écrits en clair.
  const toutes = texte.split('\n');
  const debut = toutes.findIndex((l) => /^\s+env:\s*$/.test(l));
  assert.ok(debut >= 0);
  const retrait = toutes[debut].search(/\S/);
  const entrees = [];
  for (let i = debut + 1; i < toutes.length && toutes[i].search(/\S/) > retrait; i += 1) entrees.push(toutes[i].trim());
  assert.deepEqual(entrees.filter((e) => !/^(SUPERVISION_API_URL|SUPERVISION_JETON|SUPERVISION_CIBLES): \$\{\{ secrets\.\1 \}\}$/.test(e)), ["NODE_NO_WARNINGS: '1'"]);
});

for (const f of fichiers) {
  test(`${f} : aucune adresse, aucun domaine, aucune IP écrits dans le workflow (hors commentaires)`, () => {
    const texte = sansCommentaires(lire(f));
    assert.ok(!/https?:\/\/|\b\d{1,3}(\.\d{1,3}){3}\b|\b[a-z0-9-]+\.(com|fr|net|org|io|dev|app|test|eu)\b/i.test(texte), 'une adresse ou un domaine est écrit dans le workflow');
  });
}

test('le dépôt ne contient aucun fichier de résultat ni de configuration de cibles', () => {
  const trouves = [];
  const parcourir = (dossier) => {
    for (const e of fs.readdirSync(dossier, { withFileTypes: true })) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      const p = path.join(dossier, e.name);
      if (e.isDirectory()) parcourir(p);
      else trouves.push(path.relative(RACINE, p));
    }
  };
  parcourir(RACINE);
  const permis = /^(\.github\/workflows\/[\w-]+\.yml|package\.json|README\.md|MANIFESTE\.sha256|scripts\/[\w./-]+\.mjs|test\/[\w./-]+\.mjs)$/;
  assert.deepEqual(trouves.filter((f) => !permis.test(f)), [], 'fichier inattendu (résultat, cible, secret ?)');
});
