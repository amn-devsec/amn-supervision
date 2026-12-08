#!/usr/bin/env node
/**
 * MUTATIONS — des fuites VOLONTAIRES, pour prouver que les essais les voient.
 *
 * Pour chaque mutation : une copie jetable du dépôt (dans le dossier temporaire), une modification, puis `npm test` dans la copie.
 * Les essais doivent ÉCHOUER. Le dépôt lui-même n'est jamais modifié. Avant, les essais doivent passer sur la copie intacte.
 *
 *   npm run mutations
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RONDE = 'scripts/ronde.mjs';
const SUP = '.github/workflows/supervision.yml';
const PAS_RONDE = '      - name: Ronde de supervision\n';
const ETAPE_EN_PLUS = (corps) => `${corps}\n${PAS_RONDE}`;

const MUTATIONS = [
  { nom: 'console.log d’une cible (script)', fichier: RONDE, de: '  const releves = await controlerCibles(', vers: '  console.log(cibles[0].url);\n  const releves = await controlerCibles(' },
  { nom: 'le jeton écrit dans la sortie d’erreur', fichier: RONDE, de: '  verifierConfiguration();\n', vers: '  verifierConfiguration();\n  process.stderr.write(`${JETON}\\n`);\n' },
  { nom: 'le code HTTP de l’API écrit au refus', fichier: RONDE, de: '      if (r.status < 500 && r.status !== 429) return echec();', vers: '      if (r.status < 500 && r.status !== 429) { process.stderr.write(`HTTP ${r.status}\\n`); return echec(); }' },
  { nom: 'le message d’erreur brut écrit à l’attrape', fichier: RONDE, de: '} catch {\n  finir(false);\n}', vers: '} catch (err) {\n  process.stderr.write(`${err.message}\\n`);\n  finir(false);\n}' },
  { nom: 'le nombre de cibles écrit au succès', fichier: RONDE, de: '  if (enregistres === 0) echec();\n', vers: '  if (enregistres === 0) echec();\n  process.stdout.write(`${enregistres} relevés\\n`);\n' },
  { nom: 'le rejet non attrapé décrit', fichier: RONDE, de: "process.on('unhandledRejection', () => finir(false));", vers: "process.on('unhandledRejection', (e) => { process.stderr.write(String(e)); finir(false); });" },
  { nom: 'upload-artifact dans le workflow', fichier: SUP, de: PAS_RONDE, vers: ETAPE_EN_PLUS('      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2\n        with:\n          name: releves\n          path: releves.json') },
  { nom: 'écriture dans GITHUB_STEP_SUMMARY', fichier: SUP, de: '            echo "Ronde faite."', vers: '            echo "Ronde faite." >> "$GITHUB_STEP_SUMMARY"' },
  { nom: 'cache activé', fichier: SUP, de: '          node-version: 22\n', vers: '          node-version: 22\n          cache: npm\n' },
  { nom: 'permissions d’écriture', fichier: SUP, de: 'permissions:\n  contents: read\n', vers: 'permissions:\n  contents: write\n' },
  { nom: 'pull_request_target', fichier: SUP, de: '  workflow_dispatch:\n', vers: '  workflow_dispatch:\n  pull_request_target:\n' },
  { nom: 'action non épinglée par SHA', fichier: SUP, de: 'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0', vers: 'actions/setup-node@v4' },
  { nom: 'set -x', fichier: SUP, de: '        run: |\n          if node', vers: '        run: |\n          set -x\n          if node' },
  { nom: 'la sortie du script n’est plus jetée', fichier: SUP, de: 'node scripts/ronde.mjs > /dev/null 2>&1', vers: 'node scripts/ronde.mjs' },
  { nom: 'une cible écrite dans le workflow', fichier: SUP, de: "          NODE_NO_WARNINGS: '1'\n", vers: "          NODE_NO_WARNINGS: '1'\n          SUPERVISION_CIBLES: '[{\"id\":\"x\",\"url\":\"https://exemple.test\"}]'\n" },
  { nom: 'cron sur une minute ronde', fichier: SUP, de: "'23 * * * *'", vers: "'0 * * * *'" },
  { nom: 'plus de timeout-minutes', fichier: SUP, de: '    timeout-minutes: 5\n', vers: '' },
];

function copier(de, vers) {
  fs.cpSync(de, vers, { recursive: true, filter: (s) => !/[\\/](\.git|node_modules)([\\/]|$)/.test(s) });
}
const essais = (dossier) => spawnSync(process.execPath, ['--test', 'test/*.test.mjs'], { cwd: dossier, encoding: 'utf8', env: { PATH: process.env.PATH }, timeout: 180_000 });

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mutations-'));
let mal = 0;
try {
  const base = path.join(tmp, 'base');
  copier(RACINE, base);
  const r0 = essais(base);
  console.log(`${r0.status === 0 ? 'ok  ' : 'ECHEC'} copie intacte : les essais passent`);
  if (r0.status !== 0) { console.log(r0.stdout.slice(-2000)); process.exit(1); }

  for (const [i, m] of MUTATIONS.entries()) {
    const dossier = path.join(tmp, `m${i}`);
    copier(RACINE, dossier);
    const fichier = path.join(dossier, m.fichier);
    const avant = fs.readFileSync(fichier, 'utf8');
    if (avant.split(m.de).length !== 2) { console.log(`ECHEC « ${m.nom} » : le point d’insertion n’existe pas exactement une fois`); mal += 1; continue; }
    fs.writeFileSync(fichier, avant.replace(m.de, () => m.vers));
    const r = essais(dossier);
    const echoue = r.status !== 0;
    const noms = [...r.stdout.matchAll(/^not ok \d+ - (.+)$/gm)].map((x) => x[1]).slice(0, 2);
    console.log(`${echoue ? 'ok  ' : 'ECHEC'} mutation « ${m.nom} » ${echoue ? `→ les essais échouent (${noms.join(' | ').slice(0, 110)})` : '→ LES ESSAIS PASSENT : fuite non vue'}`);
    if (!echoue) mal += 1;
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(mal === 0 ? `\n${MUTATIONS.length}/${MUTATIONS.length} mutations détectées.` : `\n${mal} mutation(s) non détectée(s).`);
process.exit(mal === 0 ? 0 : 1);
