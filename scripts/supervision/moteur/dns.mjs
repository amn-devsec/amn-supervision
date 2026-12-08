/**
 * DNS — A, AAAA, CNAME, MX, NS, TXT, et ce qui a changé depuis le dernier relevé.
 *
 * Ce sont de simples requêtes de résolution, celles que n'importe quel visiteur déclenche. Aucun transfert de zone, aucune
 * énumération de sous-domaines, aucune devinette de noms.
 *
 * A, AAAA et CNAME se lisent sur le nom surveillé ; MX, NS et TXT sur le domaine d'enregistrement (le nom sans `www.`).
 * `serveurs` (liste `ip` ou `ip:port`) remplace le résolveur du système : pour imposer un résolveur public, ou, dans les
 * essais, un serveur DNS factice. `resolveur` (objet à la manière de `dns.promises.Resolver`) sert aux tests unitaires.
 */
import dns from 'node:dns';
import crypto from 'node:crypto';
import net from 'node:net';

export const TYPES_DNS = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];
const SUR_APEX = new Set(['MX', 'NS', 'TXT']);
const ABSENCE = new Set(['ENODATA', 'ENOTFOUND', 'NODATA', 'NXDOMAIN']);

export function domaineApex(hote) {
  return hote.replace(/^www\./i, '').toLowerCase();
}

function creerResolveur({ serveurs, delaiMs }) {
  const r = new dns.promises.Resolver({ timeout: Math.max(500, Math.floor(delaiMs / 2)), tries: 2 });
  if (serveurs?.length) r.setServers(serveurs);
  return r;
}

async function lire(resolveur, type, nom) {
  switch (type) {
    case 'A': return (await resolveur.resolve4(nom));
    case 'AAAA': return (await resolveur.resolve6(nom));
    case 'CNAME': return (await resolveur.resolveCname(nom));
    case 'MX': return (await resolveur.resolveMx(nom)).map((m) => `${m.priority} ${m.exchange}`);
    case 'NS': return (await resolveur.resolveNs(nom));
    case 'TXT': return (await resolveur.resolveTxt(nom)).map((morceaux) => morceaux.join(''));
    default: return [];
  }
}

const normaliser = (type, valeurs) => {
  const propres = valeurs.map((v) => String(v).trim()).filter(Boolean).map((v) => (type === 'TXT' ? v.slice(0, 500) : v.replace(/\.$/, '').toLowerCase()));
  return [...new Set(propres)].sort();
};

export async function controleDns(hote, opts = {}) {
  const { serveurs = null, resolveur = null, delaiMs = 6000 } = opts;
  const nu = hote.replace(/^\[|\]$/g, '');
  if (net.isIP(nu)) return { ok: false, domaine: nu, enregistrements: {}, erreurs: {}, erreur: { code: 'adresse_ip', message: 'Une adresse IP n’a pas de DNS à surveiller.' } };
  const r = resolveur ?? creerResolveur({ serveurs, delaiMs });
  const apex = domaineApex(nu);
  const enregistrements = {};
  const erreurs = {};
  await Promise.all(
    TYPES_DNS.map(async (type) => {
      const nom = SUR_APEX.has(type) ? apex : nu;
      try {
        enregistrements[type] = normaliser(type, await lire(r, type, nom));
      } catch (err) {
        if (ABSENCE.has(err?.code)) enregistrements[type] = [];
        else erreurs[type] = String(err?.code || 'ERREUR').slice(0, 30);
      }
    }),
  );
  const lus = Object.keys(enregistrements).length;
  const ordonne = Object.fromEntries(TYPES_DNS.filter((t) => t in enregistrements).map((t) => [t, enregistrements[t]]));
  return {
    ok: lus > 0,
    domaine: apex,
    enregistrements: ordonne,
    erreurs,
    empreinte: crypto.createHash('sha256').update(JSON.stringify(ordonne)).digest('hex').slice(0, 16),
    erreur: lus > 0 ? null : { code: 'dns_indisponible', message: 'Aucune réponse DNS exploitable.' },
  };
}

/**
 * Compare deux relevés DNS. Un type absent ou en erreur d'un côté n'est PAS comparé : un résolveur qui n'a pas répondu
 * ne doit jamais passer pour « tous les enregistrements ont disparu ».
 */
export function comparerDns(precedent, courant) {
  if (!precedent?.enregistrements || !courant?.enregistrements) return { reference: false, change: false, differences: [] };
  const differences = [];
  for (const type of TYPES_DNS) {
    const avant = precedent.enregistrements[type];
    const apres = courant.enregistrements[type];
    if (!Array.isArray(avant) || !Array.isArray(apres)) continue;
    const ajoutes = apres.filter((v) => !avant.includes(v));
    const retires = avant.filter((v) => !apres.includes(v));
    if (ajoutes.length || retires.length) differences.push({ type, ajoutes: ajoutes.slice(0, 10), retires: retires.slice(0, 10) });
  }
  return { reference: true, change: differences.length > 0, differences };
}
