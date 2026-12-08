/**
 * LA COUCHE RÉSEAU DU MOTEUR DE SUPERVISION — une seule règle : on ne frappe que des adresses PUBLIQUES.
 *
 * Le moteur est lancé avec une adresse qu'un humain a saisie (un site à surveiller). Sans garde, il deviendrait un
 * moyen de faire sonder le réseau interne du poste, de GitHub ou du serveur par quelqu'un qui contrôle la cible
 * (SSRF). La résolution du nom est donc faite ICI, les adresses sont vérifiées, et c'est l'adresse vérifiée que la
 * connexion utilise (le nom n'est pas résolu une seconde fois : pas de « DNS rebinding » entre le contrôle et l'usage).
 *
 * `autoriserPrive` n'existe que pour les essais sur des serveurs factices en 127.0.0.1. Aucun chemin de production
 * ne le pose.
 */
import dns from 'node:dns';
import net from 'node:net';

/** Vrai pour une adresse IPv4 ou IPv6 routable sur l'Internet public. */
export function estAdressePublique(ip) {
  const v = net.isIP(ip);
  if (v === 4) return ipv4Publique(ip);
  if (v === 6) return ipv6Publique(ip);
  return false;
}

function ipv4Publique(ip) {
  const [a, b, c] = ip.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false; // lien local, dont les métadonnées des hébergeurs
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 88 && c === 99) return false; // 6to4 relay anycast (réservé)
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224) return false; // multicast, réservé, diffusion
  return true;
}

/** Les 16 octets d'une adresse IPv6 (formes « :: » et « a.b.c.d » finales comprises), ou null si elle est illisible. */
export function octetsIpv6(ip) {
  let s = String(ip).toLowerCase().replace(/%.*$/, '');
  const quad = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (quad) {
    const q = quad.slice(1).map(Number);
    if (q.some((n) => n > 255)) return null;
    s = s.slice(0, quad.index) + ((q[0] << 8) | q[1]).toString(16) + ':' + ((q[2] << 8) | q[3]).toString(16);
  }
  const moities = s.split('::');
  if (moities.length > 2) return null;
  const groupes = (t) => (t === '' ? [] : t.split(':'));
  const tete = groupes(moities[0]);
  const queue = moities.length === 2 ? groupes(moities[1]) : [];
  const manque = 8 - tete.length - queue.length;
  if (moities.length === 1 ? tete.length !== 8 : manque < 1) return null;
  const tous = moities.length === 1 ? tete : [...tete, ...Array(manque).fill('0'), ...queue];
  const octets = [];
  for (const g of tous) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    const n = parseInt(g, 16);
    octets.push(n >> 8, n & 0xff);
  }
  return octets;
}

/**
 * IPv6 : seulement l'unicast global (2000::/3), et toute adresse qui CACHE une IPv4 est ramenée à cette IPv4 avant le filtre.
 * Sont donc refusées : `::`, `::1`, les adresses compatibles IPv4 (`::a.b.c.d`), le privé (fc00::/7), le lien local, le multicast,
 * Teredo et la documentation. Sont ramenées à leur IPv4 : les mappées (`::ffff:7f00:1` = 127.0.0.1) et NAT64 (`64:ff9b::/96`) ;
 * `64:ff9b:1::/48` (NAT64 local) et 6to4 (`2002::/16`) sont refusées tout net, personne n'y héberge un site public à surveiller.
 */
function ipv6Publique(ip) {
  const o = octetsIpv6(ip);
  if (!o) return false;
  const v4 = (i) => `${o[i]}.${o[i + 1]}.${o[i + 2]}.${o[i + 3]}`;
  const zeros = (de, a) => o.slice(de, a).every((x) => x === 0);
  if (zeros(0, 10) && o[10] === 0xff && o[11] === 0xff) return ipv4Publique(v4(12)); // ::ffff:0:0/96 (mappée)
  if (zeros(0, 12)) return false; // ::/96 : « non spécifiée », « boucle », « compatible IPv4 »
  if (o[0] === 0x00 && o[1] === 0x64 && o[2] === 0xff && o[3] === 0x9b) { // 64:ff9b::/32
    return zeros(4, 12) ? ipv4Publique(v4(12)) : false; // /96 : l'IPv4 qu'elle cache ; le reste (64:ff9b:1::/48 …) : non
  }
  if ((o[0] & 0xe0) !== 0x20) return false; // tout ce qui n'est pas 2000::/3 : privé, lien local, multicast, réservé
  if (o[0] === 0x20 && o[1] === 0x02) return false; // 6to4
  if (o[0] === 0x20 && o[1] === 0x01) {
    if (o[2] === 0x00 && o[3] === 0x00) return false; // 2001::/32 Teredo
    if (o[2] === 0x0d && o[3] === 0xb8) return false; // 2001:db8::/32 documentation
    if (o[2] === 0x00 && o[3] <= 0x2f) return false; // 2001:0000::/23 réservé à l'IETF (benchmarking, ORCHID …)
  }
  if (o[0] === 0x3f && o[1] === 0xff && (o[2] & 0xf0) === 0) return false; // 3fff::/20 documentation (RFC 9637)

  return true;
}

/** Le port est-il celui d'un site web ordinaire ? Un port explicite (autre que 80/443, que l'URL fait disparaître) est refusé. */
export function verifierPort(url, { autoriserPrive = false } = {}) {
  if (autoriserPrive || url.port === '') return;
  const e = new Error('Cible refusée : seuls les ports web ordinaires (80 et 443) sont contrôlés.');
  e.code = 'CIBLE_PRIVEE';
  throw e;
}

/**
 * Une fonction `lookup` pour `http.request`, `https.request` et `tls.connect` : elle résout, filtre, et rend les adresses
 * retenues. Une cible qui ne résout que vers des adresses privées est REFUSÉE, avec un code stable (`CIBLE_PRIVEE`).
 */
export function creerLookup({ autoriserPrive = false } = {}) {
  return function lookup(hostname, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'object' && options ? options : {};
    dns.lookup(hostname, { all: true, family: opts.family || 0, verbatim: true }, (err, adresses) => {
      if (err) return cb(err);
      const retenues = autoriserPrive ? adresses : adresses.filter((a) => estAdressePublique(a.address));
      if (retenues.length === 0) {
        const e = new Error(`Cible refusée : ${hostname} ne résout que vers des adresses non publiques.`);
        e.code = 'CIBLE_PRIVEE';
        return cb(e);
      }
      if (opts.all) return cb(null, retenues);
      return cb(null, retenues[0].address, retenues[0].family);
    });
  };
}

/** Refuse tout de suite une adresse littérale non publique (le `lookup` n'est pas appelé pour une IP littérale). */
export function verifierHoteLitteral(hote, { autoriserPrive = false } = {}) {
  const nu = hote.replace(/^\[|\]$/g, '');
  if (net.isIP(nu) && !autoriserPrive && !estAdressePublique(nu)) {
    const e = new Error(`Cible refusée : ${nu} n'est pas une adresse publique.`);
    e.code = 'CIBLE_PRIVEE';
    throw e;
  }
}

/** Classe une erreur Node en code stable, lisible et sans détail interne. */
export function classerErreur(err) {
  const code = err?.code || '';
  if (code === 'CIBLE_PRIVEE') return { code: 'cible_refusee', message: err.message };
  if (code === 'ECONNREFUSED') return { code: 'connexion_refusee', message: 'Connexion refusée par le serveur.' };
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return { code: 'dns_introuvable', message: 'Nom de domaine introuvable.' };
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT' || code === 'DELAI') return { code: 'delai_depasse', message: 'Délai dépassé.' };
  if (code === 'ECONNRESET' || code === 'EPIPE') return { code: 'connexion_coupee', message: 'Connexion coupée par le serveur.' };
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return { code: 'injoignable', message: 'Serveur injoignable.' };
  if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|ERR_TLS/.test(code) || /certificate/i.test(err?.message || '')) {
    return { code: 'certificat_invalide', message: `Certificat refusé (${code || 'TLS'}).` };
  }
  return { code: 'erreur_reseau', message: `Erreur réseau (${code || 'inconnue'}).` };
}
