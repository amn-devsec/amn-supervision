/**
 * CERTIFICAT TLS — une poignée de main, rien d'envoyé.
 *
 * `rejectUnauthorized: false` est voulu : un certificat expiré ou auto-signé doit pouvoir être LU pour être signalé.
 * La socket est fermée dès que le certificat est lu ; aucune donnée n'y circule. La validité de la chaîne est relevée
 * à part (`chaineValide`), contre les autorités de confiance de Node (plus `NODE_EXTRA_CA_CERTS` s'il est posé).
 */
import tls from 'node:tls';
import { creerLookup, verifierHoteLitteral, classerErreur } from './reseau.mjs';

/** Seuils d'alerte, en jours : J-30 (à prévoir), J-7 (urgent), 0 (expiré). */
export const SEUILS_TLS = { avertissement: 30, urgent: 7 };

/** `null` tant que tout va bien ; sinon le palier atteint. */
export function paliersTls(joursRestants) {
  if (joursRestants === null || joursRestants === undefined) return null;
  if (joursRestants <= 0) return 'expire';
  if (joursRestants <= SEUILS_TLS.urgent) return 'J-7';
  if (joursRestants <= SEUILS_TLS.avertissement) return 'J-30';
  return null;
}

export function controleTls(hote, opts = {}) {
  const { port = 443, delaiMs = 10_000, autoriserPrive = false, maintenant = () => Date.now() } = opts;
  return new Promise((resolve) => {
    let fini = false;
    let socket;
    const terminer = (valeur) => {
      if (fini) return;
      fini = true;
      clearTimeout(minuteur);
      try {
        socket?.destroy();
      } catch {
        /* déjà fermée */
      }
      resolve(valeur);
    };
    const minuteur = setTimeout(() => terminer({ ok: false, erreur: { code: 'delai_depasse', message: 'Délai dépassé pendant la poignée de main TLS.' } }), delaiMs);
    try {
      verifierHoteLitteral(hote, { autoriserPrive });
      if (port !== 443 && !autoriserPrive) throw Object.assign(new Error('Cible refusée : seul le port 443 est contrôlé.'), { code: 'CIBLE_PRIVEE' });
    } catch (err) {
      return terminer({ ok: false, erreur: classerErreur(err) });
    }
    const nu = hote.replace(/^\[|\]$/g, '');
    socket = tls.connect(
      { host: nu, port, servername: /^[\d.]+$|:/.test(nu) ? undefined : nu, rejectUnauthorized: false, lookup: creerLookup({ autoriserPrive }) },
      () => {
        const cert = socket.getPeerCertificate();
        if (!cert || !cert.valid_to) return terminer({ ok: false, erreur: { code: 'sans_certificat', message: 'Aucun certificat présenté.' } });
        const fin = new Date(cert.valid_to);
        const debut = new Date(cert.valid_from);
        if (Number.isNaN(fin.getTime())) return terminer({ ok: false, erreur: { code: 'certificat_illisible', message: 'Date de fin illisible.' } });
        const joursRestants = Math.ceil((fin.getTime() - maintenant()) / 86_400_000);
        terminer({
          ok: true,
          emetteur: (cert.issuer?.O || cert.issuer?.CN || null)?.toString().slice(0, 200) ?? null,
          sujet: (cert.subject?.CN || null)?.toString().slice(0, 200) ?? null,
          valideDu: Number.isNaN(debut.getTime()) ? null : debut.toISOString(),
          valideJusqua: fin.toISOString(),
          joursRestants,
          palier: paliersTls(joursRestants),
          chaineValide: socket.authorized === true,
          erreurChaine: socket.authorized ? null : String(socket.authorizationError || 'chaîne non vérifiée').slice(0, 120),
          protocole: socket.getProtocol() || null,
          erreur: null,
        });
      },
    );
    socket.on('error', (err) => terminer({ ok: false, erreur: classerErreur(err) }));
  });
}
