/**
 * L'ÉVALUATION — du relevé brut à un état (vert, orange, rouge) et à des alertes lisibles.
 *
 * Fonction PURE : mêmes entrées, mêmes sorties, aucune requête. C'est ce qui permet de la rejouer côté serveur sur un
 * relevé reçu de GitHub Actions sans faire confiance à l'évaluation du client.
 *
 *   rouge  : au moins une alerte critique   — site en échec, certificat expiré, expirant sous 7 jours ou invalide.
 *   orange : au moins une alerte d'attention — certificat sous 30 jours, en-tête de sécurité manquant, DNS modifié, lenteur.
 *   vert   : rien à signaler.
 */
import { analyserEntetes } from './entetes.mjs';
import { comparerDns } from './dns.mjs';

export const SEUIL_LENT_MS = 3000;

export function evaluer(controles, precedent = null, opts = {}) {
  const { seuilLentMs = SEUIL_LENT_MS } = opts;
  const alertes = [];
  const ajouter = (code, niveau, message) => alertes.push({ code, niveau, message });

  const h = controles.http;
  if (h) {
    if (!h.ok) {
      ajouter('indisponible', 'critique', h.erreur ? `Site injoignable : ${h.erreur.message}` : `Le site répond avec le code ${h.status}.`);
    } else if (typeof h.tempsMs === 'number' && h.tempsMs > seuilLentMs) {
      ajouter('lent', 'attention', `Réponse lente : ${h.tempsMs} ms.`);
    }
  }

  const t = controles.tls;
  if (t) {
    if (!t.ok) {
      ajouter('tls_injoignable', 'attention', `Certificat illisible : ${t.erreur?.message ?? 'erreur inconnue'}`);
    } else {
      if (t.palier === 'expire') ajouter('tls_expire', 'critique', 'Le certificat TLS est expiré.');
      else if (t.palier === 'J-7') ajouter('tls_j7', 'critique', `Le certificat TLS expire dans ${t.joursRestants} jour(s) (seuil J-7).`);
      else if (t.palier === 'J-30') ajouter('tls_j30', 'attention', `Le certificat TLS expire dans ${t.joursRestants} jour(s) (seuil J-30).`);
      if (t.chaineValide === false) ajouter('tls_invalide', 'critique', `Certificat non reconnu : ${t.erreurChaine ?? 'chaîne non vérifiée'}.`);
    }
  }

  // Les en-têtes se lisent sur la réponse : sans réponse, il n'y a rien à analyser (et rien à reprocher).
  let entetes = null;
  if (h && h.status) {
    entetes = analyserEntetes(h.entetes, { https: (h.urlFinale || '').startsWith('https:') });
    if (entetes.manquants.length) ajouter('entete_manquant', 'attention', `En-tête(s) de sécurité manquant(s) : ${entetes.manquants.join(', ')}.`);
    if (entetes.faibles.length) ajouter('entete_faible', 'attention', `En-tête(s) de sécurité insuffisant(s) : ${entetes.faibles.join(', ')}.`);
  }

  let dns = null;
  const d = controles.dns;
  if (d) {
    if (!d.ok) {
      ajouter('dns_indisponible', 'attention', `DNS illisible : ${d.erreur?.message ?? 'erreur inconnue'}`);
    } else {
      dns = comparerDns(precedent?.controles?.dns ?? null, d);
      if (dns.change) {
        const types = dns.differences.map((x) => x.type).join(', ');
        ajouter('dns_change', 'attention', `Enregistrements DNS modifiés depuis le dernier relevé : ${types}.`);
      }
    }
  }

  const etat = alertes.some((a) => a.niveau === 'critique') ? 'rouge' : alertes.length ? 'orange' : 'vert';
  return { etat, alertes, entetes, dns };
}
