// Essai seulement : provoque, en pleine ronde, une exception ou un rejet non attrapés dont le texte contient une cible et un jeton.
const texte = process.env.ESSAI_TEXTE ?? 'texte';
if (process.env.ESSAI_DEFAILLANCE === 'exception') setTimeout(() => { throw new Error(texte); }, 300);
if (process.env.ESSAI_DEFAILLANCE === 'rejet') setTimeout(() => { Promise.reject(new Error(texte)); }, 300);
