/**
 * Génère `docs/plan/vectors/hidden-chars.json` depuis le code **réel** de l'app (`hasHiddenChars`) : plages de
 * points de code refusées (calculées en testant chacun des 0x110000 points de code) et chaînes d'exemple.
 *
 *   export PATH=$HOME/.bun/bin:$PATH
 *   SYNCO_APP=/chemin/vers/synco_app bun crates/synco-e2ee/tests/ts/gen-hidden-chars.ts
 *
 * Lecture seule de synco_app. Rejoué par `cargo test -p synco-e2ee --test hidden_chars`.
 */
import { writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const here = dirname(new URL(import.meta.url).pathname);
const app = resolve(process.env.SYNCO_APP ?? join(here, '../../../../../synco_app'));
const { hasHiddenChars } = await import(join(app, 'src/assets/utils/hiddenChars.ts'));

const ranges: Array<[number, number]> = [];
for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    if (!hasHiddenChars(String.fromCodePoint(cp))) continue;
    const last = ranges[ranges.length - 1];
    if (last && last[1] === cp - 1) last[1] = cp;
    else ranges.push([cp, cp]);
}

const samples = [
    'Bonjour', 'Bon\njour\ttab', 'Bon\rjour', 'Bon\u200bjour', 'Bon\u00adjour', 'Bon\u202ejour', 'Bonjour\u{e0041}',
    '\ufeffBonjour', 'Bonjour \u{1f44d}\ufe0f', 'Bonjour \u2764\ufe0e', 'a\u00a0b', 'a\u2003b', 'a\u2060b', 'a\u3164b',
    'a\u{e0100}b', 'a\u0085b', 'a\u2028b', 'Tête à tête \u2014 \u00ab ok \u00bb <@:u1>', '',
].map((text) => ({ text, hidden: hasHiddenChars(text) }));

const out = {
    description: 'PC111 : plages de points de code refusées par hasHiddenChars (synco_app, hiddenChars.ts) et exemples. Générés par crates/synco-e2ee/tests/ts/gen-hidden-chars.ts.',
    ranges,
    samples,
};
writeFileSync(join(here, '../../../../docs/plan/vectors/hidden-chars.json'), `${JSON.stringify(out, null, 2)}\n`);
console.log(`${ranges.length} plages, ${samples.length} exemples`);
