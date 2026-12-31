/** Run without npm dependencies: node --test tests/test_server_brand.mjs (Node 24+). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { resolveServerBrand, serverBrandText } from '../src/shared/server-brand.ts';
import { localize } from '../src/shared/localize.ts';

const bundle = readFileSync(new URL('../custom_components/jellyha/www/jellyha-cards.js', import.meta.url), 'utf8');
const helperEnd = bundle.startsWith('// Server branding helper (mirrors src/shared/server-brand.ts).')
    ? bundle.indexOf('if (typeof window < "u")') : -1;
// The distributed fallback is checked in this branch. A normal Vite build
// no longer has the standalone preamble, so then only the source is tested.
const built = helperEnd > 0
    ? runInNewContext(bundle.slice(0, helperEnd) + '\n({ resolveServerBrand, serverBrandText });')
    : null;

const entity = (entry, brand, extra = {}) => ({
    attributes: { config_entry_id: entry, server_type: brand, ...extra },
});
const states = {
    'sensor.jellyha_emby_library': entity('emby-entry', 'emby'),
    'media_player.jellyha_emby_tv': entity('emby-entry', 'emby'),
    'sensor.jellyha_jellyfin_library': entity('jf-entry', 'jellyfin'),
    'media_player.jellyha_jellyfin_tv': entity('jf-entry', 'jellyfin'),
    'media_player.cast': { attributes: { media_content_id: '/api/jellyha/stream/emby-entry/Videos/123' } },
    'media_player.generic': { attributes: {} },
    'sensor.jellyha_legacy': entity('legacy-entry', undefined),
};
const hass = { states };

for (const [label, implementation] of [
    ['TypeScript source', { resolveServerBrand, serverBrandText }],
    ...(built ? [['distributed JS', built]] : []),
]) {
    const brand = implementation.resolveServerBrand;
    const text = implementation.serverBrandText;
    test(label + ': two servers are labelled independently, regardless of entity order', () => {
        assert.equal(brand(hass, 'sensor.jellyha_emby_library'), 'Emby');
        assert.equal(brand(hass, 'sensor.jellyha_jellyfin_library'), 'Jellyfin');
        assert.equal(brand(hass, 'media_player.jellyha_emby_tv'), 'Emby');
        assert.equal(brand(hass, 'media_player.jellyha_jellyfin_tv'), 'Jellyfin');
    });
    test(label + ': an explicit item cannot inherit the wrong server label', () => {
        assert.equal(brand(hass, 'sensor.jellyha_jellyfin_library', { server_type: 'emby' }), 'Emby');
        assert.equal(brand(hass, 'sensor.jellyha_emby_library', { config_entry_id: 'jf-entry' }), 'Jellyfin');
        assert.equal(brand(hass, 'sensor.jellyha_jellyfin_library', { config_entry_id: 'emby-entry' }), 'Emby');
    });
    test(label + ': legacy entries default to Jellyfin', () => {
        assert.equal(brand(hass, 'sensor.jellyha_legacy'), 'Jellyfin');
        assert.equal(brand(undefined), 'Jellyfin');
    });
    test(label + ': cast proxy identifies Emby; generic card can select a fallback client', () => {
        assert.equal(brand(hass, 'media_player.cast'), 'Emby');
        assert.equal(brand(hass, 'media_player.generic', undefined, 'media_player.jellyha_emby_tv'), 'Emby');
        assert.equal(brand(hass, 'media_player.generic'), 'Jellyfin');
    });
    test(label + ': single-server-only installation can label generic media players', () => {
        const embyOnly = { states: { 'sensor.emby': entity('id', 'emby'), 'media_player.generic': { attributes: {} } } };
        assert.equal(brand(embyOnly, 'media_player.generic'), 'Emby');
    });
    test(label + ': localized German labels change only the product name', () => {
        const de = localize('de', 'editor.action_jellyfin');
        assert.equal(text(de, hass, 'sensor.jellyha_emby_library'), 'In Emby öffnen');
        assert.equal(text(de, hass, 'sensor.jellyha_jellyfin_library'), 'In Jellyfin öffnen');
        assert.equal(text(localize('de', 'editor.show_client'), hass, 'media_player.jellyha_emby_tv'), 'Emby-Client anzeigen');
        assert.equal(text('JellyHA', hass, 'sensor.jellyha_emby_library'), 'JellyHA');
    });
}
