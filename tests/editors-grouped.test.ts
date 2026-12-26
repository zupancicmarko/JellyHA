import { describe, it, expect } from 'vitest';
import { JellyHALibraryEditor } from '../src/editors/jellyha-library-editor';
import { JellyHANowPlayingEditor } from '../src/editors/jellyha-now-playing-editor';

function flattenTemplate(tpl: any): string {
  if (!tpl) return '';
  if (typeof tpl === 'string' || typeof tpl === 'number') return String(tpl);
  if (Array.isArray(tpl)) return tpl.map(flattenTemplate).join('');
  if (tpl.strings && tpl.values) {
    let out = '';
    for (let i = 0; i < tpl.strings.length; i++) {
      out += tpl.strings[i];
      if (i < tpl.values.length) {
        out += flattenTemplate(tpl.values[i]);
      }
    }
    return out;
  }
  return '';
}

describe('Grouped native HA card editors', () => {
  it('Library editor renders 3 outlined ha-expansion-panel sections with live summaries', () => {
    const el = new JellyHALibraryEditor() as any;
    el.hass = {
      language: 'en',
      locale: { language: 'en' },
      states: {
        'sensor.jellyha_library': {
          attributes: { integration: 'jellyha', friendly_name: 'JellyHA Library' },
        },
      },
    };
    el.setConfig({
      type: 'custom:jellyha-library-card',
      entity: 'sensor.jellyha_library',
      layout: 'grid',
      media_type: 'movies',
      items_per_page: 10,
      show_roulette: true,
    });

    const rendered = flattenTemplate(el.render());
    const panelMatches = rendered.match(/<ha-expansion-panel outlined>/g) || [];
    expect(panelMatches.length).toBe(3);
    expect(rendered).toContain('10/page');
    expect(rendered).toContain('Roulette');
    expect(rendered).toContain('mdi:filter-variant');
    expect(rendered).toContain('mdi:palette');
    expect(rendered).toContain('mdi:gesture-tap');
  });

  it('Now Playing editor renders 4 outlined ha-expansion-panel sections with live summaries', () => {
    const el = new JellyHANowPlayingEditor() as any;
    el.hass = {
      language: 'en',
      locale: { language: 'en' },
      states: {
        'media_player.jellyha_alice': { attributes: { friendly_name: 'Alice' } },
      },
    };
    el.setConfig({
      type: 'custom:jellyha-now-playing-card',
      entity: 'media_player.jellyha_alice',
      playing_display_mode: 'full_art',
      idle_backdrop_cycle: true,
      idle_content_source: 'recent',
      idle_cycle_interval: 30,
    });

    const rendered = flattenTemplate(el.render());
    const panelMatches = rendered.match(/<ha-expansion-panel outlined>/g) || [];
    expect(panelMatches.length).toBe(4);
    expect(rendered).toContain('recent');
    expect(rendered).toContain('30s');
    expect(rendered).toContain('mdi:palette');
    expect(rendered).toContain('mdi:remote');
    expect(rendered).toContain('mdi:image-multiple');
    expect(rendered).toContain('mdi:dice-multiple');
    expect(rendered).toContain('Movie Roulette');
  });
});
