import { describe, it, expect, vi } from 'vitest';
import { nothing } from 'lit';
import {
    JellyHAMiniPlayerCard,
    resolveActiveMiniPlayer,
    computeMiniPlayerProgress,
} from '../src/cards/jellyha-mini-player-card';
import { HomeAssistant, JellyHAMiniPlayerCardConfig } from '../src/shared/types';

function makeHass(states: Record<string, any> = {}, callService = vi.fn().mockResolvedValue(undefined)): HomeAssistant {
    return {
        language: 'en',
        locale: { language: 'en' },
        states,
        callService,
        callWS: vi.fn(),
    } as unknown as HomeAssistant;
}

describe('JellyHA Floating Mini-Player Card', () => {
    it('prefers playing over paused when auto-detecting JellyHA players', () => {
        const hass = makeHass({
            'media_player.jellyha_library_browser': {
                entity_id: 'media_player.jellyha_library_browser',
                state: 'playing',
                attributes: {},
            },
            'media_player.jellyha_user_alice': {
                entity_id: 'media_player.jellyha_user_alice',
                state: 'paused',
                attributes: { title: 'Dune' },
            },
            'media_player.jellyha_user_marko': {
                entity_id: 'media_player.jellyha_user_marko',
                state: 'playing',
                attributes: { title: 'Severance' },
            },
        });

        const active = resolveActiveMiniPlayer(hass, {
            type: 'custom:jellyha-mini-player-card',
        });
        expect(active?.entity_id).toBe('media_player.jellyha_user_marko');
    });

    it('computes progress from progress_percent or media_position/media_duration', () => {
        expect(
            computeMiniPlayerProgress({
                entity_id: 'media_player.jellyha_user_marko',
                state: 'playing',
                attributes: { progress_percent: 62 },
            } as any)
        ).toBe(62);

        expect(
            computeMiniPlayerProgress({
                entity_id: 'media_player.jellyha_user_marko',
                state: 'playing',
                attributes: { media_position: 30, media_duration: 120 },
            } as any)
        ).toBe(25);
    });

    it('renders nothing in-flow when floating and not in edit mode (0px footprint)', () => {
        const card = new JellyHAMiniPlayerCard();
        card.setConfig({
            type: 'custom:jellyha-mini-player-card',
            floating: true,
        } as JellyHAMiniPlayerCardConfig);
        card.hass = makeHass({});

        expect((card as any).render()).toBe(nothing);
        expect(card.getCardSize()).toBe(0);
    });

    it('renders inline bar with play/pause, stop, and skip segment actions', async () => {
        const callService = vi.fn().mockResolvedValue(undefined);
        const stateObj = {
            entity_id: 'media_player.jellyha_user_marko',
            state: 'playing',
            attributes: {
                title: 'Severance',
                series_title: 'Severance',
                season: 2,
                episode: 3,
                device_name: 'Living Room TV',
                progress_percent: 40,
                media_segment_type: 'Intro',
                poster_dominant_rgb: [220, 120, 40],
            },
        };
        const card = new JellyHAMiniPlayerCard();
        card.setConfig({
            type: 'custom:jellyha-mini-player-card',
            entity: stateObj.entity_id,
            floating: false,
        } as JellyHAMiniPlayerCardConfig);
        card.hass = makeHass({ [stateObj.entity_id]: stateObj }, callService);

        const rendered = JSON.stringify((card as any).render());
        expect(rendered).toContain('Severance');
        expect(rendered).toContain('S02E03');
        expect(rendered).toContain('Living Room TV');
        expect(rendered).toContain('Skip ');
        expect(rendered).toContain('Intro');

        const stopProp = vi.fn();
        await (card as any)._togglePlayPause({ stopPropagation: stopProp } as unknown as Event, stateObj);
        expect(callService).toHaveBeenCalledWith('media_player', 'media_pause', {
            entity_id: stateObj.entity_id,
        });

        await (card as any)._skipSegment({ stopPropagation: stopProp } as unknown as Event, stateObj);
        expect(callService).toHaveBeenCalledWith('jellyha', 'skip_segment', {
            entity_id: stateObj.entity_id,
        });
    });

    it('renders customizable subtitle_items in the exact configured order', () => {
        const stateObj = {
            entity_id: 'media_player.jellyha_user_marko',
            state: 'playing',
            attributes: {
                title: 'Dune',
                year: 2024,
                community_rating: 8.8,
                genres: ['Sci-Fi', 'Adventure', 'Drama'],
                runtime_minutes: 166,
                user_name: 'marko',
                device_name: 'Living Room TV',
                client: 'Moonfin',
                media_type: 'Movie',
            },
        } as any;

        const card = new JellyHAMiniPlayerCard();
        card.setConfig({
            type: 'custom:jellyha-mini-player-card',
            entity: stateObj.entity_id,
            floating: false,
            subtitle_items: ['rating', 'genres', 'user', 'year'],
        } as JellyHAMiniPlayerCardConfig);
        card.hass = makeHass({ [stateObj.entity_id]: stateObj });

        expect((card as any)._getSubtitle(stateObj)).toBe('★ 8.8 · Sci-Fi, Adventure · marko · 2024');
    });
});
