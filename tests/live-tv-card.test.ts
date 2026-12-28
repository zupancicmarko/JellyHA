import { describe, it, expect, vi } from 'vitest';
import {
    JellyHALiveTvCard,
    computeProgramProgress,
} from '../src/cards/jellyha-live-tv-card';
import { HomeAssistant, JellyHALiveTvCardConfig } from '../src/shared/types';

describe('JellyHA Live TV EPG Card', () => {
    it('computes program progress percentage and remaining minutes accurately', () => {
        const start = Date.UTC(2026, 11, 28, 10, 0, 0);
        const end = Date.UTC(2026, 11, 28, 11, 0, 0);
        const now = Date.UTC(2026, 11, 28, 10, 30, 0);

        const res = computeProgramProgress(
            {
                name: 'News',
                start_date: new Date(start).toISOString(),
                end_date: new Date(end).toISOString(),
            },
            now
        );

        expect(res).toEqual({ percent: 50, remainingMinutes: 30 });
        expect(computeProgramProgress(null, now)).toBeNull();
    });

    it('renders On Now, Up Next, progress bar, and filters by EPG and search', () => {
        const card = new JellyHALiveTvCard();
        card.setConfig({
            type: 'custom:jellyha-live-tv-card',
            title: 'Live TV',
            show_next: true,
            show_progress: true,
            show_search: true,
        } as JellyHALiveTvCardConfig);

        card.hass = {
            language: 'en',
            locale: { language: 'en' },
            states: {},
            callWS: vi.fn(),
            callService: vi.fn(),
        } as unknown as HomeAssistant;

        const now = Date.now();
        (card as any)._nowMs = now;
        (card as any)._channels = [
            {
                id: 'ch_1',
                name: 'TV SLO 1',
                number: '1',
                current_program: {
                    name: 'Slovenija V Letu 2026',
                    start_date: new Date(now - 20 * 60000).toISOString(),
                    end_date: new Date(now + 40 * 60000).toISOString(),
                    is_live: true,
                },
                next_program: {
                    name: 'Vreme',
                    start_date: new Date(now + 40 * 60000).toISOString(),
                    end_date: new Date(now + 45 * 60000).toISOString(),
                },
            },
            {
                id: 'ch_2',
                name: 'Folx Slovenija',
                current_program: null,
                next_program: null,
            },
        ];

        const allRendered = JSON.stringify((card as any).render());
        expect(allRendered).toContain('TV SLO 1');
        expect(allRendered).toContain('Slovenija V Letu 2026');
        expect(allRendered).toContain('Vreme');
        expect(allRendered).toContain('Folx Slovenija');
        expect(allRendered).toContain('LIVE');

        // Filter to EPG only
        card.setConfig({
            type: 'custom:jellyha-live-tv-card',
            show_epg_only: true,
        } as JellyHALiveTvCardConfig);
        const epgOnly = (card as any)._getFilteredChannels();
        expect(epgOnly).toHaveLength(1);
        expect(epgOnly[0].id).toBe('ch_1');
    });

    it('routes 1-tap playback to Chromecast when playback_target is cast', async () => {
        const callService = vi.fn().mockResolvedValue(undefined);
        const card = new JellyHALiveTvCard();
        card.setConfig({
            type: 'custom:jellyha-live-tv-card',
            playback_target: 'cast',
            cast_device: 'media_player.living_room_tv',
        } as JellyHALiveTvCardConfig);
        card.hass = {
            language: 'en',
            states: {},
            callWS: vi.fn(),
            callService,
        } as unknown as HomeAssistant;
        (card as any)._entryId = 'entry_1';

        await (card as any)._playChannel({ id: 'ch_1', name: 'TV SLO 1' });

        expect(callService).toHaveBeenCalledWith('jellyha', 'play_on_chromecast', {
            entity_id: 'media_player.living_room_tv',
            item_id: 'ch_1',
            config_entry_id: 'entry_1',
        });
    });
});
