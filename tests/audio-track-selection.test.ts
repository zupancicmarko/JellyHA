import { describe, it, expect, vi, afterEach } from 'vitest';
import { nothing } from 'lit';
import { JellyHANowPlayingCard } from '../src/cards/jellyha-now-playing-card';
import { HomeAssistant, JellyHANowPlayingCardConfig } from '../src/shared/types';

function makeState(attributes: Record<string, any> = {}) {
    return {
        entity_id: 'media_player.jellyha_device_shield',
        state: 'playing',
        attributes: {
            friendly_name: 'SHIELD (Android TV)',
            media_title: 'Dune',
            media_type: 'Movie',
            media_content_type: 'movie',
            item_id: 'movie_1',
            session_id: 'sess_1',
            supports_remote_control: true,
            supported_features: 65536,
            position_ticks: 100000000,
            duration_ticks: 10000000000,
            sound_mode: 'English - AAC - Stereo',
            sound_mode_list: ['English - AAC - Stereo', 'Slovenian - AAC - Stereo'],
            ...attributes,
        },
    } as any;
}

function makeCard(callService = vi.fn().mockResolvedValue(undefined)): {
    card: JellyHANowPlayingCard;
    callService: ReturnType<typeof vi.fn>;
    state: any;
    hass: HomeAssistant;
} {
    const state = makeState();
    const card = new JellyHANowPlayingCard();
    card.setConfig({
        type: 'custom:jellyha-now-playing-card',
        entity: state.entity_id,
    } as JellyHANowPlayingCardConfig);
    const hass = {
        language: 'en',
        locale: { language: 'en' },
        states: { [state.entity_id]: state },
        callService,
        callWS: vi.fn().mockResolvedValue({ item: null }),
    } as unknown as HomeAssistant;
    card.hass = hass;
    return { card, callService, state, hass };
}

afterEach(() => {
    vi.restoreAllMocks();
});

describe('Now Playing Card - Audio Track Selector', () => {
    it('renders available tracks for a multi-audio JellyHA session', () => {
        const { card, state } = makeCard();
        const template = (card as any)._renderAudioTrackSelector(state);
        const str = JSON.stringify(template);

        expect(str).toContain('audio-track-select');
        expect(str).toContain('English - AAC - Stereo');
        expect(str).toContain('Slovenian - AAC - Stereo');
        expect(str).toContain('Audio track');
        expect(str).not.toContain('value="" disabled');
    });

    it('renders in both standard and full-art layouts', () => {
        const { card, state, hass } = makeCard();
        const standard = JSON.stringify((card as any).render());
        expect(standard).toContain('audio-track-select');

        card.setConfig({
            type: 'custom:jellyha-now-playing-card',
            entity: state.entity_id,
            playing_display_mode: 'full_art',
        } as JellyHANowPlayingCardConfig);
        card.hass = hass;
        const fullArt = JSON.stringify((card as any).render());
        expect(fullArt).toContain('full-art-playing-card');
        expect(fullArt).toContain('audio-track-select');
    });

    it('hides the selector when tracks are unavailable or unsupported', () => {
        const { card } = makeCard();
        const render = (attributes: Record<string, any>) =>
            (card as any)._renderAudioTrackSelector(makeState(attributes));

        expect(render({ sound_mode_list: ['English - AAC - Stereo'] })).toBe(nothing);
        expect(render({ sound_mode_list: [] })).toBe(nothing);
        expect(render({ media_type: 'Audio', media_content_type: 'music' })).toBe(nothing);
        expect(render({ supports_remote_control: false })).toBe(nothing);
        expect(render({ session_id: undefined })).toBe(nothing);

        const legacy = {
            entity_id: 'sensor.jellyha_now_playing_admin',
            attributes: makeState().attributes,
        };
        expect((card as any)._renderAudioTrackSelector(legacy)).toBe(nothing);

        card.setConfig({
            type: 'custom:jellyha-now-playing-card',
            entity: makeState().entity_id,
            show_controls: false,
        } as JellyHANowPlayingCardConfig);
        expect(render({})).toBe(nothing);
    });

    it('uses a neutral placeholder when the current sound mode is unknown', () => {
        const { card } = makeCard();
        const state = makeState({ sound_mode: undefined });
        const str = JSON.stringify((card as any)._renderAudioTrackSelector(state));

        expect(str).toContain('Audio track</option>');
        expect(str).not.toContain('"English - AAC - Stereo",true');
        expect(str).toContain('English - AAC - Stereo');
    });

    it('calls media_player.select_sound_mode with the chosen label', async () => {
        const { card, callService, state } = makeCard();
        const select = { value: 'Slovenian - AAC - Stereo' };

        await (card as any)._handleAudioTrackSelection(
            { currentTarget: select } as unknown as Event,
            state
        );

        expect(callService).toHaveBeenCalledWith('media_player', 'select_sound_mode', {
            entity_id: state.entity_id,
            sound_mode: 'Slovenian - AAC - Stereo',
        });
        expect((card as any)._selectingAudioMode).toBeNull();
    });

    it('restores the previous selection when the service call fails', async () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const callService = vi.fn().mockRejectedValue(new Error('Client rejected command'));
        const { card, state } = makeCard(callService);
        const select = { value: 'Slovenian - AAC - Stereo' };

        await (card as any)._handleAudioTrackSelection(
            { currentTarget: select } as unknown as Event,
            state
        );

        expect(select.value).toBe('English - AAC - Stereo');
        expect((card as any)._selectingAudioMode).toBeNull();
        expect(warn).toHaveBeenCalled();
    });

    it('hides the selector when show_audio_track_selector is false', () => {
        const { card, state } = makeCard();
        card.setConfig({
            type: 'custom:jellyha-now-playing-card',
            entity: state.entity_id,
            show_audio_track_selector: false,
        } as JellyHANowPlayingCardConfig);

        expect((card as any)._renderAudioTrackSelector(state)).toBe(nothing);
    });

    it('displays the in-flight track label while selection is pending', () => {
        const { card, state } = makeCard();
        (card as any)._selectingAudioMode = 'Slovenian - AAC - Stereo';
        const str = JSON.stringify((card as any)._renderAudioTrackSelector(state));

        expect(str).toContain('Audio track: Slovenian - AAC - Stereo');
    });
});
