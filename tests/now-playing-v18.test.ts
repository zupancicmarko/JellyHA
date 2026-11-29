import { describe, it, expect, vi, beforeEach } from 'vitest';
import { JellyHANowPlayingCard } from '../src/cards/jellyha-now-playing-card';

describe('Now Playing Card - v1.8 Skip Segment & Follow-Me Transfer', () => {
    let card: any;
    let callService: ReturnType<typeof vi.fn>;
    let shieldState: any;

    beforeEach(() => {
        callService = vi.fn().mockResolvedValue(undefined);
        card = new JellyHANowPlayingCard();
        card.setConfig({
            type: 'custom:jellyha-now-playing-card',
            entity: 'media_player.jellyha_device_shield',
        });

        shieldState = {
            entity_id: 'media_player.jellyha_device_shield',
            state: 'playing',
            attributes: {
                friendly_name: 'SHIELD (Android TV)',
                media_title: 'Severance',
                media_type: 'Episode',
                item_id: '11d6bf041f2b4cfbbae8d4f17fa2ab2e',
                session_id: 'sess_shield',
                supports_remote_control: true,
                position_ticks: 450000000,
                duration_ticks: 30000000000,
                media_segment_type: 'Intro',
                segment_end_seconds: 95.0,
            },
        };

        card.hass = {
            language: 'en',
            callService,
            callWS: vi.fn().mockResolvedValue({ item: null }),
            states: {
                'media_player.jellyha_device_shield': shieldState,
                'media_player.office_tv': {
                    entity_id: 'media_player.office_tv',
                    state: 'idle',
                    attributes: {
                        friendly_name: 'Office TV',
                        app_id: 'CC1AD845',
                        supported_features: 512,
                    },
                },
                'media_player.jellyha_library_browser': {
                    entity_id: 'media_player.jellyha_library_browser',
                    state: 'idle',
                    attributes: {
                        friendly_name: 'JellyHA Library Browser',
                        supported_features: 512,
                    },
                },
            },
        } as any;
    });

    it('detects active Intro segment from entity attributes and calls jellyha.skip_segment', async () => {
        const seg = card._getActiveSegment(shieldState, null, 45);
        expect(seg).toEqual({ type: 'Intro', label: 'Skip Intro', endSeconds: 95.0 });

        await card._handleSkipSegment({ stopPropagation: vi.fn() } as any, shieldState, 95.0);
        expect(callService).toHaveBeenCalledWith('jellyha', 'skip_segment', {
            entity_id: 'media_player.jellyha_device_shield',
            session_id: 'sess_shield',
            end_seconds: 95.0,
        });
    });

    it('detects active Outro segment from cachedItem.media_segments for Chromecast fallback', () => {
        const castState = {
            entity_id: 'media_player.office_tv',
            state: 'playing',
            attributes: { friendly_name: 'Office TV' },
        };
        const cachedItem = {
            media_segments: [
                { type: 'Outro', start_seconds: 2400, end_seconds: 2520 },
            ],
        };
        const seg = card._getActiveSegment(castState, cachedItem, 2430);
        expect(seg).toEqual({ type: 'Outro', label: 'Skip Outro', endSeconds: 2520 });
    });

    it('auto-discovers transfer targets (excluding source & library browser) and calls jellyha.transfer_playback', async () => {
        const targets = card._getTransferTargets('media_player.jellyha_device_shield');
        expect(targets).toHaveLength(1);
        expect(targets[0].entity_id).toBe('media_player.office_tv');
        expect(targets[0].name).toBe('Office TV');

        await card._handleTransferToTarget(
            { stopPropagation: vi.fn() } as any,
            'media_player.jellyha_device_shield',
            'media_player.office_tv'
        );
        expect(callService).toHaveBeenCalledWith('jellyha', 'transfer_playback', {
            source_entity_id: 'media_player.jellyha_device_shield',
            target_entity_id: 'media_player.office_tv',
            source_action: 'stop',
            rewind_seconds: 2,
        });
    });
});
